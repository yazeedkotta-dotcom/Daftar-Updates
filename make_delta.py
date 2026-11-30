#!/usr/bin/env python3
"""Build signed whole-APK deltas, reusing unchanged compressed ZIP payloads."""
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import zipfile

def sha(data):
    return hashlib.sha256(data).digest()

def payloads(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for entry in sorted(archive.infolist(), key=lambda item: item.header_offset):
            name_length, extra_length = struct.unpack_from("<HH", data, entry.header_offset + 26)
            start = entry.header_offset + 30 + name_length + extra_length
            yield start, entry.compress_size

def create_patch(base, target):
    blocks = {}
    for start, size in payloads(base):
        if size:
            blocks[(size, sha(base[start:start + size]))] = start
    stream = io.BytesIO()
    stream.write(b"DFTD1" + sha(base) + sha(target) + struct.pack(">Q", len(target)))
    cursor = 0
    for start, size in payloads(target):
        location = blocks.get((size, sha(target[start:start + size])))
        if location is None or size < 64:
            continue
        if start > cursor:
            literal = target[cursor:start]
            stream.write(b"\x01" + struct.pack(">Q", len(literal)) + literal)
        stream.write(b"\x00" + struct.pack(">QQ", location, size))
        cursor = start + size
    if cursor < len(target):
        literal = target[cursor:]
        stream.write(b"\x01" + struct.pack(">Q", len(literal)) + literal)
    return gzip.compress(stream.getvalue(), compresslevel=9, mtime=0)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--version-code", type=int, required=True)
    parser.add_argument("--version-name", required=True)
    parser.add_argument("--base", type=Path, action="append", required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    target = args.target.read_bytes()
    manifest = dict(package="eg.daftar.marks", versionCode=args.version_code,
                    versionName=args.version_name, size=len(target),
                    sha256=sha(target).hex(), patches=[])
    for path in args.base:
        base = path.read_bytes()
        if sha(base) == sha(target):
            continue
        patch = create_patch(base, target)
        name = f"delta-{sha(base).hex()[:16]}-to-{args.version_code}.gz"
        (args.output / name).write_bytes(patch)
        manifest["patches"].append(dict(baseSha256=sha(base).hex(), url=name,
                                         size=len(patch), sha256=sha(patch).hex()))
        print(f"{path.name} -> {args.target.name}: {len(patch):,} bytes, {100*len(patch)/len(target):.2f}% of full APK")
    payload = json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode()
    signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(args.key)],
                               input=b"daftar-apk-v1\n" + payload,
                               capture_output=True, check=True).stdout
    envelope = dict(payload=base64.b64encode(payload).decode(),
                    signature=base64.b64encode(signature).decode())
    (args.output / "delta-feed.json").write_text(json.dumps(envelope), encoding="utf-8")

if __name__ == "__main__":
    main()
