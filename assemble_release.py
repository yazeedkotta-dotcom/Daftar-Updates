"""Assemble and verify release candidates; never change the active signed feed."""
import json,hashlib,pathlib,gzip,io,struct
from make_delta import create_patch
root=pathlib.Path('.')
m=json.loads((root/'release-assembly.json').read_text())
def digest(b):return hashlib.sha256(b).hexdigest()
def safe(name):
 if pathlib.Path(name).name!=name:raise ValueError('Invalid path')
 return root/name
if 'sourceDelta' in m:
 source=m['sourceDelta'];base=safe(source['base']).read_bytes();compressed=safe(source['patch']).read_bytes();assert digest(compressed)==source['sha256'];stream=io.BytesIO(gzip.decompress(compressed));assert stream.read(5)==b'DFTD1';assert stream.read(32).hex()==digest(base);expected=stream.read(32).hex();size=struct.unpack('>Q',stream.read(8))[0];output=bytearray()
 while True:
  op=stream.read(1)
  if not op:break
  if op==b'\0':
   offset,length=struct.unpack('>QQ',stream.read(16));assert offset+length<=len(base);output.extend(base[offset:offset+length])
  elif op==b'\1':
   length=struct.unpack('>Q',stream.read(8))[0];chunk=stream.read(length);assert len(chunk)==length;output.extend(chunk)
  else:raise ValueError('Invalid delta opcode')
  assert len(output)<=size
 payload=bytes(output);assert len(payload)==size and digest(payload)==expected
else:payload=b''.join(safe(n).read_bytes() for n in m['parts'])
assert len(payload)==m['size'] and digest(payload)==m['sha256']
safe(m['target']).write_bytes(payload)
safe('Daftar-latest.apk').write_bytes(payload)
code=m.get('versionCode',9);version=m.get('versionName','1.0.8')
manifest=dict(package='eg.daftar.marks',versionCode=code,versionName=version,size=len(payload),sha256=digest(payload),patches=[])
for name,expected in m['bases'].items():
 base=safe(name).read_bytes();assert digest(base)==expected
 patch=create_patch(base,payload);filename=f'delta-{expected[:16]}-to-{code}.gz';safe(filename).write_bytes(patch)
 manifest['patches'].append(dict(baseSha256=expected,url=filename,size=len(patch),sha256=digest(patch)))
safe(f'release-candidate-{version}.json').write_text(json.dumps(manifest,separators=(',',':')))
print('Verified APK and generated',len(manifest['patches']),'patches; active signed feed unchanged.')
