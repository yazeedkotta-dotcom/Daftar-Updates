"""Assemble public release artifacts. No signing credentials are used here."""
import json,hashlib,pathlib
from make_delta import create_patch
root=pathlib.Path('.')
m=json.loads((root/'release-assembly.json').read_text())
def digest(b):return hashlib.sha256(b).hexdigest()
def safe(name):
 if pathlib.Path(name).name!=name:raise ValueError('Invalid path')
 return root/name
payload=b''.join(safe(n).read_bytes() for n in m['parts'])
assert len(payload)==m['size'] and digest(payload)==m['sha256']
safe(m['target']).write_bytes(payload)
manifest=dict(package='eg.daftar.marks',versionCode=9,versionName='1.0.8',size=len(payload),sha256=digest(payload),patches=[])
for name,expected in m['bases'].items():
 base=safe(name).read_bytes();assert digest(base)==expected
 patch=create_patch(base,payload);filename=f'delta-{expected[:16]}-to-9.gz';safe(filename).write_bytes(patch)
 manifest['patches'].append(dict(baseSha256=expected,url=filename,size=len(patch),sha256=digest(patch)))
(root/'release-candidate-1.0.8.json').write_text(json.dumps(manifest,separators=(',',':')))
print('Verified APK and generated',len(manifest['patches']),'patches; active signed feed unchanged.')
