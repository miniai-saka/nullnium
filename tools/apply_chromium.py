"""Apply the source overlay only to the exact pinned upstream files."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

parser=argparse.ArgumentParser()
parser.add_argument('source',type=Path)
parser.add_argument('--check',action='store_true')
args=parser.parse_args()
repository=Path(__file__).resolve().parents[1]
source=args.source.resolve(strict=True)
expected=json.loads((repository/'patches/base-files.json').read_text(encoding='utf-8'))
for name,digest in expected.items():
    if hashlib.sha256((source/name).read_bytes()).hexdigest()!=digest:
        raise SystemExit('Upstream source differs from the lock: '+name)
patch=repository/'patches/nullnium.patch'
subprocess.run(['git','apply','--check',str(patch)],cwd=source,check=True)
if not args.check:
    subprocess.run(['git','apply',str(patch)],cwd=source,check=True)
    overlay=repository/'chromium'
    for path in overlay.rglob('*'):
        if path.is_file():
            target=source/path.relative_to(overlay)
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(path,target)
print('Pinned source and patch verification passed')
