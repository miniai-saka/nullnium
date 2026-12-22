import json
from pathlib import Path
import shutil
import subprocess
import sys

destination = Path(sys.argv[1])
destination.mkdir(parents=True, exist_ok=True)
metadata = json.loads(subprocess.check_output(['cargo', 'metadata', '--manifest-path', 'hashes/Cargo.toml', '--format-version', '1'], text=True))
for package in metadata['packages']:
    if package['name'] == 'nullnium_hashes':
        continue
    root = Path(package['manifest_path']).parent
    licenses = [path for path in root.iterdir() if path.is_file() and
                path.name.upper().startswith(('LICENSE', 'COPYING', 'NOTICE'))]
    if not licenses:
        raise SystemExit('Missing Rust dependency license: '+package['name'])
    for path in licenses:
        shutil.copyfile(path, destination/f'{package["name"]}-{package["version"]}-{path.name}')
