import json
from pathlib import Path
import shutil
import subprocess
import sys

destination = Path(sys.argv[1])
destination.mkdir(parents=True, exist_ok=True)
metadata = json.loads(subprocess.check_output(['cargo', 'metadata', '--locked', '--manifest-path', 'hashes/Cargo.toml', '--format-version', '1'], text=True))
for package in metadata['packages']:
    if package['name'] == 'nullnium_hashes':
        continue
    root = Path(package['manifest_path']).parent
    licenses = [path for path in root.rglob('*') if path.is_file() and
                (path.name.upper().startswith(('LICENSE', 'COPYING', 'NOTICE')) or
                 any(part.upper() in {'LICENSE', 'LICENSES', 'LICENCES'} for part in path.relative_to(root).parts[:-1]))]
    if not licenses:
        raise SystemExit('Missing Rust dependency license: '+package['name'])
    for path in licenses:
        relative = str(path.relative_to(root)).replace('\\', '_').replace('/', '_')
        shutil.copyfile(path, destination/f'{package["name"]}-{package["version"]}-{relative}')
