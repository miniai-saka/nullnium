"""Collect license texts from the dependencies actually restored by the build."""
import json
from pathlib import Path
import os
import shutil
import subprocess
import sys

destination = Path(sys.argv[1]).resolve()
destination.mkdir(parents=True, exist_ok=True)
subprocess.run(['go', 'mod', 'download'], cwd='netstack', check=True)
modules = subprocess.check_output(['go', 'list', '-m', '-json', 'all'], cwd='netstack', text=True)
decoder = json.JSONDecoder()
while modules.strip():
    module, end = decoder.raw_decode(modules.lstrip())
    modules = modules.lstrip()[end:]
    if module.get('Main'):
        continue
    if not module.get('Dir'):
        restored = json.loads(subprocess.check_output(
            ['go', 'mod', 'download', '-json', module['Path']+'@'+module['Version']], cwd='netstack', text=True))
        module['Dir'] = restored['Dir']
    directory = Path(module['Dir'])
    name = module['Path'].replace('/', '_')
    found = []
    for pattern in ('LICENSE*', 'COPYING*', 'NOTICE*', 'PATENTS*'):
        found.extend(path for path in directory.glob(pattern) if path.is_file())
    if not found:
        raise SystemExit(f'Missing dependency license: {module["Path"]}')
    for file in found:
        shutil.copyfile(file, destination/f'{name}-{file.name}')
assets = json.loads(Path('vpn/obj/project.assets.json').read_text(encoding='utf-8'))
for library in assets['libraries'].values():
    if library.get('type') != 'package':
        continue
    matches = []
    for base in assets['packageFolders']:
        directory = Path(base)/library['path']
        matches += [path for path in directory.rglob('*') if path.is_file() and path.name.lower() in
                    ('license', 'license.txt', 'license.md', 'copying', 'notice', 'thirdpartynotices.txt')]
    for file in matches:
        shutil.copyfile(file, destination/f'{library["path"].replace("/", "_")}-{file.name}')
    if 'bouncycastle' in library['path'].lower() and not matches:
        raise SystemExit('Bouncy Castle license is missing')
