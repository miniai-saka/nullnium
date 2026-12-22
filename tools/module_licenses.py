import json
from pathlib import Path
import shutil
import subprocess
import sys

def collect(folder, destination):
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    subprocess.run(['go', 'mod', 'download'], cwd=folder, check=True)
    modules = subprocess.check_output(['go', 'list', '-m', '-json', 'all'], cwd=folder, text=True)
    decoder = json.JSONDecoder()
    while modules.strip():
        module, end = decoder.raw_decode(modules.lstrip())
        modules = modules.lstrip()[end:]
        if module.get('Main'):
            continue
        if not module.get('Dir'):
            restored = json.loads(subprocess.check_output(['go', 'mod', 'download', '-json', module['Path']+'@'+module['Version']], cwd=folder, text=True))
            module['Dir'] = restored['Dir']
        directory = Path(module['Dir'])
        files = [path for path in directory.iterdir() if path.is_file() and path.name.upper().startswith(('LICENSE', 'COPYING', 'NOTICE', 'PATENTS'))]
        if not files:
            raise SystemExit('Missing dependency license: '+module['Path'])
        for file in files:
            shutil.copyfile(file, destination/(module['Path'].replace('/', '_')+'-'+file.name))
    goroot = Path(subprocess.check_output(['go', 'env', 'GOROOT'], text=True).strip())
    shutil.copyfile(goroot/'LICENSE', destination/'Go-LICENSE')

if __name__ == '__main__':
    collect(sys.argv[1], sys.argv[2])
