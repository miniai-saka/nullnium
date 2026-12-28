"""Package validated Chromium runtimes and test the real Windows distribution."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from browser_runtime import copy_runtime, source_version
from browser_smoke import smoke_portable, smoke_staged


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('workspace', type=Path)
    parser.add_argument('rid', choices=['win-x64', 'linux-x64'])
    args = parser.parse_args()
    repository = Path.cwd()
    source = args.workspace.resolve()/'src'
    output = source/'out/Nullnium'
    components = repository/'build/components'
    lock = json.loads((repository/'chromium.lock.json').read_text(encoding='utf-8'))
    version = source_version(source, lock['version'])
    windows = args.rid.startswith('win')
    with tempfile.TemporaryDirectory(prefix='browser-package-', dir=repository/'build') as temporary:
        root = Path(temporary)
        stage = root/'browser'
        copy_runtime(output, stage, windows, version)
        for name in (['nullnium-vpn.exe', 'nullnium-netstack.exe', 'nullnium_hashes.dll'] if windows
                     else ['nullnium-vpn', 'nullnium-netstack', 'libnullnium_hashes.so']):
            shutil.copy2(components/name, stage/name)
        shutil.copytree(components/'licenses', stage/'licenses', dirs_exist_ok=True)
        shutil.copy2(components/'LICENSE', stage/'LICENSE-nullnium')
        shutil.copy2(components/'THIRD_PARTY_NOTICES.md', stage/'THIRD_PARTY_NOTICES.md')
        shutil.copy2(source/'LICENSE', stage/'LICENSE-Chromium')
        credits = list((output/'gen').rglob('*credits*.html'))
        if not credits:
            raise RuntimeError('Generated Chromium third-party credits are missing')
        for index, file in enumerate(credits):
            shutil.copy2(file, stage/'licenses'/f'Chromium-credits-{index}.html')
        if windows:
            smoke_staged(stage, version)
        payload = root/'browser.7z'
        subprocess.run([sys.executable, 'tools/pack.py', str(stage), str(payload)], check=True)
        distribution = root/'distribution'
        distribution.mkdir()
        extension = '.exe' if windows else '.run'
        launcher = components/('launcher.exe' if windows else 'launcher')
        portable = distribution/f'nullnium-{args.rid}{extension}'
        subprocess.run([sys.executable, 'tools/make_portable.py', str(launcher), str(payload), str(portable)],
                       check=True)
        if windows:
            smoke_portable(portable, version)
        shutil.copy2('LICENSE', distribution/'LICENSE')
        shutil.copy2('THIRD_PARTY_NOTICES.md', distribution/'THIRD_PARTY_NOTICES.md')
        archive = root/f'nullnium-{args.rid}.7z'
        subprocess.run([sys.executable, 'tools/pack.py', str(distribution), str(archive)], check=True)
        destination = repository/'dist'/archive.name
        destination.parent.mkdir(parents=True, exist_ok=True)
        archive.replace(destination)
    print('Portable browser and license bundle packaged and verified successfully', flush=True)


if __name__ == '__main__':
    main()
