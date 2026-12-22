import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

parser=argparse.ArgumentParser()
parser.add_argument('workspace',type=Path)
parser.add_argument('rid')
args=parser.parse_args()
repository=Path.cwd()
source=args.workspace.resolve()/'src'
output=source/'out/Nullnium'
components=repository/'build/components'
stage=repository/'build/browser'
stage.mkdir(parents=True,exist_ok=True)
windows=args.rid.startswith('win')
required=['chrome.exe','chrome.dll','chrome_elf.dll'] if windows else ['chrome']
required+=['icudtl.dat','resources.pak','chrome_100_percent.pak']
for name in required:
    if not (output/name).is_file(): raise SystemExit('Missing browser runtime: '+name)
names=set(required+['chrome_crashpad_handler','chrome_sandbox','chrome_proxy.exe','chrome_pwa_launcher.exe','vk_swiftshader_icd.json'])
for file in output.iterdir():
    if file.is_file() and (file.name in names or file.suffix in {'.dll','.pak','.bin','.dat'} or '.so' in file.name):
        shutil.copy2(file,stage/('chrome-sandbox' if file.name=='chrome_sandbox' else file.name))
for directory in ['locales','swiftshader','resources']:
    if (output/directory).is_dir(): shutil.copytree(output/directory,stage/directory,dirs_exist_ok=True)
for name in (['nullnium-vpn.exe','nullnium-netstack.exe','nullnium_hashes.dll'] if windows else ['nullnium-vpn','nullnium-netstack','libnullnium_hashes.so']):
    shutil.copy2(components/name,stage/name)
shutil.copytree(components/'licenses',stage/'licenses',dirs_exist_ok=True)
shutil.copy2(components/'LICENSE',stage/'LICENSE-nullnium')
shutil.copy2(components/'THIRD_PARTY_NOTICES.md',stage/'THIRD_PARTY_NOTICES.md')
shutil.copy2(source/'LICENSE',stage/'LICENSE-Chromium')
credits=list((output/'gen').rglob('*credits*.html'))
if not credits: raise SystemExit('Generated Chromium third-party credits are missing')
for index,file in enumerate(credits): shutil.copy2(file,stage/'licenses'/f'Chromium-credits-{index}.html')
payload=repository/'build'/f'browser-{args.rid}.7z'
subprocess.run([sys.executable,'tools/pack.py',str(stage),str(payload)],check=True)
distribution=repository/'build/distribution'
distribution.mkdir(parents=True,exist_ok=True)
extension='.exe' if windows else '.run'
launcher=components/('launcher.exe' if windows else 'launcher')
portable=distribution/f'nullnium-{args.rid}{extension}'
subprocess.run([sys.executable,'tools/make_portable.py',str(launcher),str(payload),str(portable)],check=True)
shutil.copy2('LICENSE',distribution/'LICENSE')
shutil.copy2('THIRD_PARTY_NOTICES.md',distribution/'THIRD_PARTY_NOTICES.md')
subprocess.run([sys.executable,'tools/pack.py',str(distribution),f'dist/nullnium-{args.rid}.7z'],check=True)
print('Portable browser and license bundle packaged successfully')
