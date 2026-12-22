import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
from depot_tools import bootstrap

parser=argparse.ArgumentParser()
parser.add_argument('workspace',type=Path)
args=parser.parse_args()
workspace=args.workspace.resolve()
workspace.mkdir(parents=True,exist_ok=True)
lock=json.loads(Path('chromium.lock.json').read_text(encoding='utf-8'))
depot=workspace/'depot_tools'
def run(command,cwd):
    print('Running:',command[0],command[1] if len(command)>1 else '',flush=True)
    subprocess.run([str(part) for part in command],cwd=cwd,check=True)
run(['git','init',str(depot)],workspace)
run(['git','fetch','--depth=1','https://chromium.googlesource.com/chromium/tools/depot_tools.git',lock['depot_tools_revision']],depot)
run(['git','checkout','--detach','FETCH_HEAD'],depot)
os.environ['PATH']=str(depot)+os.pathsep+os.environ['PATH']
os.environ['DEPOT_TOOLS_UPDATE']='0'
os.environ['DEPOT_TOOLS_WIN_TOOLCHAIN']='0'
os.environ['PYTHONUTF8']='1'
bootstrap(depot)
actual_revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=depot, text=True).strip()
if actual_revision != lock['depot_tools_revision']:
    raise SystemExit('depot_tools revision changed during bootstrap')
os.environ.update(GIT_CONFIG_COUNT='2',GIT_CONFIG_KEY_0='core.autocrlf',GIT_CONFIG_VALUE_0='false',
                  GIT_CONFIG_KEY_1='core.longpaths',GIT_CONFIG_VALUE_1='true')
source=workspace/'src'
source.mkdir(exist_ok=True)
run(['git','init'],source)
run(['git','config','core.autocrlf','false'],source)
run(['git','config','core.longpaths','true'],source)
run(['git','remote','add','origin',lock['repository']],source)
run(['git','fetch','--depth=1','origin',lock['revision']],source)
run(['git','checkout','--detach','FETCH_HEAD'],source)
solution={'name':'src','url':lock['repository'],'managed':False,'custom_deps':{},
          'custom_vars':{'checkout_pgo_profiles':False,'checkout_android':False,'checkout_ios':False}}
(workspace/'.gclient').write_text('solutions = '+repr([solution])+'\n',encoding='utf-8')
gclient=depot/('gclient.bat' if os.name=='nt' else 'gclient')
run([gclient,'sync','--nohooks','--no-history','--shallow','--jobs=4','--revision','src@'+lock['revision']],workspace)
if os.name!='nt':
    script=source/'build/install-build-deps.sh'
    text=script.read_text(encoding='utf-8')
    options=['--no-prompt']
    for option in ['--no-chromeos-fonts','--no-arm']:
        if option in text: options.append(option)
    run(['sudo','bash',script,*options],source)
run([gclient,'runhooks'],workspace)
print('Pinned Chromium checkout and toolchain hooks completed',flush=True)
