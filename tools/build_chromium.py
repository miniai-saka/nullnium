"""Generate, check and compile Chromium within a free hosted-job budget."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from depot_tools import python_executable

parser=argparse.ArgumentParser()
parser.add_argument('workspace',type=Path)
parser.add_argument('--stage',choices=['all','generate','compile'],default='all')
args=parser.parse_args()
source=args.workspace.resolve()/'src'
depot=args.workspace.resolve()/'depot_tools'
environment=dict(os.environ)
python=python_executable(depot)
environment.update(PATH=os.pathsep.join([str(depot),str(python.parent),str(python.parent/'Scripts'),environment['PATH']]),
                   DEPOT_TOOLS_UPDATE='0',DEPOT_TOOLS_WIN_TOOLCHAIN='0')
gn=depot/'gn.py'
autoninja=depot/'autoninja.py'
output=source/'out/Nullnium'
arguments='\n'.join(['is_debug=false','is_official_build=false','is_component_build=false',
    'symbol_level=0','blink_symbol_level=0','v8_symbol_level=0','dcheck_always_on=false',
    'use_remoteexec=false','chrome_pgo_phase=0','target_cpu="x64"','use_jumbo_build=true',
    'jumbo_file_merge_limit=8','concurrent_links=1'])+'\n'
if args.stage!='compile':
    output.mkdir(parents=True,exist_ok=True)
    (output/'args.gn').write_text(arguments,encoding='utf-8')
    subprocess.run([str(python),str(gn),'--version'],cwd=source,env=environment,check=True)
    subprocess.run([str(python),str(gn),'gen','out/Nullnium','--check','--fail-on-unused-args'],cwd=source,env=environment,check=True)
    if args.stage=='generate': raise SystemExit(0)
if not (output/'build.ninja').is_file():
    raise SystemExit('Chromium build files are missing; generate and check them before compilation')
components=Path('build/components').resolve()
for name in (['nullnium-vpn.exe','nullnium-netstack.exe','nullnium_hashes.dll'] if os.name=='nt'
             else ['nullnium-vpn','nullnium-netstack','libnullnium_hashes.so']):
    shutil.copy2(components/name,output/name)
deadline=float(os.environ['NULLNIUM_BUILD_EPOCH'])+325*60
jobs=min(3,max(1,(os.cpu_count() or 2)-1))
command=[str(python),str(autoninja),'-C','out/Nullnium','-j',str(jobs),'chrome','nullnium_tests']
if os.name!='nt': command.append('chrome_sandbox')
options={'creationflags':subprocess.CREATE_NEW_PROCESS_GROUP} if os.name=='nt' else {'start_new_session':True}
process=subprocess.Popen(command,cwd=source,env=environment,**options)
stopped=''
while process.poll() is None:
    if shutil.disk_usage(source).free<8*1024**3:
        stopped='Less than 8 GiB remained. The build was stopped before disk exhaustion.'
    elif time.time()>=deadline:
        stopped='The free runner time budget was reached. No incomplete browser was packaged.'
    if stopped:
        if os.name=='nt': subprocess.run(['taskkill','/PID',str(process.pid),'/T','/F'],check=False)
        else: os.killpg(process.pid,signal.SIGTERM)
        try: process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            if os.name=='nt': process.kill()
            else: os.killpg(process.pid,signal.SIGKILL)
        break
    time.sleep(5)
completed=not stopped and process.returncode==0
if stopped:
    print('::notice::'+stopped)
    with open(os.environ['GITHUB_STEP_SUMMARY'],'a',encoding='utf-8') as destination: destination.write('\n'+stopped+'\n')
elif not completed:
    raise SystemExit(process.returncode or 1)
else:
    test=output/('nullnium_tests.exe' if os.name=='nt' else 'nullnium_tests')
    subprocess.run([str(test),'--test-launcher-jobs=1'],cwd=output,check=True)
with open(os.environ['GITHUB_OUTPUT'],'a',encoding='utf-8') as destination:
    destination.write('completed='+str(completed).lower()+'\n')
