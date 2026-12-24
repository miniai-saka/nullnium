"""Measure real runner capacity and stop before checkout if it is insufficient."""
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('NULLNIUM_RUNNER_ENVIRONMENT') != 'github-hosted':
    raise SystemExit('This preflight is intended for GitHub-hosted Actions runners only.')
required=json.loads(Path('chromium.lock.json').read_text(encoding='utf-8'))['minimum_free_gib']
if os.name=='nt':
    class Memory(ctypes.Structure):
        _fields_=[('length',ctypes.c_ulong),('load',ctypes.c_ulong)]+[(name,ctypes.c_ulonglong) for name in
            ['total','available','page_total','page_available','virtual_total','virtual_available','extended']]
    memory=Memory(); memory.length=ctypes.sizeof(memory)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
        raise SystemExit('Could not measure memory')
    ram=memory.total
    candidates={Path('C:/'),Path('D:/'),Path.cwd().anchor and Path(Path.cwd().anchor)}
else:
    ram=os.sysconf('SC_PAGE_SIZE')*os.sysconf('SC_PHYS_PAGES')
    runner_temp=Path(os.environ['RUNNER_TEMP'])
    mnt=Path('/mnt')
    candidates=[mnt,runner_temp]
# Prefer /mnt on Linux when it already meets the requirement, so the workspace
# path stays stable across runs and GitHub Actions cache restore keys match.
volume=None
if os.name!='nt' and mnt.is_dir() and shutil.disk_usage(mnt).free>=required*1024**3:
    volume=mnt
if volume is None:
    available=[]
    for path in candidates:
        if path and path.is_dir():
            available.append((shutil.disk_usage(path).free,path))
    free,volume=max(available,key=lambda pair:pair[0])
else:
    free=shutil.disk_usage(volume).free
ready=free>=required*1024**3 and ram>=12*1024**3
workspace=(volume/'nullnium-build') if os.name=='nt' else (volume/'nullnium-build')
summary=f'Free disk: {free/1024**3:.1f} GiB; required: {required} GiB; RAM: {ram/1024**3:.1f} GiB; CPUs: {os.cpu_count()}.'
print(summary)
if not ready:
    print('::error::Stopped before Chromium checkout: the free runner does not meet the capacity requirement.')
with open(os.environ['GITHUB_OUTPUT'],'a',encoding='utf-8') as output:
    output.write(f'ready={str(ready).lower()}\nworkspace={workspace}\n')
with open(os.environ['GITHUB_STEP_SUMMARY'],'a',encoding='utf-8') as output:
    output.write(summary+'\n\n'+('Capacity check passed.' if ready else 'Build stopped before source checkout. No paid runner was requested.')+'\n')
with open(os.environ['GITHUB_ENV'],'a',encoding='utf-8') as output:
    # The workflow records this before cleanup, so preparation is included in
    # the six-hour hosted runner budget.
    output.write(f'NULLNIUM_BUILD_EPOCH={os.environ.get("NULLNIUM_BUILD_EPOCH", time.time())}\n')
if ready:
    if os.name!='nt' and not os.access(workspace.parent,os.W_OK):
        subprocess.run(['sudo','mkdir','-p',str(workspace)],check=True)
        subprocess.run(['sudo','chown',f'{os.getuid()}:{os.getgid()}',str(workspace)],check=True)
    workspace.mkdir(parents=True,exist_ok=True)
else:
    raise SystemExit(75)
