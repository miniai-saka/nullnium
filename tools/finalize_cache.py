"""Log cache effectiveness and flush the local server before Actions cache/save."""
import shutil
import subprocess

executable = shutil.which('sccache')
if executable is None:
    raise SystemExit('The compiler cache executable is missing')
for argument in ['--show-stats', '--stop-server']:
    try:
        result = subprocess.run([executable, argument], timeout=45, check=False)
        if result.returncode:
            print('::warning::Compiler cache finalization returned '+str(result.returncode), flush=True)
    except subprocess.TimeoutExpired:
        print('::warning::Compiler cache finalization timed out', flush=True)
