"""Log cache effectiveness and flush the local server before Actions cache/save."""
import os
from pathlib import Path
import shutil
import subprocess


def main():
    directory = Path(os.environ['SCCACHE_DIR'])
    if directory.is_dir() or os.environ.get('SCCACHE_PATH'):
        executable = shutil.which('sccache')
        if executable is None:
            raise SystemExit('The compiler cache executable is missing')
        for argument in ['--show-adv-stats', '--stop-server']:
            try:
                result = subprocess.run([executable, argument], timeout=20, check=False)
                if result.returncode:
                    print('::warning::Compiler cache finalization returned '+str(result.returncode), flush=True)
            except subprocess.TimeoutExpired:
                print('::warning::Compiler cache finalization timed out', flush=True)
    populated = directory.is_dir() and any(path.is_file() for path in directory.rglob('*'))
    if not populated:
        print('No compiler cache files were produced; skipping empty cache upload.', flush=True)
    if destination := os.environ.get('GITHUB_OUTPUT'):
        with open(destination, 'a', encoding='utf-8') as output:
            output.write('populated='+str(populated).lower()+'\n')


if __name__ == '__main__':
    main()
