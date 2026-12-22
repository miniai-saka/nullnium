"""Create a bounded-memory, high-compression distribution archive."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess


def seven_zip():
    for name in ('7zz', '7z'):
        if value := shutil.which(name):
            return value
    value = Path(os.environ.get('ProgramFiles', r'C:\Program Files'))/'7-Zip/7z.exe'
    if value.is_file():
        return str(value)
    raise SystemExit('7-Zip is required; install it on the runner before packaging')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('source', type=Path)
    parser.add_argument('archive', type=Path)
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    archive = args.archive.resolve()
    archive.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([seven_zip(), 'a', '-t7z', '-mx=9', '-m0=lzma2', '-md=64m',
                    '-mmt=2', '-ms=on', str(archive), '.'], cwd=source, check=True)
    subprocess.run([seven_zip(), 't', str(archive)], check=True)


if __name__ == '__main__':
    main()
