import argparse
import hashlib
from pathlib import Path
import shutil
import struct

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('launcher',type=Path)
    parser.add_argument('archive',type=Path)
    parser.add_argument('output',type=Path)
    args=parser.parse_args()
    args.output.parent.mkdir(parents=True,exist_ok=True)
    digest=hashlib.sha256()
    with args.output.open('wb') as output:
        with args.launcher.open('rb') as launcher: shutil.copyfileobj(launcher,output)
        offset=output.tell()
        with args.archive.open('rb') as archive:
            while block:=archive.read(1024*1024): output.write(block); digest.update(block)
        size=output.tell()-offset
        output.write(b'NULLNIUM_7Z_V1__'+struct.pack('<QQ',offset,size)+digest.digest())
    args.output.chmod(0o755)

if __name__=='__main__': main()
