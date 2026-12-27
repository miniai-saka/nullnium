"""Exercise real checkpoint packing on an isolated, read-only CI workflow."""
import argparse
import json
import os
from pathlib import Path
import zipfile

from checkpoint import FORMAT, safe_path, scan_files

FIXTURES = {'out/resume_validation/stdlib.d': b'fixture.o: fixture.h\n',
            'out/resume_validation/build_script.exe.pdb': b'resume fixture\n'}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('stage', choices=['exercise', 'verify'])
    parser.add_argument('workspace', type=Path)
    args = parser.parse_args()
    if os.environ.get('GITHUB_ACTIONS') != 'true':
        raise RuntimeError('This exercise requires a disposable Actions runner')
    repository = Path(__file__).resolve().parents[1]
    out = args.workspace.resolve()/'src/out/Nullnium'
    if args.stage == 'exercise':
        for name, data in FIXTURES.items():
            target = safe_path(out, name[4:])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        indexed = scan_files(out, 'out')
        record = indexed.get('out/obj/nullnium/download_support/download_support.obj')
        if not record:
            raise RuntimeError('The restored checkpoint has no C++ object to exercise')
        path, info = record
        timestamp = info.st_mtime_ns+1_000_000_000
        os.utime(path, ns=(timestamp, timestamp))
        with (out/'.ninja_log').open('ab') as stream:
            stream.write(b'\n# disposable checkpoint validation\n')
        print('Prepared changed metadata, an object and unlogged Rust auxiliary fixtures.', flush=True)
        return
    directory = repository/'build/checkpoint'
    manifest = json.loads((directory/'manifest.json').read_text(encoding='utf-8'))
    if (manifest['format'] != FORMAT or manifest['partial'] or not manifest['upload_eligible']
            or manifest['coverage']['missing_previous_outputs'] or not manifest['reused_chunks']
            or manifest['scanned_files'] != manifest['examined_files']):
        raise RuntimeError('The complete restored checkpoint was not preserved')
    seen = set()
    fixtures = {}
    for name in manifest['chunks']:
        with zipfile.ZipFile(safe_path(directory, name)) as archive:
            if bad := archive.testzip():
                raise RuntimeError('A repacked ZIP failed CRC validation: '+bad)
            for entry in archive.infolist():
                if entry.filename in seen or entry.filename not in manifest['files']:
                    raise RuntimeError('Unexpected or duplicate repacked member')
                seen.add(entry.filename)
                if entry.file_size != manifest['files'][entry.filename]['size']:
                    raise RuntimeError('A repacked member size differs')
                if entry.filename in FIXTURES:
                    fixtures[entry.filename] = archive.read(entry)
    if seen != set(manifest['files']) or fixtures != FIXTURES:
        raise RuntimeError('Repacked output or auxiliary fixtures are missing')
    print('Real checkpoint CRC validation passed; previous outputs and new auxiliary files are complete.', flush=True)


if __name__ == '__main__':
    main()
