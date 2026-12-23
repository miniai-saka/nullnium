"""Use Chromium's pinned Ninja to verify a fresh-checkout resume with deps."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from checkpoint import normalize_inputs, pack, restore


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('workspace', type=Path)
    args = parser.parse_args()
    ninja = args.workspace.resolve()/'src/third_party/ninja'/('ninja.exe' if os.name == 'nt' else 'ninja')
    if not ninja.is_file():
        raise RuntimeError('The Ninja binary pinned by Chromium DEPS is missing')
    with tempfile.TemporaryDirectory(prefix='nullnium-checkpoint-', dir=os.environ.get('RUNNER_TEMP')) as temporary:
        root = Path(temporary).resolve()
        source = root/'src'
        out = source/'out/Nullnium'
        out.mkdir(parents=True)
        (source/'input.h').write_text('first', encoding='utf-8')
        (source/'action.py').write_text('''from pathlib import Path
import sys
source, output = map(Path, sys.argv[1:])
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(source.read_text())
Path(str(output)+'.d').write_text(output.as_posix()+': '+source.as_posix()+'\\n')
''', encoding='utf-8')
        executable = sys.executable.replace('\\', '/').replace('$', '$$')
        rules = f'''rule emit
  command = "{executable}" ../../action.py $in $out
  depfile = $out.d
  deps = gcc
build obj/probe.o: emit ../../input.h | ../../action.py
'''
        (out/'build.ninja').write_text(rules, encoding='utf-8')
        normalize_inputs([source])

        def run(*arguments):
            result = subprocess.run([str(ninja), '-C', str(out), *arguments], check=True,
                                    capture_output=True, text=True, timeout=30)
            return result.stdout

        run('obj/probe.o')
        before = (out/'obj/probe.o').stat().st_mtime_ns
        manifest = pack(out, root/'compiler-cache', root/'checkpoint', 'fixture')
        if 'out/.ninja_deps' not in manifest['files']:
            raise RuntimeError('The fixture did not exercise Ninja deps')
        # Verify the exact absolute target before recursively removing this
        # disposable output tree, including on Windows.
        resolved_out = out.resolve()
        if not resolved_out.is_relative_to(root) or resolved_out != root/'src/out/Nullnium':
            raise ValueError('Fixture output escaped its temporary root')
        shutil.rmtree(resolved_out)
        out.mkdir(parents=True)
        (out/'build.ninja').write_text(rules, encoding='utf-8')
        os.utime(source/'input.h', None)  # Simulate a newly checked-out input.
        normalize_inputs([source])
        restore(root/'checkpoint', out, root/'compiler-cache', 'fixture')
        transcript = run('-n', 'obj/probe.o')
        if 'no work to do' not in transcript.lower():
            raise RuntimeError('Ninja wanted to rebuild restored output: '+transcript)
        if (out/'obj/probe.o').stat().st_mtime_ns != before:
            raise RuntimeError('Restored output timestamp changed')
        (source/'input.h').write_text('changed', encoding='utf-8')
        timestamp = max(time.time_ns(), before+2_000_000_000)
        os.utime(source/'input.h', ns=(timestamp, timestamp))
        run('obj/probe.o')
        if (out/'obj/probe.o').read_text() != 'changed':
            raise RuntimeError('Ninja ignored a subsequently changed dependency')
        print('Ninja resume smoke passed: unchanged inputs skipped; changed dependency rebuilt.', flush=True)


if __name__ == '__main__':
    main()
