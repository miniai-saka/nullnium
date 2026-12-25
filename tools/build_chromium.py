"""Compile Chromium with resource limits, early validation and reusable objects."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import time

import psutil

from depot_tools import python_executable
from process_runner import Policy, emit, run

REPOSITORY = Path(__file__).resolve().parents[1]
WEBUI_DIRECTORIES = ('chrome/browser/resources/settings', 'chrome/browser/resources/downloads')


def write_output(key, value):
    if destination := os.environ.get('GITHUB_OUTPUT'):
        with open(destination, 'a', encoding='utf-8') as output:
            output.write(f'{key}={value}\n')


def settings(cache):
    arguments = ['is_debug=false', 'is_official_build=false', 'is_component_build=false',
                 'symbol_level=0', 'blink_symbol_level=0', 'v8_symbol_level=0',
                 'dcheck_always_on=false', 'use_remoteexec=false', 'chrome_pgo_phase=0',
                 'target_cpu="x64"', 'concurrent_links=1', 'use_siso=false',
                 'clang_use_chrome_plugins=false', 'use_clang_modules=false']
    if cache:
        wrapper = '"'+Path(cache).as_posix()+'"'
        arguments.append('cc_wrapper='+json.dumps(wrapper).replace('$', '\\$'))
    return '\n'.join(arguments)+'\n'


def parallel_jobs():
    available = psutil.virtual_memory().available / 1024**3
    # Reserve memory for the OS, Ninja and generators; serialize large links.
    # On Windows we can be slightly more aggressive once real-time antivirus
    # scanning is disabled for the build directories.
    divisor = 2.5 if os.name == 'nt' else 3
    return max(1, min(os.cpu_count() or 1, 4, int((available-1.5)/divisor)))


def changed_cpp_sources():
    manifest = json.loads((REPOSITORY/'patches/base-files.json').read_text(encoding='utf-8'))
    files = {name for name in manifest if name.endswith('.cc')}
    files.update(path.relative_to(REPOSITORY/'chromium').as_posix()
                 for path in (REPOSITORY/'chromium').rglob('*.cc'))
    return sorted(files)


def object_targets(lines, *, required_basename='network_context'):
    result = set()
    for line in lines:
        value = line.strip().replace('\\', '/')
        if not value.endswith(('.obj', '.o')):
            continue
        if not value.startswith('obj/') or '..' in value.split('/'):
            raise RuntimeError('GN returned an object outside the output directory')
        result.add(value)
    expected = tuple('/'+required_basename+suffix for suffix in ['.obj', '.o'])
    if not result or not any(value.endswith(expected) for value in result):
        raise RuntimeError('GN did not return the modified '+required_basename+' object')
    return sorted(result)


def webui_targets(lines, *, include_lint=False):
    targets = []
    available = {line.strip().replace('\\', '/') for line in lines}
    # build_webui("build") declares build_ts, not a target called "build".
    # Request one real output per TypeScript action instead of hundreds of JS
    # outputs, keeping the Windows command line short.
    for directory in WEBUI_DIRECTORIES:
        manifest = f'gen/{directory}/build_ts_manifest.json'
        if manifest not in available:
            raise RuntimeError('GN did not return the WebUI compile manifest: '+directory)
        targets.append(manifest)
        if include_lint:
            lint = f'gen/{directory}/eslint.config.mjs'
            if lint not in available:
                raise RuntimeError('GN did not return the WebUI ESLint output: '+directory)
            targets.append(lint)
    return targets


def precheck_targets(lines):
    return object_targets(lines)+webui_targets(lines)


def compile_targets(python, autoninja, targets, source, environment, deadline, phase,
                    *, collect_errors=False):
    jobs = parallel_jobs()
    while True:
        emit('[parallelism] '+json.dumps({'phase': phase, 'jobs': jobs, 'link_jobs': 1}))
        # Validate every independent changed object, so one compiler error does
        # not hide errors in another file until the next hosted build.
        failure_limit = ['-k', '0'] if collect_errors else []
        result = run([str(python), str(autoninja), '-C', 'out/Nullnium', '-j', str(jobs),
                      *failure_limit, *targets],
                     phase=phase, disk_path=source, cwd=source, env=environment,
                     policy=Policy(deadline_epoch=deadline), compact=True)
        if result.reason != 'memory_pressure' or jobs == 1:
            return result
        if cache := shutil.which('sccache'):
            # The server can outlive Siso. Drain it before lowering concurrency.
            stopped = run([cache, '--stop-server'], phase='cache-memory-recovery',
                          disk_path=source, env=environment,
                          policy=Policy(timeout_seconds=45, deadline_epoch=deadline,
                                        minimum_disk_gib=0, memory_floor_gib=0))
            if stopped.code:
                return stopped
        jobs = max(1, jobs//2)
        emit('::warning::Retrying unfinished compile edges with fewer jobs after sustained memory pressure')


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('workspace', type=Path)
    parser.add_argument('--stage', choices=['all', 'generate', 'webui', 'bridge', 'precheck', 'compile'], default='all')
    args = parser.parse_args(argv)
    source = args.workspace.resolve()/'src'
    depot = args.workspace.resolve()/'depot_tools'
    python = python_executable(depot)
    environment = dict(os.environ)
    environment.update(PATH=os.pathsep.join([str(depot), str(python.parent),
                       str(python.parent/'Scripts'), environment.get('PATH', '')]),
                       DEPOT_TOOLS_UPDATE='0', DEPOT_TOOLS_WIN_TOOLCHAIN='0')
    output = source/'out/Nullnium'
    gn, autoninja = depot/'gn.py', depot/'autoninja.py'
    epoch = float(os.environ.get('NULLNIUM_BUILD_EPOCH', time.time()))
    deadline = epoch+345*60
    if args.stage in {'all', 'generate'}:
        cache = shutil.which('sccache')
        if os.environ.get('GITHUB_ACTIONS') == 'true' and cache is None:
            raise RuntimeError('The configured compiler cache is missing')
        output.mkdir(parents=True, exist_ok=True)
        (output/'args.gn').write_text(settings(cache), encoding='utf-8')
        for command in ([str(python), str(gn), '--version'],
                        [str(python), str(gn), 'gen', 'out/Nullnium', '--check', '--fail-on-unused-args']):
            result = run(command, phase='generate', disk_path=source, cwd=source, env=environment,
                         policy=Policy(timeout_seconds=15*60, deadline_epoch=deadline))
            if result.code:
                return result.code
        if args.stage == 'generate':
            return 0
    if not (output/'build.ninja').is_file():
        raise RuntimeError('Chromium build files are missing; generate them before compilation')
    if args.stage in {'all', 'webui'}:
        transcript = output/'nullnium-webui.txt'
        labels = [f'//{directory}:{target}' for directory in WEBUI_DIRECTORIES
                  for target in ['build_ts', 'lint_ts']]
        result = run([str(python), str(gn), 'outputs', 'out/Nullnium', *labels],
                     phase='webui-target-discovery', disk_path=source, cwd=source, env=environment,
                     policy=Policy(timeout_seconds=15*60, deadline_epoch=deadline), transcript_path=transcript)
        if result.code:
            return result.code
        targets = webui_targets(transcript.read_text(encoding='utf-8').splitlines(), include_lint=True)
        result = compile_targets(python, autoninja, targets, source, environment, deadline, 'webui-types-and-eslint')
        if result.code:
            return result.code
        if args.stage == 'webui':
            return 0
    if args.stage in {'all', 'bridge'}:
        transcript = output/'nullnium-hash-bridge.txt'
        result = run([str(python), str(gn), 'outputs', 'out/Nullnium', 'nullnium/download_support.cc'],
                     phase='hash-bridge-target-discovery', disk_path=source, cwd=source, env=environment,
                     policy=Policy(timeout_seconds=15*60, deadline_epoch=deadline), transcript_path=transcript)
        if result.code:
            return result.code
        targets = object_targets(transcript.read_text(encoding='utf-8').splitlines(),
                                 required_basename='download_support')
        result = compile_targets(python, autoninja, targets, source, environment, deadline, 'hash-bridge')
        if result.code:
            return result.code
        if args.stage == 'bridge':
            return 0
    if args.stage in {'all', 'precheck'}:
        transcript = output/'nullnium-objects.txt'
        result = run([str(python), str(gn), 'outputs', 'out/Nullnium', *changed_cpp_sources(),
                      *(f'//{directory}:build_ts' for directory in WEBUI_DIRECTORIES)],
                     phase='changed-source-discovery', disk_path=source, cwd=source, env=environment,
                     policy=Policy(timeout_seconds=15*60, deadline_epoch=deadline), transcript_path=transcript)
        if result.code:
            return result.code
        targets = precheck_targets(transcript.read_text(encoding='utf-8').splitlines())
        result = compile_targets(python, autoninja, targets, source, environment, deadline,
                                 'changed-sources', collect_errors=True)
        if result.code:
            return result.code
        if args.stage == 'precheck':
            return 0
    write_output('completed', 'false')
    components = REPOSITORY/'build/components'
    for name in (['nullnium-vpn.exe', 'nullnium-netstack.exe', 'nullnium_hashes.dll'] if os.name == 'nt'
                 else ['nullnium-vpn', 'nullnium-netstack', 'libnullnium_hashes.so']):
        shutil.copy2(components/name, output/name)
    targets = ['chrome', 'nullnium_tests']+([] if os.name == 'nt' else ['chrome_sandbox'])
    result = compile_targets(python, autoninja, targets, source, environment, deadline, 'chromium')
    if result.code:
        if destination := os.environ.get('GITHUB_STEP_SUMMARY'):
            with open(destination, 'a', encoding='utf-8') as summary:
                summary.write(f'\nChromium did not complete: `{result.reason}` (exit {result.code}). '
                              'No incomplete browser was packaged. A bounded compiler cache is saved for a later manual run.\n')
        return result.code
    test = output/('nullnium_tests.exe' if os.name == 'nt' else 'nullnium_tests')
    result = run([str(test), '--test-launcher-jobs=1'], phase='browser-unit-tests', disk_path=source,
                 cwd=output, env=environment, policy=Policy(timeout_seconds=2*60, deadline_epoch=epoch+347*60))
    if result.code:
        return result.code
    write_output('completed', 'true')
    return 0


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')
    raise SystemExit(main())
