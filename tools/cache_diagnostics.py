"""Explain real Chromium checkpoint reuse without replacing remote caches."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess

from depot_tools import python_executable

REPOSITORY = Path(__file__).resolve().parents[1]


def report(destination, stage, data):
    label = '' if stage == 'inventory' else stage+'='
    print('[cache-diagnostic] '+label+json.dumps(data), flush=True)
    # A small, bounded artifact can be read while the long compile is running.
    # Full manifests, compiler commands and explain traces stay on the runner.
    with (destination/'summary.jsonl').open('a', encoding='utf-8') as stream:
        stream.write(json.dumps({'stage': stage, 'data': data})+'\n')


def group(name):
    if name.startswith('sccache/'):
        return 'sccache'
    if name.startswith('out/gen/'):
        return 'generated'
    if name.startswith('out/obj/') and Path(name).suffix in {'.obj', '.o'}:
        return 'objects'
    if name in {'out/.ninja_log', 'out/.ninja_deps'}:
        return 'ninja_metadata'
    return 'other_outputs'


def inventory(manifest):
    result = {}
    for name, data in manifest['files'].items():
        record = result.setdefault(group(name), {'files': 0, 'bytes': 0})
        record['files'] += 1
        record['bytes'] += data['size']
    return result


def log_entries(path):
    entries = {}
    if path.is_file():
        for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
            values = line.split('\t')
            if len(values) == 5:
                entries[values[3].replace('\\', '/')] = {'mtime': values[2], 'command_hash': values[4]}
    return entries


def explain_reason(line):
    if 'ninja explain:' not in line:
        return None
    text = line.split('ninja explain:', 1)[1].strip()
    if 'depfile ' in text and 'is missing' in text:
        return 'missing_depfile'
    for needle, name in [('command line changed', 'command_changed'),
                         ('command line not found', 'command_not_recorded'),
                         ('deps for', 'dependency_database'), ('deps log', 'dependency_database'),
                         ('older than', 'input_newer'), ('does not exist', 'missing_output'),
                         ("doesn't exist", 'missing_output'),
                         ('is dirty', 'propagated_dirty')]:
        if needle in text:
            return name
    return 'other'


def cache_counts(data):
    stats = data['stats']
    def count(value):
        if isinstance(value, dict):
            # sccache contains both counts and adv_counts for the same calls.
            value = value.get('counts', value)
            return sum(number for number in value.values() if isinstance(number, (int, float)))
        return value if isinstance(value, (int, float)) else 0
    return {'requests': stats.get('compile_requests', 0),
            'hits': count(stats.get('cache_hits', 0)), 'misses': count(stats.get('cache_misses', 0)),
            'uncacheable': stats.get('requests_not_cacheable', 0),
            'reasons': stats.get('not_cached', {})}


def capture(command, *, cwd, env, seconds=180):
    try:
        result = subprocess.run([str(value) for value in command], cwd=cwd, env=env,
                                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=seconds)
    except subprocess.TimeoutExpired as error:
        def decode(value):
            return value.decode('utf-8', errors='replace') if isinstance(value, bytes) else value or ''
        return 124, decode(error.stdout)+'\n'+decode(error.stderr)
    return result.returncode, result.stdout+'\n'+result.stderr


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('stage', choices=['inventory', 'baseline', 'explain', 'probe'])
    parser.add_argument('workspace', type=Path)
    args = parser.parse_args()
    source = args.workspace.resolve()/'src'
    out = source/'out/Nullnium'
    destination = REPOSITORY/'build/diagnostics'
    destination.mkdir(parents=True, exist_ok=True)
    if args.stage == 'inventory':
        path = REPOSITORY/'build/checkpoint/manifest.json'
        if not path.is_file():
            raise RuntimeError('No compatible remote checkpoint was found; no cold diagnostic build will be started')
        manifest = json.loads(path.read_text(encoding='utf-8'))
        summary = {'identity': manifest['identity'], 'partial': manifest['partial'],
                   'inventory': inventory(manifest), 'compressed_bytes': manifest['compressed_bytes']}
        report(destination, 'inventory', summary)
        (destination/'manifest-before.json').write_text(json.dumps(manifest), encoding='utf-8')
        return
    if args.stage == 'baseline':
        manifest = json.loads((destination/'manifest-before.json').read_text(encoding='utf-8'))
        names = [name[4:] for name in manifest['files'] if group(name) == 'objects']
        names.sort(key=lambda name: (0 if name.endswith(('/download_support.obj', '/download_support.o')) else 1, name))
        entries = log_entries(out/'.ninja_log')
        baseline = {'entries': {name: entries.get(name) for name in names[:8]},
                    'files': {name: {'size': (out/name).stat().st_size, 'mtime_ns': (out/name).stat().st_mtime_ns}
                              for name in names[:8] if (out/name).is_file()}}
        (destination/'baseline.json').write_text(json.dumps(baseline), encoding='utf-8')
        report(destination, 'baseline', baseline)
        return
    depot = args.workspace.resolve()/'depot_tools'
    python = python_executable(depot)
    environment = dict(os.environ)
    environment.update(PATH=os.pathsep.join([str(depot), str(python.parent), str(python.parent/'Scripts'),
                                            environment.get('PATH', '')]), DEPOT_TOOLS_UPDATE='0', DEPOT_TOOLS_WIN_TOOLCHAIN='0')
    ninja = source/'third_party/ninja'/('ninja.exe' if os.name == 'nt' else 'ninja')
    baseline = json.loads((destination/'baseline.json').read_text(encoding='utf-8'))
    # A full Chrome plan traverses hundreds of thousands of Windows headers.
    # Probe restored objects directly so diagnostics stay within a few minutes.
    targets = list(baseline['entries'])
    if not targets:
        raise RuntimeError('The checkpoint has no restored C++ objects to diagnose')
    code, text = capture([ninja, '-C', out, '-n', '-d', 'explain', *targets],
                         cwd=source, env=environment)
    reasons = Counter()
    samples = {}
    for line in text.splitlines():
        reason = explain_reason(line)
        if reason:
            reasons[reason] += 1
            examples = samples.setdefault(reason, [])
            if len(examples) < 4:
                examples.append(line[:700])
    report(destination, 'dry_run', {'code': code, 'targets': targets,
          'reasons': dict(reasons), 'samples': samples})
    # The full trace stays ephemeral; CI publishes only bounded examples.
    (destination/'ninja-explain.txt').write_text(text, encoding='utf-8')
    if code:
        print(text[-5000:], flush=True)
        raise RuntimeError('Ninja could not plan the restored build')
    compiler = source/'third_party/llvm-build/Release+Asserts/bin'/('clang-cl.exe' if os.name == 'nt' else 'clang++')
    if compiler.is_file():
        with compiler.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        report(destination, 'toolchain', {'compiler_sha256': digest, 'image': os.environ.get('ImageVersion'),
                                          'source_root': str(source), 'compiler': str(compiler)})
    target = next((name for name in baseline['entries'] if name.endswith('/download_support.obj') or name.endswith('/download_support.o')), None)
    if not target:
        raise RuntimeError('The checkpoint has no hash bridge object to probe safely')
    commands_code, commands = capture([ninja, '-C', out, '-t', 'commands', target], cwd=source, env=environment)
    relevant = [line for line in commands.splitlines() if target in line.replace('\\', '/') and 'clang' in line.lower()]
    report(destination, 'command', {'code': commands_code, 'target': target,
          'sha256': hashlib.sha256('\n'.join(relevant).encode()).hexdigest(), 'previous_ninja': baseline['entries'][target]})
    if args.stage == 'explain':
        return
    import shutil
    cache = shutil.which('sccache')
    if not cache:
        raise RuntimeError('sccache is missing')
    def stats():
        result = subprocess.run([cache, '--show-stats', '--stats-format=json'], cwd=source, env=environment,
                                capture_output=True, text=True, check=True, timeout=30)
        return cache_counts(json.loads(result.stdout))
    previous = stats()
    for attempt in range(2):
        path = (out/target).resolve()
        if not path.is_relative_to(out.resolve()) or path.suffix not in {'.obj', '.o'}:
            raise ValueError('Probe output escaped the disposable runner output directory')
        # This is a disposable, restored local object. Remote caches are never
        # changed by this diagnostic; Ninja recreates the object and deps.
        path.unlink(missing_ok=True)
        code, transcript = capture([python, depot/'autoninja.py', '-C', 'out/Nullnium', '-j', '1', target],
                                   cwd=source, env=environment, seconds=240)
        current = stats()
        report(destination, 'compile_probe', {'attempt': attempt+1, 'code': code,
              'delta': {key: current[key]-previous[key] for key in ['requests', 'hits', 'misses', 'uncacheable']},
              'reasons': current['reasons'], 'new_ninja': log_entries(out/'.ninja_log').get(target)})
        if code:
            print(transcript[-5000:], flush=True)
            raise RuntimeError('A bounded C++ cache probe failed')
        if attempt == 1 and current['hits'] == previous['hits']:
            raise RuntimeError('Repeated actual C++ compilation did not hit sccache')
        previous = current
    print('Cache diagnostic completed without replacing any remote checkpoint.', flush=True)


if __name__ == '__main__':
    main()
