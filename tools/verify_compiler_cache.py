"""Fail early if generated C++ commands bypass the configured compiler cache."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

from depot_tools import python_executable
from build_chromium import object_targets
from cache_diagnostics import cache_counts


def total(value):
    if isinstance(value, dict):
        return sum(total(child) for child in value.values())
    return value if isinstance(value, (int, float)) else 0


def verify_statistics(data, restored=False):
    stats = data['stats']
    counts = cache_counts(data)
    hits, misses = counts['hits'], counts['misses']
    print('[sccache] '+json.dumps({'compile_requests': stats.get('compile_requests', 0),
                                  'cache_hits': hits, 'cache_misses': misses,
                                  'not_cacheable': stats.get('requests_not_cacheable', 0)}), flush=True)
    if hits+misses == 0 and (not restored or total(stats.get('compile_requests', 0)) > 0):
        print('[sccache-details] '+json.dumps(stats), flush=True)
        raise RuntimeError('The first C++ compile produced no cacheable requests; refusing a six-hour uncached build')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('workspace', type=Path)
    args = parser.parse_args()
    source = args.workspace.resolve()/'src'
    depot = args.workspace.resolve()/'depot_tools'
    python = python_executable(depot)
    targets = object_targets((source/'out/Nullnium/nullnium-hash-bridge.txt').read_text(encoding='utf-8').splitlines(),
                             required_basename='download_support')
    command = [str(python), str(depot/'ninja.py'), '-C', 'out/Nullnium', '-t', 'commands', *targets]
    result = subprocess.run(command, cwd=source, capture_output=True, text=True,
                            encoding='utf-8', errors='replace', timeout=90, check=True)
    lines = [line for line in result.stdout.splitlines()
             if any(target in line.replace('\\', '/') for target in targets)]
    if not any('sccache' in line.lower() and 'clang' in line.lower() for line in lines):
        raise RuntimeError('The generated C++ command does not include sccache')
    cache = shutil.which('sccache')
    if not cache:
        raise RuntimeError('sccache is missing')
    result = subprocess.run([cache, '--show-stats', '--stats-format=json'],
                            capture_output=True, text=True, timeout=30, check=True)
    verify_statistics(json.loads(result.stdout), os.environ.get('NULLNIUM_CHECKPOINT_RESTORED') == 'true')
    print('Ninja C++ command includes sccache; cache statistics verified.', flush=True)


if __name__ == '__main__':
    main()
