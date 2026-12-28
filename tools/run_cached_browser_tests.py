"""Run the real checkpointed Windows tests without fetching Chromium again."""
import argparse
import os
from pathlib import Path

from process_runner import Policy, run


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('workspace', type=Path)
    args = parser.parse_args()
    if os.name != 'nt' or os.environ.get('GITHUB_ACTIONS') != 'true':
        raise RuntimeError('Cached browser tests require a disposable Windows Actions runner')
    out = args.workspace.resolve()/'src/out/Nullnium'
    test = out/'nullnium_tests.exe'
    if not test.is_file() or not (out/'nullnium_hashes.dll').is_file():
        raise RuntimeError('The compiled test executable or hash DLL is missing; no cold browser build will be started')
    summary = Path(__file__).resolve().parents[1]/'build/browser-test-results.json'
    summary.parent.mkdir(parents=True, exist_ok=True)
    result = run([str(test), '--test-launcher-jobs=1', '--test-launcher-summary-output='+str(summary)],
                 phase='browser-unit-tests', cwd=out, disk_path=out,
                 policy=Policy(timeout_seconds=120))
    return result.code


if __name__ == '__main__':
    raise SystemExit(main())
