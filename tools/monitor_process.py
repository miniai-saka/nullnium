"""CLI resource monitoring wrapper for long Actions steps."""
import argparse
from pathlib import Path
import sys

from process_runner import Policy, run


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--phase', required=True)
    parser.add_argument('--disk-path', type=Path, default=Path.cwd())
    parser.add_argument('--timeout-minutes', type=float, default=90)
    parser.add_argument('--minimum-disk-gib', type=float, default=8)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command:
        parser.error('a child command is required after --')
    if args.minimum_disk_gib < 0:
        parser.error('minimum disk must not be negative')
    return run(command, phase=args.phase, disk_path=args.disk_path,
               policy=Policy(timeout_seconds=args.timeout_minutes*60,
                             minimum_disk_gib=args.minimum_disk_gib)).code


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')
    raise SystemExit(main())
