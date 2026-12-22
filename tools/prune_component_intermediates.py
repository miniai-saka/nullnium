"""Reclaim only generated component intermediates on an ephemeral hosted runner."""
import os
from pathlib import Path
import shutil

if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('NULLNIUM_RUNNER_ENVIRONMENT') != 'github-hosted':
    raise SystemExit('Intermediate cleanup is restricted to GitHub-hosted runners')
repository = Path(__file__).resolve().parents[1]
components = repository/'build/components'
if not (components/'licenses').is_dir() or not (components/'LICENSE').is_file():
    raise SystemExit('Preserve intermediates until component packaging and license collection succeed')
before = shutil.disk_usage(repository).free
for relative in ['vpn/bin', 'vpn/obj', 'hashes/target']:
    target = repository/relative
    if not target.exists():
        continue
    resolved = target.resolve(strict=True)
    if target.is_symlink() or resolved != target.absolute() or not resolved.is_relative_to(repository):
        raise SystemExit('Refusing to clean an unexpected intermediate directory')
    print('Removing generated intermediates: '+relative, flush=True)
    shutil.rmtree(resolved)
print(f'Reclaimed {(shutil.disk_usage(repository).free-before)/1024**2:.1f} MiB', flush=True)
