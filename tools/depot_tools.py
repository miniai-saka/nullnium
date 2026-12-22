"""Bootstrap the pinned depot_tools checkout without updating its revision."""
import os
from pathlib import Path
import subprocess

IS_WINDOWS = os.name == 'nt'


def python_executable(depot: Path) -> Path:
    depot = depot.resolve()
    marker = depot / 'python3_bin_reldir.txt'
    if not marker.is_file():
        raise RuntimeError('depot_tools Python is not initialized: run tools/fetch_chromium.py first')
    relative = Path(marker.read_text(encoding='utf-8').strip().replace('\\', '/'))
    executable = (depot / relative / ('python3.exe' if IS_WINDOWS else 'python3')).resolve()
    if relative.is_absolute() or not executable.is_relative_to(depot) or not executable.is_file():
        raise RuntimeError('depot_tools Python initialization does not point to an installed interpreter')
    return executable


def bootstrap(depot: Path) -> Path:
    depot = depot.resolve()
    environment = dict(os.environ)
    environment.update(DEPOT_TOOLS_UPDATE='0', DEPOT_TOOLS_BOOTSTRAP_PYTHON3='1')
    # gclient can run with VPython while GN/autoninja still lack their Python.
    # Bootstrap explicitly even though automatic repository updates are disabled.
    command = ([str(depot / 'bootstrap/win_tools.bat')] if IS_WINDOWS
               else ['bash', str(depot / 'ensure_bootstrap')])
    print('Bootstrapping pinned depot_tools Python', flush=True)
    subprocess.run(command, cwd=depot, env=environment, check=True)
    executable = python_executable(depot)
    subprocess.run([str(executable), '--version'], cwd=depot, env=environment, check=True)
    return executable
