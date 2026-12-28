"""Repair missing checked-in MC payloads and compile the Windows RC early."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil

from cache_diagnostics import report
from checkpoint import safe_path
from depot_tools import python_executable
from process_runner import Policy, run

REPOSITORY = Path(__file__).resolve().parents[1]
RESOURCE_TARGET = 'obj/chrome/common/win/eventlog_provider/eventlog_messages.res'


def restore_message_payloads(source, out):
    # Chromium's message_compiler.py copies whole checked-in MC directories,
    # while message_compiler.gni declares only the header and RC as outputs.
    # Older log-based checkpoints therefore omitted their unlogged BIN files.
    canonical = source/'third_party/win_build_output/mc'
    if not canonical.is_dir():
        raise RuntimeError('The pinned Chromium message compiler outputs are missing')
    generated_roots = ['gen']
    if out.is_dir():
        generated_roots += [child.name+'/gen' for child in out.iterdir()
                            if child.is_dir() and not child.is_symlink()
                            and not getattr(child, 'is_junction', lambda: False)()
                            and (child/'gen').is_dir()]
    copied = []
    checked = set()
    matched = 0
    for rc in sorted(canonical.rglob('*.rc')):
        if rc.is_symlink():
            raise ValueError('A canonical resource script is a link')
        relative = rc.parent.relative_to(canonical).as_posix()
        expected_rc = rc.read_bytes().replace(b'\r\n', b'\n')
        for generated in generated_roots:
            prefix = generated+'/'+relative+'/'
            restored_rc = safe_path(out, prefix+rc.name)
            if not restored_rc.is_file():
                continue  # A cold build lets Ninja run the normal MC action.
            if restored_rc.read_bytes().replace(b'\r\n', b'\n') != expected_rc:
                raise RuntimeError('The restored resource script differs from the pinned MC output: '+prefix+rc.name)
            matched += 1
            for payload in sorted(rc.parent.iterdir()):
                if payload.suffix.lower() != '.bin' or not payload.is_file():
                    continue
                if payload.is_symlink():
                    raise ValueError('A canonical message payload is a link')
                member = prefix+payload.name
                if member in checked:
                    continue
                checked.add(member)
                target = safe_path(out, member)
                data = payload.read_bytes()
                if target.exists():
                    if not target.is_file() or target.is_symlink() or target.read_bytes() != data:
                        raise RuntimeError('An existing message payload differs from the pinned output: '+member)
                    continue
                shutil.copy2(payload, target)
                if target.read_bytes() != data:
                    raise RuntimeError('Copying the pinned message payload failed: '+member)
                copied.append({'path': member, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
    return {'matched_scripts': matched, 'checked_payloads': len(checked), 'restored_payloads': copied}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('workspace', type=Path)
    args = parser.parse_args()
    if os.name != 'nt':
        raise RuntimeError('The Windows resource precheck requires Windows')
    workspace = args.workspace.resolve()
    source, depot = workspace/'src', workspace/'depot_tools'
    out = source/'out/Nullnium'
    diagnostics = REPOSITORY/'build/diagnostics'
    diagnostics.mkdir(parents=True, exist_ok=True)
    report(diagnostics, 'windows_resources', restore_message_payloads(source, out))
    python = python_executable(depot)
    environment = dict(os.environ)
    environment.update(PATH=os.pathsep.join([str(depot), str(python.parent), str(python.parent/'Scripts'),
                                            environment.get('PATH', '')]),
                       DEPOT_TOOLS_UPDATE='0', DEPOT_TOOLS_WIN_TOOLCHAIN='0')
    # Recompile this small RC even if an older RES was restored. All work stays
    # inside the disposable runner's output tree; remote caches are untouched.
    safe_path(out, RESOURCE_TARGET).unlink(missing_ok=True)
    result = run([str(python), str(depot/'autoninja.py'), '-C', 'out/Nullnium', '-j', '2', RESOURCE_TARGET],
                 phase='windows-message-resources', disk_path=source, cwd=source, env=environment,
                 policy=Policy(timeout_seconds=8*60))
    report(diagnostics, 'windows_resource_precheck', {'target': RESOURCE_TARGET,
           'code': result.code, 'reason': result.reason, 'seconds': result.seconds})
    return result.code


if __name__ == '__main__':
    raise SystemExit(main())
