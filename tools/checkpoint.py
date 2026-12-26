"""Bounded, timestamp-preserving Ninja checkpoints for free hosted runners."""
import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import shutil
import time
import zipfile

from cache_diagnostics import inventory

REPOSITORY = Path(__file__).resolve().parents[1]
FORMAT = 'ninja-v2'
MAX_BYTES = 4_400_000_000  # Two platforms stay below the repository's free allowance.
MAX_EXPANDED_BYTES = 32 * 1024**3
MAX_FILES = 250000
CHUNK_BYTES = 64 * 1024**2
INPUT_EPOCH_NS = 946684800 * 10**9
FINAL_FILES = {'chrome', 'chrome.exe', 'chrome.dll', 'chrome_elf.dll', 'chrome_sandbox',
               'nullnium-vpn', 'nullnium-vpn.exe', 'nullnium-netstack', 'nullnium-netstack.exe',
               'nullnium_hashes.dll', 'libnullnium_hashes.so'}


def output(name, value):
    if destination := os.environ.get('GITHUB_OUTPUT'):
        with open(destination, 'a', encoding='utf-8') as stream:
            stream.write(f'{name}={value}\n')


def compatibility(workspace, rid, repository=REPOSITORY):
    digest = hashlib.sha256()
    files = [repository/'chromium.lock.json', repository/'tools/build_chromium.py']
    for directory in ['chromium', 'patches']:
        files.extend(path for path in (repository/directory).rglob('*') if path.is_file())
    for path in sorted(files):
        digest.update(path.relative_to(repository).as_posix().encode()+b'\0'+path.read_bytes()+b'\0')
    image = os.environ.get('ImageVersion', '')
    if os.environ.get('GITHUB_ACTIONS') == 'true' and not image:
        raise RuntimeError('The hosted runner image version is missing')
    # Workspace path is intentionally excluded: checkpoints store paths relative
    # to the workspace root, so they are valid on any volume/path as long as the
    # source/toolchain image is unchanged.
    digest.update(json.dumps([FORMAT, rid, image]).encode())
    return digest.hexdigest()


def safe_path(root, name):
    relative = PurePosixPath(name)
    if not name or relative.is_absolute() or '..' in relative.parts or ':' in name or '\\' in name:
        raise ValueError('Unsafe checkpoint member')
    destination = root.joinpath(*relative.parts)
    if not destination.resolve().is_relative_to(root.resolve()):
        raise ValueError('Checkpoint member escapes its root')
    return destination


def clear_archives(directory):
    # Only this explicitly named directory's own archive files are removed.
    for path in directory.iterdir() if directory.is_dir() else []:
        if path.is_symlink() or path.is_dir():
            raise ValueError('Unexpected checkpoint directory entry')
        if path.name == 'manifest.json' or path.name.startswith('chunk-') and path.suffix == '.zip':
            path.unlink()
        else:
            raise ValueError('Unexpected checkpoint file')


def normalize_inputs(roots):
    count = 0
    for root in roots:
        root = root.resolve()
        for directory, folders, files in os.walk(root, followlinks=False):
            current = Path(directory)
            folders[:] = [name for name in folders if name not in {'.git', '.cipd', '__pycache__'}
                          and not (current == root and name == 'out')
                          and not (current/name).is_symlink()
                          and not (getattr(current/name, 'is_junction', lambda: False)())]
            for name in files:
                path = current/name
                if path.is_symlink() or not path.is_file():
                    continue
                os.utime(path, ns=(INPUT_EPOCH_NS, INPUT_EPOCH_NS))
                count += 1
                if count % 25000 == 0:
                    print('[checkpoint] normalized_inputs='+str(count), flush=True)
    print('[checkpoint] normalized_inputs='+str(count), flush=True)


def candidates(out, cache, baseline=None):
    logged = {}
    log = out/'.ninja_log'
    if log.is_file():
        for line in log.read_text(encoding='utf-8', errors='replace').splitlines():
            fields = line.split('\t')
            if len(fields) != 5:
                continue
            name = fields[3].replace('\\', '/')
            try:
                path = safe_path(out, name)
            except ValueError:
                continue  # Ninja can also log outputs outside this output tree.
            if path.name in FINAL_FILES or path.suffix in {'.pdb', '.dmp'} or path.is_symlink():
                continue
            if path.is_file():
                logged['out/'+path.relative_to(out).as_posix()] = path
    # Carry forward unchanged older outputs even if Ninja recompacted its log.
    # A source/config change already selects a different checkpoint identity.
    for name, saved in (baseline or {}).get('files', {}).items():
        if name.startswith('out/') and name not in logged:
            path = safe_path(out, name[4:])
            if path.is_file() and not path.is_symlink():
                info = path.stat()
                if (info.st_size == saved['size'] and info.st_mtime_ns == saved['mtime_ns']
                        and stat.S_IMODE(info.st_mode) == saved['mode']):
                    logged[name] = path
    # Metadata and generated dependencies precede compiled objects. Older
    # completed outputs remain useful across consecutive manual resumes.
    for name in ['.ninja_log', '.ninja_deps']:
        if (out/name).is_file():
            yield 'out/'+name, out/name
    for name, path in sorted(logged.items(), key=lambda pair: (
            0 if pair[0].startswith('out/gen/') else 1, pair[1].stat().st_mtime_ns, pair[0])):
        yield name, path
    # The 8G compiler cache is local. Persist entries only after output files
    # have had priority within the shared, measured checkpoint storage budget.
    if cache.is_dir():
        for directory, folders, files in os.walk(cache, followlinks=False):
            folders[:] = [name for name in folders if not (Path(directory)/name).is_symlink()]
            for name in sorted(files):
                path = Path(directory)/name
                if path.is_file() and not path.is_symlink():
                    yield 'sccache/'+path.relative_to(cache).as_posix(), path


def write_chunk(archive, records):
    members = {}
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=1,
                         allowZip64=True, strict_timestamps=False) as stream:
        for member, path, info in records:
            stream.write(path, member)
            members[member] = {'size': info.st_size, 'mtime_ns': info.st_mtime_ns,
                               'mode': stat.S_IMODE(info.st_mode)}
    return members


def pack(out, cache, destination, identity, *, limit=MAX_BYTES, seconds=180):
    destination.mkdir(parents=True, exist_ok=True)
    clear_archives(destination)
    deadline = time.monotonic()+seconds
    base = destination.with_name(destination.name+'-base')
    baseline = None
    if (base/'manifest.json').is_file():
        baseline = json.loads((base/'manifest.json').read_text(encoding='utf-8'))
        if baseline['identity'] != identity or baseline['format'] != FORMAT:
            raise RuntimeError('Retained checkpoint identity differs')
    manifest = {'format': FORMAT, 'identity': identity, 'chunks': [], 'files': {}, 'partial': False}
    used = expanded = serial = reused = 0
    reasons = set()
    reserve = min(64*1024**2, limit//8)

    def next_archive():
        nonlocal serial
        path = destination/f'chunk-{serial:05d}.zip'
        serial += 1
        return path

    def accept(archive, members):
        nonlocal used, expanded
        size = archive.stat().st_size
        raw = sum(value['size'] for value in members.values())
        reason = ('compressed_size_limit' if used+size+reserve > limit else
                  'expanded_size_limit' if expanded+raw > MAX_EXPANDED_BYTES else
                  'file_limit' if len(manifest['files'])+len(members) > MAX_FILES else None)
        if reason:
            archive.unlink()
            reasons.add(reason)
            return False
        used += size
        expanded += raw
        manifest['chunks'].append(archive.name)
        manifest['files'].update(members)
        print('[checkpoint] '+json.dumps({'files': len(manifest['files']), 'compressed_bytes': used,
                                          'expanded_bytes': expanded}), flush=True)
        return True

    # Retain unchanged compressed chunks verbatim instead of recompressing all
    # previous work on every run. ZIP CRC and exact per-file mtimes are retained.
    if baseline:
        for name in baseline['chunks']:
            if time.monotonic() >= deadline:
                reasons.add('time_limit')
                break
            old = safe_path(base, name)
            with zipfile.ZipFile(old) as stream:
                names = [entry.filename for entry in stream.infolist()]
            members = {}
            for member in names:
                saved = baseline['files'][member]
                root, relative = (out, member[4:]) if member.startswith('out/') else (cache, member[8:])
                path = safe_path(root, relative)
                if not path.is_file() or path.is_symlink():
                    break
                info = path.stat()
                if (info.st_size != saved['size'] or info.st_mtime_ns != saved['mtime_ns']
                        or stat.S_IMODE(info.st_mode) != saved['mode']):
                    break
                members[member] = saved
            if len(members) == len(names):
                archive = next_archive()
                try:
                    os.link(old, archive)
                except OSError:
                    shutil.copyfile(old, archive)
                if not accept(archive, members):
                    break
                reused += 1
    current, current_bytes = [], 0
    pending = deque()
    scheduled = set(manifest['files'])
    with ThreadPoolExecutor(max_workers=2) as executor:
        def submit():
            nonlocal current, current_bytes
            if current:
                archive = next_archive()
                pending.append((archive, executor.submit(write_chunk, archive, current)))
                current, current_bytes = [], 0

        def receive():
            archive, future = pending.popleft()
            return accept(archive, future.result())

        for member, path in candidates(out, cache, baseline):
            if member in scheduled:
                continue
            if time.monotonic() >= deadline or len(scheduled) >= MAX_FILES:
                reasons.add('time_limit' if time.monotonic() >= deadline else 'file_limit')
                break
            info = path.stat()
            if info.st_size > 512*1024**2:
                reasons.add('oversized_file')
                continue
            if current and current_bytes+info.st_size > CHUNK_BYTES:
                submit()
                if len(pending) >= 2 and not receive():
                    break
            current.append((member, path, info))
            scheduled.add(member)
            current_bytes += info.st_size
        submit()
        while pending:
            receive()
    manifest['partial'] = bool(reasons)
    manifest['partial_reasons'] = sorted(reasons)
    manifest['reused_chunks'] = reused
    manifest['inventory'] = inventory(manifest)
    previous_outputs = {name for name in (baseline or {}).get('files', {}) if name.startswith('out/')}
    missing = sorted(previous_outputs-set(manifest['files']))
    manifest['coverage'] = {'previous_outputs': len(previous_outputs), 'missing_previous_outputs': len(missing),
                            'missing_examples': missing[:10]}
    manifest['upload_eligible'] = not missing
    manifest['compressed_bytes'] = used
    manifest['expanded_bytes'] = expanded
    manifest['examined_files'] = len(scheduled)
    data = json.dumps(manifest, separators=(',', ':'))
    if used+len(data.encode()) > limit:
        raise RuntimeError('Checkpoint manifest exceeds the storage budget')
    (destination/'manifest.json').write_text(data, encoding='utf-8')
    populated = bool(manifest['chunks']) and manifest['upload_eligible']
    output('populated', str(populated).lower())
    output('bytes', used+len(data.encode()))
    output('regression', str(bool(missing)).lower())
    print('[checkpoint] saved '+json.dumps({key: value for key, value in manifest.items()
                                          if key not in {'files', 'chunks'}}), flush=True)
    return manifest


def restore(directory, out, cache, identity):
    if not (directory/'manifest.json').is_file():
        print('[checkpoint] No previous checkpoint.', flush=True)
        return 0
    manifest = json.loads((directory/'manifest.json').read_text(encoding='utf-8'))
    if manifest['format'] != FORMAT or manifest['identity'] != identity:
        raise RuntimeError('Checkpoint input/toolchain identity differs')
    if len(manifest['files']) > MAX_FILES or manifest['expanded_bytes'] > MAX_EXPANDED_BYTES:
        raise ValueError('Checkpoint expands beyond its limit')
    seen = set()
    expanded = 0
    for name in manifest['chunks']:
        archive = safe_path(directory, name)
        if archive.parent != directory or not name.startswith('chunk-') or archive.suffix != '.zip':
            raise ValueError('Unexpected checkpoint archive')
        with zipfile.ZipFile(archive) as stream:
            for info in stream.infolist():
                member = info.filename
                if member in seen or member not in manifest['files'] or info.is_dir():
                    raise ValueError('Unexpected or duplicate checkpoint member')
                seen.add(member)
                saved = manifest['files'][member]
                if info.file_size != saved['size'] or stat.S_ISLNK(info.external_attr >> 16):
                    raise ValueError('Unexpected checkpoint member size/type')
                expanded += info.file_size
                if expanded > MAX_EXPANDED_BYTES:
                    raise ValueError('Checkpoint expansion limit exceeded')
                if member.startswith('out/'):
                    target = safe_path(out, member[4:])
                elif member.startswith('sccache/'):
                    target = safe_path(cache, member[8:])
                else:
                    raise ValueError('Unexpected checkpoint namespace')
                target.parent.mkdir(parents=True, exist_ok=True)
                with stream.open(info) as source, target.open('wb') as destination:
                    while block := source.read(1024*1024):
                        destination.write(block)
                os.chmod(target, saved['mode'])
                # ZIP's DOS timestamps lose subsecond precision. Ninja's deps
                # database requires the original output mtime, down to ns.
                os.utime(target, ns=(saved['mtime_ns'], saved['mtime_ns']))
        print('[checkpoint] restored_files='+str(len(seen)), flush=True)
    if seen != set(manifest['files']):
        raise ValueError('Checkpoint is incomplete or corrupt')
    print('[checkpoint] restored '+str(len(seen))+' files; partial='+str(manifest['partial']), flush=True)
    # Preserve the original chunks for incremental packing and coverage checks.
    # Move only explicitly validated files within the same known parent, never
    # a computed directory tree (particularly important on Windows).
    base = directory.with_name(directory.name+'-base')
    parent = directory.resolve().parent
    if directory.is_symlink() or base.is_symlink() or base.resolve().parent != parent:
        raise ValueError('Checkpoint base escaped its parent')
    base.mkdir(exist_ok=True)
    clear_archives(base)
    for path in list(directory.iterdir()):
        if path.resolve().parent != directory.resolve() or path.is_symlink() or not path.is_file():
            raise ValueError('Unexpected retained checkpoint entry')
        path.rename(base/path.name)
    return len(seen)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('stage', choices=['identity', 'restore', 'pack'])
    parser.add_argument('workspace', type=Path)
    parser.add_argument('rid', choices=['win-x64', 'linux-x64'])
    args = parser.parse_args()
    workspace = args.workspace.resolve()
    identity = compatibility(workspace, args.rid)
    out = workspace/'src/out/Nullnium'
    cache = Path(os.environ['SCCACHE_DIR']).resolve()
    directory = REPOSITORY/'build/checkpoint'
    if args.stage == 'identity':
        output('compatibility', identity)
        print('[checkpoint] compatibility='+identity)
    elif args.stage == 'restore':
        normalize_inputs([workspace/'src', workspace/'depot_tools'])
        restored = restore(directory, out, cache, identity)
        if restored and (destination := os.environ.get('GITHUB_ENV')):
            with open(destination, 'a', encoding='utf-8') as stream:
                stream.write('NULLNIUM_CHECKPOINT_RESTORED=true\n')
    else:
        pack(out, cache, directory, identity)


if __name__ == '__main__':
    main()
