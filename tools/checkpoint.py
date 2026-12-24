"""Bounded, timestamp-preserving Ninja checkpoints for free hosted runners."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import time
import zipfile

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


def candidates(out, cache):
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


def pack(out, cache, destination, identity, *, limit=MAX_BYTES, seconds=180):
    destination.mkdir(parents=True, exist_ok=True)
    clear_archives(destination)
    deadline = time.monotonic()+seconds
    manifest = {'format': FORMAT, 'identity': identity, 'chunks': [], 'files': {}, 'partial': False}
    used = expanded = processed = 0
    current = []
    current_bytes = 0

    def flush():
        nonlocal used, expanded, current, current_bytes
        if not current:
            return True
        name = f'chunk-{len(manifest["chunks"]):05d}.zip'
        archive = destination/name
        members = {}
        with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=1,
                             allowZip64=True, strict_timestamps=False) as stream:
            for member, path, info in current:
                stream.write(path, member)
                members[member] = {'size': info.st_size, 'mtime_ns': info.st_mtime_ns,
                                   'mode': stat.S_IMODE(info.st_mode)}
        size = archive.stat().st_size
        # Manifest and the outer Actions cache archive need a little overhead.
        if used+size+min(64*1024**2, limit//8) > limit:
            archive.unlink()
            return False
        used += size
        expanded += current_bytes
        manifest['chunks'].append(name)
        manifest['files'].update(members)
        current, current_bytes = [], 0
        print('[checkpoint] '+json.dumps({'files': len(manifest['files']), 'compressed_bytes': used,
                                          'expanded_bytes': expanded}), flush=True)
        return True

    for member, path in candidates(out, cache):
        if time.monotonic() >= deadline or len(manifest['files'])+len(current) >= MAX_FILES:
            manifest['partial'] = True
            break
        info = path.stat()
        if info.st_size > 512 * 1024**2:
            manifest['partial'] = True
            continue
        if expanded+current_bytes+info.st_size > MAX_EXPANDED_BYTES:
            manifest['partial'] = True
            break
        if current and current_bytes+info.st_size > CHUNK_BYTES and not flush():
            manifest['partial'] = True
            current = []
            break
        current.append((member, path, info))
        current_bytes += info.st_size
        processed += 1
    if not flush():
        manifest['partial'] = True
    manifest['compressed_bytes'] = used
    manifest['expanded_bytes'] = expanded
    manifest['examined_files'] = processed
    data = json.dumps(manifest, separators=(',', ':'))
    if used+len(data.encode()) > limit:
        raise RuntimeError('Checkpoint manifest exceeds the storage budget')
    (destination/'manifest.json').write_text(data, encoding='utf-8')
    populated = bool(manifest['chunks'])
    output('populated', str(populated).lower())
    output('bytes', used+len(data.encode()))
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
    clear_archives(directory)  # The extracted files now hold the checkpoint.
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
