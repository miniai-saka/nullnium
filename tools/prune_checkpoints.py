"""Replace only this platform's managed checkpoint within the free quota."""
import argparse
import json
import os
import time
import urllib.parse
import urllib.request

from checkpoint import FORMAT, MAX_BYTES

REPOSITORY_LIMIT = 9_200_000_000  # Headroom for two concurrent bounded uploads.


def removal_plan(caches, rid, ref, required_bytes=MAX_BYTES):
    managed = f'nullnium-resume-{FORMAT}-'
    own = managed+rid+'-'
    remove = [entry for entry in caches if entry['key'].startswith(own) and entry['ref'] == ref]
    unrelated = sum(entry['size_in_bytes'] for entry in caches if not entry['key'].startswith(managed))
    # Reserve the full bound for BOTH platforms, including concurrent uploads.
    retained_other_refs = sum(entry['size_in_bytes'] for entry in caches
                              if entry['key'].startswith(own) and entry['ref'] != ref)
    other_platform = sum(entry['size_in_bytes'] for entry in caches
                         if entry['key'].startswith(managed) and not entry['key'].startswith(own))
    if unrelated+retained_other_refs+MAX_BYTES+max(MAX_BYTES, other_platform) > REPOSITORY_LIMIT:
        raise RuntimeError('Unrelated caches leave insufficient space in the free storage budget')
    # Keep existing generations when the new upload fits. Only make space in
    # this platform's own caches when necessary; never touch the other OS.
    total = sum(entry['size_in_bytes'] for entry in caches)
    reserve_other_growth = max(0, MAX_BYTES-other_platform)
    plan = []
    for entry in sorted(remove, key=lambda entry: entry.get('created_at', '')):
        if total+required_bytes+reserve_other_growth <= REPOSITORY_LIMIT:
            break
        plan.append(entry)
        total -= entry['size_in_bytes']
    if total+required_bytes+reserve_other_growth > REPOSITORY_LIMIT:
        raise RuntimeError('The new checkpoint does not fit the free storage budget')
    return plan


def obsolete_after_verification(caches, rid, ref, keep_key):
    own = f'nullnium-resume-{FORMAT}-{rid}-'
    entries = [entry for entry in caches if entry['key'].startswith(own) and entry['ref'] == ref]
    previous = sorted((entry for entry in entries if entry['key'] != keep_key and not entry['key'].endswith('-initial')),
                      key=lambda entry: entry.get('created_at', ''), reverse=True)
    keep = {keep_key}
    if previous:
        keep.add(previous[0]['key'])
    remove = [entry for entry in entries if entry['key'] not in keep]
    remaining = sum(entry['size_in_bytes'] for entry in caches)-sum(entry['size_in_bytes'] for entry in remove)
    if remaining > REPOSITORY_LIMIT and previous:
        remove.append(previous[0])
    return remove


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--verify-key')
    parser.add_argument('--upload-bytes', type=int, default=MAX_BYTES)
    args = parser.parse_args()
    repository = os.environ['GITHUB_REPOSITORY']
    rid = os.environ['NULLNIUM_CHECKPOINT_RID']
    if rid not in {'win-x64', 'linux-x64'}:
        raise ValueError('Unexpected checkpoint platform')
    token = os.environ['GH_TOKEN']
    ref = os.environ['GITHUB_REF']
    base = f'https://api.github.com/repos/{repository}/actions/caches'

    def request(url, method='GET', timeout=20):
        call = urllib.request.Request(url, method=method, headers={
            'Authorization': 'Bearer '+token, 'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'nullnium-checkpoint'})
        with urllib.request.urlopen(call, timeout=timeout) as response:
            return response.read()

    def list_entries():
        entries = []
        page = 1
        while True:
            batch = json.loads(request(base+f'?per_page=100&page={page}'))['actions_caches']
            entries.extend(batch)
            if len(batch) < 100:
                return entries
            page += 1

    if args.verify_key:
        if not args.verify_key.startswith(f'nullnium-resume-{FORMAT}-{rid}-'):
            raise ValueError('Unexpected checkpoint key')
        deadline = time.monotonic()+35
        url = base+'?'+urllib.parse.urlencode({'key': args.verify_key, 'per_page': 100})
        while time.monotonic() < deadline:
            entries = json.loads(request(url, timeout=10))['actions_caches']
            if any(entry['key'] == args.verify_key and entry['ref'] == ref and entry['size_in_bytes'] > 0
                   for entry in entries):
                print('Checkpoint upload confirmed by GitHub API.', flush=True)
                plan = obsolete_after_verification(list_entries(), rid, ref, args.verify_key)
                for entry in plan:
                    request(base+'/'+str(int(entry['id'])), 'DELETE')
                print(f'Retired {len(plan)} older managed snapshots after verified upload.', flush=True)
                return
            time.sleep(5)
        raise RuntimeError('GitHub did not confirm a nonempty checkpoint upload')

    if not 0 < args.upload_bytes <= MAX_BYTES:
        raise ValueError('Checkpoint upload size is outside the free platform budget')
    plan = removal_plan(list_entries(), rid, ref, args.upload_bytes)
    for entry in plan:
        request(base+'/'+str(int(entry['id'])), 'DELETE')
    print(f'Reserved storage by retiring {len(plan)} managed {rid} checkpoints; other platform retained.', flush=True)


if __name__ == '__main__':
    main()
