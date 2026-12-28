"""Start the real Windows browser from staging and a fresh portable extraction."""
import json
import os
from pathlib import Path
import shutil
import tempfile
import uuid

from browser_runtime import check_activation_context, validate_runtime
from process_runner import Policy, run


def run_headless(command, expected, root, phase, environment, timeout):
    transcript = root/(phase+'.log')
    result = run(command, phase=phase, disk_path=root, cwd=root, env=environment,
                 transcript_path=transcript,
                 policy=Policy(timeout_seconds=timeout, heartbeat_seconds=15, poll_seconds=1,
                               minimum_disk_gib=0, memory_floor_gib=0))
    if result.code:
        raise RuntimeError(f'{phase}: browser exited with {result.code} ({result.reason})')
    output = transcript.read_text(encoding='utf-8')
    if expected not in output:
        raise RuntimeError(phase+': browser did not render and execute the local smoke page')
    print('[browser-smoke] '+json.dumps({'phase': phase, 'rendered': True}), flush=True)


def fixture(root):
    token = uuid.uuid4().hex
    page = root/'startup.html'
    page.write_text('<!doctype html><body>Nullnium startup check<script>'
                    "document.body.setAttribute('data-nullnium-smoke','"+token+"');"
                    '</script></body>', encoding='utf-8')
    arguments = ['--headless', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
                 '--disable-background-networking', '--disable-component-update', '--disable-sync',
                 '--dump-dom', page.as_uri()]
    return arguments, 'data-nullnium-smoke="'+token+'"'


def smoke_staged(stage, version):
    validate_runtime(stage, True, version)
    check_activation_context(stage/'chrome.exe', stage, resource_id=1)
    print('[browser-smoke] Windows activation context passed for staged chrome.exe', flush=True)
    with tempfile.TemporaryDirectory(prefix='staged-smoke-', dir=stage.parent) as temporary:
        root = Path(temporary).resolve()
        arguments, expected = fixture(root)
        run_headless([str(stage/'chrome.exe'), '--user-data-dir='+str(root/'UserData'), *arguments],
                     expected, root, 'staged-browser-startup', os.environ.copy(), 120)


def smoke_portable(portable, version):
    with tempfile.TemporaryDirectory(prefix='portable-smoke-', dir=portable.parent.parent) as temporary:
        root = Path(temporary).resolve()
        application = root/'application'
        application.mkdir()
        executable = application/portable.name
        try:
            os.link(portable, executable)
        except OSError:
            shutil.copy2(portable, executable)
        cache = root/'LocalAppData'
        cache.mkdir()
        environment = dict(os.environ, LOCALAPPDATA=str(cache))
        arguments, expected = fixture(root)
        run_headless([str(executable), *arguments], expected, root, 'portable-browser-startup',
                     environment, 180)
        extracted = list((cache/'nullnium/portable').glob('*/.complete'))
        if len(extracted) != 1:
            raise RuntimeError('Portable smoke did not produce one fresh completed extraction')
        directory = extracted[0].parent
        validate_runtime(directory, True, version)
        check_activation_context(directory/'chrome.exe', directory, resource_id=1)
        if not (application/'UserData').is_dir():
            raise RuntimeError('Portable smoke did not create its isolated profile')
        print('[browser-smoke] Fresh portable extraction, SxS metadata and profile passed', flush=True)
