"""Start the real Windows browser from staging and a fresh portable extraction."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import re
import subprocess
import stat
import tempfile
import threading
import time
import uuid
import urllib.request

import psutil

from browser_runtime import (check_activation_context, prepare_windows_runtime,
                             validate_runtime, visible_browser_windows)
from process_runner import Policy, run


def cleanup_startup_directory(directory, parent):
    directory, parent = Path(directory), Path(parent).resolve()
    if directory.resolve().parent != parent or directory.is_symlink() or directory.is_junction():
        raise RuntimeError('Startup cleanup target escaped its temporary parent')
    target = str(directory.resolve())
    if os.name == 'nt' and not target.startswith('\\\\?\\'):
        target = ('\\\\?\\UNC\\'+target[2:]) if target.startswith('\\\\') else ('\\\\?\\'+target)

    def retry_readonly(function, path, error):
        if not isinstance(error, PermissionError):
            raise error
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
        function(path)

    shutil.rmtree(target, onexc=retry_readonly)


@contextmanager
def startup_directory(parent, prefix):
    parent = Path(parent).resolve()
    directory = Path(tempfile.mkdtemp(prefix=prefix, dir=parent)).resolve()
    try:
        yield directory
    finally:
        cleanup_startup_directory(directory, parent)


def run_headless(command, expected, root, phase, environment, timeout):
    transcript = root/(phase+'.log')
    result = run(command, phase=phase, disk_path=root, cwd=root, env=environment,
                 transcript_path=transcript,
                 policy=Policy(timeout_seconds=timeout, heartbeat_seconds=15, poll_seconds=1,
                               minimum_disk_gib=0, memory_floor_gib=0))
    if result.code:
        raise RuntimeError(f'{phase}: browser exited with {result.code} ({result.reason})')
    output = transcript.read_text(encoding='utf-8')
    if any(error in output for error in ['Sandbox cannot access executable',
                                         'Network service crashed or was terminated', 'FATAL:']):
        raise RuntimeError(phase+': browser reported a sandbox or service startup failure')
    if expected not in output:
        raise RuntimeError(phase+': browser did not render and execute the local smoke page')
    print('[browser-smoke] '+json.dumps({'phase': phase, 'rendered': True}), flush=True)


def fixture(root):
    token = uuid.uuid4().hex
    page = root/'startup.html'
    page.write_text('<!doctype html><title>Nullnium startup smoke</title><body>Nullnium startup check<script>'
                    "document.body.setAttribute('data-nullnium-smoke','"+token+"');"
                    '</script></body>', encoding='utf-8')
    arguments = ['--headless', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
                 '--disable-background-networking', '--disable-component-update', '--disable-sync',
                 '--dump-dom', page.as_uri()]
    return arguments, 'data-nullnium-smoke="'+token+'"'


@contextmanager
def local_fixture(root):
    arguments, expected = fixture(root)
    content = (root/'startup.html').read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != '/startup.html':
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    arguments[-1] = f'http://127.0.0.1:{server.server_port}/startup.html'
    try:
        yield arguments, expected
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def isolated_cache(cache):
    system = Path(os.environ['SystemRoot'])/'System32'
    identity = subprocess.check_output([str(system/'whoami.exe'), '/user', '/fo', 'csv', '/nh'],
                                       encoding='utf-8', errors='replace', timeout=10)
    match = re.search(r'S-1-5-[0-9-]+', identity)
    if not match:
        raise RuntimeError('Cannot identify the test user for the private cache')
    subprocess.run([str(system/'icacls.exe'), str(cache), '/inheritance:r',
                    '/grant:r', '*'+match[0]+':(OI)(CI)(F)', '/Q'], check=True, timeout=30)
    print('[browser-smoke] Isolated cache has private per-user permissions', flush=True)


def smoke_window(executable, arguments, expected, root, environment):
    from websockets.sync.client import connect

    arguments = [value for value in arguments if value not in ['--headless', '--dump-dom', '--disable-gpu']]
    http_url = arguments[-1]
    arguments[-1] = (root/'startup.html').as_uri()
    profile = next((Path(value.split('=', 1)[1]) for value in arguments
                    if value.startswith('--user-data-dir=')), executable.parent/'UserData')
    active = profile/'DevToolsActivePort'
    active.unlink(missing_ok=True)
    owned = {}
    process = subprocess.Popen([str(executable), '--remote-debugging-port=0',
                                '--remote-debugging-address=127.0.0.1', '--new-window', *arguments], cwd=root,
                               env=environment, close_fds=True,
                               creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP |
                                             subprocess.NORMAL_PRIORITY_CLASS)
    try:
        deadline = time.monotonic()+30
        while not active.is_file():
            if process.poll() is not None:
                raise RuntimeError('Portable browser exited before displaying its main window')
            if time.monotonic() >= deadline:
                raise RuntimeError('Portable browser did not expose its test endpoint')
            time.sleep(.25)
        port, browser_path = active.read_text(encoding='utf-8').splitlines()[:2]
        endpoint = 'http://127.0.0.1:'+str(int(port))
        with urllib.request.urlopen(endpoint+'/json/list', timeout=5) as response:
            page = next(item for item in json.load(response) if item['type'] == 'page')
        with connect(page['webSocketDebuggerUrl'], proxy=None, open_timeout=5) as socket:
            serial = 0

            def command(method, params):
                nonlocal serial
                serial += 1
                socket.send(json.dumps({'id': serial, 'method': method, 'params': params}))
                while True:
                    message = json.loads(socket.recv(timeout=5))
                    if message.get('id') == serial:
                        if 'error' in message:
                            raise RuntimeError(str(message['error']))
                        return message.get('result', {})

            rendered = False
            while time.monotonic() < deadline:
                # The userspace gateway starts asynchronously. Verify HTTP
                # once it is ready without disabling its initial fail-closed policy.
                command('Page.navigate', {'url': http_url})
                for _ in range(4):
                    value = command('Runtime.evaluate', {
                        'expression': 'location.href==='+json.dumps(http_url)+
                                      ' && document.documentElement.outerHTML.includes('+json.dumps(expected)+')',
                        'returnByValue': True})
                    if value.get('result', {}).get('value') is True:
                        rendered = True
                        break
                    time.sleep(.25)
                if rendered:
                    break
            if not rendered:
                raise RuntimeError('Portable browser did not execute the local HTTP page within 30 seconds')
        parent = psutil.Process(process.pid)
        owned.update({item.pid: item for item in [parent, *parent.children(recursive=True)]})
        if not any('Nullnium startup smoke' in title for title in visible_browser_windows(set(owned))):
            raise RuntimeError('Portable browser rendered HTTP but its main window is not visible')
        with connect('ws://127.0.0.1:'+str(int(port))+browser_path, proxy=None, open_timeout=5) as browser:
            browser.send(json.dumps({'id': 1, 'method': 'Browser.close'}))
        process.wait(timeout=10)
        print('[browser-smoke] Normal portable window rendered and executed the local HTTP page', flush=True)
    except BaseException:
        startup = profile/'nullnium-startup.log'
        if startup.is_file():
            print(startup.read_text(encoding='utf-8', errors='replace')[-12000:], flush=True)
        raise
    finally:
        try:
            parent = psutil.Process(process.pid)
            owned.update({item.pid: item for item in [parent, *parent.children(recursive=True)]})
        except psutil.NoSuchProcess:
            pass
        for item in reversed(list(owned.values())):
            try:
                item.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        psutil.wait_procs(list(owned.values()), timeout=5)
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)


def smoke_staged(stage, version):
    validate_runtime(stage, True, version)
    prepare_windows_runtime(stage)
    check_activation_context(stage/'chrome.exe', stage, resource_id=1)
    print('[browser-smoke] Windows activation context passed for staged chrome.exe', flush=True)
    with startup_directory(stage.parent, 'staged-smoke-') as root:
        arguments, expected = fixture(root)
        run_headless([str(stage/'chrome.exe'), '--user-data-dir='+str(root/'UserData'), *arguments],
                     expected, root, 'staged-browser-startup', os.environ.copy(), 120)


def smoke_portable(portable, version):
    with startup_directory(portable.parent.parent, 'portable-smoke-') as root:
        application = root/'application'
        application.mkdir()
        executable = application/portable.name
        try:
            os.link(portable, executable)
        except OSError:
            shutil.copy2(portable, executable)
        cache = root/'LocalAppData'
        cache.mkdir()
        isolated_cache(cache)
        environment = dict(os.environ, LOCALAPPDATA=str(cache))
        arguments, expected = fixture(root)
        run_headless([str(executable), *arguments], expected, root, 'portable-browser-startup', environment, 180)
        with local_fixture(root) as (arguments, expected):
            smoke_window(executable, arguments, expected, root, environment)
        extracted = list((cache/'nullnium/portable').glob('*/.complete'))
        if len(extracted) != 1:
            raise RuntimeError('Portable smoke did not produce one fresh completed extraction')
        directory = extracted[0].parent
        validate_runtime(directory, True, version)
        check_activation_context(directory/'chrome.exe', directory, resource_id=1)
        if not (application/'UserData').is_dir():
            raise RuntimeError('Portable smoke did not create its isolated profile')
        print('[browser-smoke] Fresh portable extraction, SxS metadata and profile passed', flush=True)
