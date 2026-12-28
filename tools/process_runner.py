"""Stream errors immediately and print bounded, periodic progress/resource records."""
from collections import deque
import codecs
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import threading
import time

import psutil

from resource_monitor import Sampler

_OUTPUT_LOCK = threading.Lock()
_ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
_PROGRESS = re.compile(r'^\s*\[(\d+)/(\d+)\]')


def emit(value):
    with _OUTPUT_LOCK:
        print(value, flush=True)


@dataclass
class Policy:
    heartbeat_seconds: float = 30
    poll_seconds: float = 5
    timeout_seconds: float | None = None
    deadline_epoch: float | None = None
    minimum_disk_gib: float = 8
    memory_floor_gib: float = 0.75
    memory_grace_seconds: float = 30
    idle_seconds: float = 1200


@dataclass
class Outcome:
    code: int
    reason: str
    seconds: float


class Progress:
    def __init__(self, compact):
        self.lock = threading.Lock()
        self.compact = compact
        self.last_output = self.last_progress = time.monotonic()
        self.completed = self.total = 0
        self.last_action = ''
        self.tail = deque(maxlen=20)

    def line(self, line):
        line = _ANSI.sub('', line)
        if not line:
            return
        match = _PROGRESS.match(line)
        with self.lock:
            self.last_output = time.monotonic()
            if match:
                completed, total = map(int, match.groups())
                if completed > self.completed:
                    self.last_progress = self.last_output
                self.completed, self.total = max(self.completed, completed), total
                self.last_action = line[match.end():].strip()[:180]
            self.tail.append(line[:2000])
        if not match or not self.compact:
            emit(line)

    def snapshot(self):
        with self.lock:
            now = time.monotonic()
            return {'completed': self.completed, 'total': self.total,
                    'last_output_seconds': round(now-self.last_output, 1),
                    'last_progress_seconds': round(now-self.last_progress, 1),
                    'last_action': self.last_action}


def _read_output(stream, progress, transcript):
    decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
    pending = ''
    while data := os.read(stream.fileno(), 65536):
        pending += decoder.decode(data)
        lines = re.split(r'\r\n|[\r\n]', pending)
        pending = lines.pop()
        for line in lines:
            progress.line(line)
            if transcript is not None and line:
                transcript.write(_ANSI.sub('', line)+'\n')
        if len(pending) > 65536:
            progress.line(pending)
            pending = ''
    pending += decoder.decode(b'', final=True)
    if pending:
        progress.line(pending)
        if transcript is not None:
            transcript.write(_ANSI.sub('', pending)+'\n')


def terminate_tree(process):
    if process.poll() is not None:
        return
    try:
        descendants = psutil.Process(process.pid).children(recursive=True)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        descendants = []
    try:
        if os.name == 'nt':
            process.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            os.killpg(process.pid, signal.SIGINT)
        process.wait(timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        if os.name == 'nt':
            subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'], timeout=15,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    # A wrapper may exit on Ctrl+C while one of its children ignores it.
    for child in descendants:
        try:
            child.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    psutil.wait_procs(descendants, timeout=3)
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()


def run(command, *, phase, disk_path, cwd=None, env=None, policy=None, compact=False,
        sampler_factory=Sampler, transcript_path=None):
    policy = policy or Policy()
    started = time.monotonic()
    environment = dict(os.environ if env is None else env)
    environment.update(PYTHONUNBUFFERED='1', PYTHONIOENCODING='utf-8', NO_COLOR='1', TERM='dumb')
    normal_test_priority = os.name == 'nt' and phase == 'browser-unit-tests'
    if os.name == 'nt':
        flags = subprocess.CREATE_NEW_PROCESS_GROUP
        if normal_test_priority:
            # Windows otherwise inherits IDLE/BELOW_NORMAL from its parent.
            # Chromium checks the process priority before entering each test.
            flags |= subprocess.NORMAL_PRIORITY_CLASS
        options = {'creationflags': flags}
    else:
        options = {'start_new_session': True}
    if policy.deadline_epoch is not None and time.time() >= policy.deadline_epoch:
        emit(f'::error::{phase}: free runner time budget exhausted before launch')
        return Outcome(124, 'time_budget', 0)
    emit('[phase] '+json.dumps({'name': phase, 'event': 'start', 'program': Path(command[0]).name}))
    process = subprocess.Popen([str(part) for part in command], cwd=cwd, env=environment,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               bufsize=0, **options)
    if normal_test_priority:
        priorities = {'requested': int(subprocess.NORMAL_PRIORITY_CLASS)}
        for label, pid in [('parent', os.getpid()), ('launcher', process.pid)]:
            try:
                priorities[label] = int(psutil.Process(pid).nice())
            except psutil.Error:
                priorities[label] = None
        emit('[test-priority] '+json.dumps(priorities))
    progress = Progress(compact)
    transcript = None
    reader = None
    last_heartbeat = -policy.heartbeat_seconds
    low_memory_since = idle_since = None
    reason = ''
    last_sample = {}
    try:
        if transcript_path is not None:
            transcript = Path(transcript_path).open('w', encoding='utf-8')
        reader = threading.Thread(target=_read_output, args=(process.stdout, progress, transcript), daemon=True)
        reader.start()
        sampler = sampler_factory(process.pid, Path(disk_path))
        while process.poll() is None:
            now = time.monotonic()
            elapsed = now-started
            detailed = elapsed-last_heartbeat >= policy.heartbeat_seconds
            last_sample = sampler.sample(detailed=detailed)
            state = progress.snapshot()
            free_disks = [last_sample.get(key) for key in ['disk_free_gib', 'checkout_disk_free_gib']]
            if detailed:
                record = dict(last_sample, phase=phase, elapsed_seconds=round(elapsed, 1), **state)
                if policy.deadline_epoch is not None:
                    record['budget_remaining_seconds'] = max(0, round(policy.deadline_epoch-time.time()))
                emit('[resources] '+json.dumps(record, ensure_ascii=True, separators=(',', ':')))
                last_heartbeat = elapsed
            if policy.deadline_epoch is not None and time.time() >= policy.deadline_epoch:
                reason = 'time_budget'
            elif policy.timeout_seconds is not None and elapsed >= policy.timeout_seconds:
                reason = 'phase_timeout'
            elif any(value is not None and value < policy.minimum_disk_gib for value in free_disks):
                reason = 'disk_pressure'
            if last_sample['memory_available_gib'] is not None and last_sample['memory_available_gib'] < policy.memory_floor_gib:
                low_memory_since = now if low_memory_since is None else low_memory_since
                if now-low_memory_since >= policy.memory_grace_seconds:
                    reason = reason or 'memory_pressure'
            else:
                low_memory_since = None
            io_keys = ['disk_read_bytes_mib_s', 'disk_write_bytes_mib_s',
                       'network_bytes_recv_mib_s', 'network_bytes_sent_mib_s']
            io_values = [last_sample.get(key) for key in io_keys]
            quiet = state['last_progress_seconds'] if compact else state['last_output_seconds']
            cpu = last_sample['cpu_percent']
            inactive = cpu is not None and cpu < 5 and all(value is not None and value < 0.05 for value in io_values)
            if quiet >= policy.idle_seconds and inactive:
                idle_since = now if idle_since is None else idle_since
                if now-idle_since >= min(120, policy.idle_seconds):
                    reason = reason or 'inactive_timeout'
            else:
                idle_since = None
            if reason:
                emit('::error::'+phase+': stopping with reason='+reason)
                terminate_tree(process)
                break
            time.sleep(policy.poll_seconds)
    except BaseException:
        terminate_tree(process)
        raise
    finally:
        if reader is not None:
            reader.join(timeout=3)
        if transcript is not None and (reader is None or not reader.is_alive()):
            transcript.close()
        if reader is None or not reader.is_alive():
            process.stdout.close()
    code = process.poll()
    if reason:
        code = 124 if reason in {'time_budget', 'phase_timeout', 'inactive_timeout'} else 75
    elif code is None:
        terminate_tree(process)
        code = 1
    elif code < 0:
        code = 128-code
    outcome = Outcome(code, reason or ('success' if code == 0 else 'command_failed'), time.monotonic()-started)
    emit('[phase] '+json.dumps({'name': phase, 'event': 'end', 'code': outcome.code,
                               'reason': outcome.reason, 'seconds': round(outcome.seconds, 1),
                               **progress.snapshot()}))
    return outcome
