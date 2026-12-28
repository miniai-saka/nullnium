"""Monitor real short child processes; no Chromium compilation or network required."""
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from process_runner import Policy, Progress, run
from resource_monitor import Sampler


class FakeSampler:
    cpu = 80

    def __init__(self, *_):
        pass

    def sample(self, detailed=False):
        return dict(cpu_percent=self.cpu, memory_available_gib=8, disk_free_gib=30,
                    disk_read_bytes_mib_s=0, disk_write_bytes_mib_s=0,
                    network_bytes_recv_mib_s=0, network_bytes_sent_mib_s=0)


class RunnerTest(unittest.TestCase):
    @unittest.skipUnless(os.name == 'nt', 'Windows priority inheritance')
    def test_browser_tests_and_grandchildren_start_normal_from_low_priority_parent(self):
        child = (
            'import json,subprocess,sys,psutil; '
            'grandchild=int(subprocess.check_output([sys.executable,"-c",'
            '"import psutil; print(int(psutil.Process().nice()))"],text=True)); '
            'print("priority_result="+json.dumps({"child":int(psutil.Process().nice()),'
            '"grandchild":grandchild}))'
        )
        tools = str(Path(__file__).resolve().parents[1])
        with tempfile.TemporaryDirectory(prefix='nullnium-priority-') as temporary:
            wrapper = (
                'import sys,subprocess,psutil; '
                f'sys.path.insert(0,{tools!r}); '
                'from process_runner import run,Policy; '
                'print("parent_before="+str(int(psutil.Process().nice())),flush=True); '
                'print("control="+subprocess.check_output([sys.executable,"-c",'
                '"import psutil; print(int(psutil.Process().nice()))"],text=True).strip(),flush=True); '
                f'result=run([sys.executable,"-c",{child!r}],phase="browser-unit-tests",'
                f'disk_path={temporary!r},policy=Policy(poll_seconds=0.01,timeout_seconds=5,'
                'minimum_disk_gib=0,memory_floor_gib=0)); '
                'print("parent_after="+str(int(psutil.Process().nice())),flush=True); '
                'sys.exit(result.code)'
            )
            for priority in [subprocess.IDLE_PRIORITY_CLASS, subprocess.BELOW_NORMAL_PRIORITY_CLASS]:
                with self.subTest(priority=priority):
                    result = subprocess.run([sys.executable, '-c', wrapper], creationflags=priority,
                                            capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
                    lines = result.stdout.splitlines()
                    self.assertIn('parent_before='+str(priority), lines)
                    self.assertIn('control='+str(priority), lines)
                    self.assertIn('parent_after='+str(priority), lines)
                    values = json.loads(next(line for line in lines if line.startswith('priority_result=')).split('=', 1)[1])
                    self.assertEqual(values, {'child': subprocess.NORMAL_PRIORITY_CLASS,
                                              'grandchild': subprocess.NORMAL_PRIORITY_CLASS})

    def child(self, code, **overrides):
        messages = []
        policy = Policy(heartbeat_seconds=0.05, poll_seconds=0.01, timeout_seconds=5,
                        minimum_disk_gib=0, memory_floor_gib=0, idle_seconds=20)
        for key, value in overrides.items():
            setattr(policy, key, value)
        with tempfile.TemporaryDirectory(prefix='nullnium-monitor-') as temporary:
            with patch('process_runner.emit', side_effect=messages.append):
                result = run([sys.executable, '-c', code], phase='fixture', disk_path=temporary,
                             sampler_factory=FakeSampler, policy=policy)
        return result, messages

    def test_stderr_and_exit_status_are_preserved(self):
        result, messages = self.child('import sys; print("visible error", file=sys.stderr); sys.exit(17)')
        self.assertEqual(result.code, 17)
        self.assertIn('visible error', messages)

    def test_heartbeat_during_silent_work(self):
        result, messages = self.child('import time; time.sleep(0.35)')
        self.assertEqual(result.code, 0)
        records = [json.loads(line.removeprefix('[resources] ')) for line in messages if line.startswith('[resources] ')]
        self.assertGreaterEqual(len(records), 3)
        self.assertIn('last_output_seconds', records[-1])

    def test_timeout_stops_child_and_reports_failure(self):
        started = time.monotonic()
        result, _ = self.child('import time; time.sleep(60)', timeout_seconds=0.2)
        self.assertEqual((result.code, result.reason), (124, 'phase_timeout'))
        self.assertLess(time.monotonic()-started, 15)

    def test_timeout_does_not_leave_compiler_descendants_running(self):
        code = ('import subprocess,sys,time; '
                'child=subprocess.Popen([sys.executable,"-c","import time; time.sleep(60)"]); '
                'print("fixture-child="+str(child.pid),flush=True); time.sleep(60)')
        result, messages = self.child(code, timeout_seconds=1)
        self.assertEqual(result.reason, 'phase_timeout')
        child_pid = int(next(line for line in messages if line.startswith('fixture-child=')).split('=')[1])
        try:
            self.assertEqual(psutil.Process(child_pid).status(), psutil.STATUS_ZOMBIE)
        except psutil.NoSuchProcess:
            pass

    def test_expired_budget_does_not_launch_a_child(self):
        with patch('subprocess.Popen') as spawn, patch('process_runner.emit'):
            result = run(['never-execute'], phase='fixture', disk_path='.', policy=Policy(deadline_epoch=1))
        self.assertEqual((result.code, result.reason), (124, 'time_budget'))
        spawn.assert_not_called()

    def test_busy_silent_compiler_is_not_mistaken_for_a_hang(self):
        result, _ = self.child('import time; time.sleep(0.35)', idle_seconds=0.05)
        self.assertEqual(result.code, 0)

    def test_cpu_and_io_inactive_child_is_stopped(self):
        with patch.object(FakeSampler, 'cpu', 0):
            result, _ = self.child('import time; time.sleep(60)', idle_seconds=0.1)
        self.assertEqual((result.code, result.reason), (124, 'inactive_timeout'))

    def test_progress_is_compacted_without_hiding_diagnostics(self):
        messages = []
        with patch('process_runner.emit', side_effect=messages.append):
            progress = Progress(compact=True)
            progress.line('\x1b[32m[17/100] CXX obj/file.o\x1b[0m')
            progress.line('file.cc:2: error: undeclared identifier')
        self.assertEqual(progress.snapshot()['completed'], 17)
        self.assertEqual(messages, ['file.cc:2: error: undeclared identifier'])

    def test_short_lived_child_and_utf8_carriage_returns(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-output-') as temporary:
            transcript = Path(temporary)/'output'
            with patch('process_runner.emit'):
                result = run([sys.executable, '-c', 'print("[1/2] first\\r[2/2] done\\nresult")'],
                             phase='fixture', disk_path=temporary, transcript_path=transcript,
                             policy=Policy(poll_seconds=0.01, minimum_disk_gib=0, memory_floor_gib=0))
            self.assertEqual(result.code, 0)
            self.assertIn('[2/2] done\nresult', transcript.read_text(encoding='utf-8'))

    def test_real_sampler_does_not_collect_command_lines_or_environment(self):
        sample = Sampler(os.getpid(), Path.cwd()).sample(detailed=True)
        self.assertGreater(sample['cpu_count'], 0)
        self.assertGreater(sample['disk_free_gib'], 0)
        serialized = json.dumps(sample)
        for private_field in ['cmdline', 'environ', 'username']:
            self.assertNotIn(private_field, serialized)

    def test_disabled_windows_performance_counters_do_not_break_monitoring(self):
        with patch('psutil.swap_memory', side_effect=RuntimeError('performance counters disabled')):
            sample = Sampler(os.getpid(), Path.cwd()).sample()
        self.assertIsNone(sample['swap_used_gib'])
        self.assertGreater(sample['memory_available_gib'], 0)


if __name__ == '__main__':
    unittest.main()
