"""Regression checks for a fresh checkout with working VPython but no GN Python."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import depot_tools


class DepotBootstrapTest(unittest.TestCase):
    def test_fresh_checkout_bootstraps_both_platforms_with_updates_disabled(self):
        for windows in (False, True):
            with self.subTest(windows=windows), tempfile.TemporaryDirectory(prefix='nullnium-depot-') as temporary:
                depot = Path(temporary).resolve()
                (depot / 'vpython3').touch()
                python = depot / 'bootstrap-python/python3/bin' / ('python3.exe' if windows else 'python3')
                calls = []

                def run(command, **options):
                    calls.append(command)
                    self.assertTrue(options['check'])
                    self.assertEqual(options['env']['DEPOT_TOOLS_UPDATE'], '0')
                    if len(calls) == 1:
                        self.assertFalse((depot / 'python3_bin_reldir.txt').exists())
                        expected = ([str(depot / 'bootstrap/win_tools.bat')] if windows
                                    else ['bash', str(depot / 'ensure_bootstrap')])
                        self.assertEqual(command, expected)
                        python.parent.mkdir(parents=True)
                        python.touch()
                        relative = 'bootstrap-python\\python3\\bin' if windows else 'bootstrap-python/python3/bin'
                        (depot / 'python3_bin_reldir.txt').write_text(relative, encoding='utf-8')
                    else:
                        self.assertEqual(command, [str(python), '--version'])
                    return subprocess.CompletedProcess(command, 0)

                with patch.object(depot_tools, 'IS_WINDOWS', windows), patch.object(depot_tools.subprocess, 'run', side_effect=run):
                    with self.assertRaisesRegex(RuntimeError, 'not initialized'):
                        depot_tools.python_executable(depot)
                    self.assertEqual(depot_tools.bootstrap(depot), python)
                self.assertEqual(len(calls), 2)

    def test_success_exit_without_interpreter_does_not_pass_bootstrap(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-depot-') as temporary:
            with patch.object(depot_tools.subprocess, 'run'):
                with self.assertRaisesRegex(RuntimeError, 'not initialized'):
                    depot_tools.bootstrap(Path(temporary))

    def test_missing_interpreter_referenced_by_marker_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-depot-') as temporary:
            depot = Path(temporary)
            (depot / 'python3_bin_reldir.txt').write_text('missing/python3/bin', encoding='utf-8')
            with self.assertRaisesRegex(RuntimeError, 'installed interpreter'):
                depot_tools.python_executable(depot)

    def test_bootstrap_failure_is_not_ignored(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-depot-') as temporary:
            with patch.object(depot_tools.subprocess, 'run', side_effect=subprocess.CalledProcessError(7, ['bootstrap'])):
                with self.assertRaises(subprocess.CalledProcessError):
                    depot_tools.bootstrap(Path(temporary))


if __name__ == '__main__':
    unittest.main()
