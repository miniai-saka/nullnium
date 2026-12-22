"""Exercise GN preparation without fetching or compiling Chromium."""
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import depot_tools


class BuildInvocationTest(unittest.TestCase):
    def test_gn_uses_bootstrapped_python_and_preserves_string_arguments(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-build-') as temporary:
            workspace = Path(temporary).resolve() / 'workspace with spaces'
            depot = workspace / 'depot_tools'
            source = workspace / 'src'
            source.mkdir(parents=True)
            executable = depot / 'bootstrap/python3/bin' / ('python3.exe' if os.name == 'nt' else 'python3')
            executable.parent.mkdir(parents=True)
            executable.touch()
            (depot / 'python3_bin_reldir.txt').write_text('bootstrap/python3/bin', encoding='utf-8')
            script = Path(__file__).resolve().parents[1] / 'build_chromium.py'
            with patch.object(sys, 'argv', [str(script), str(workspace), '--stage', 'generate']):
                with patch('subprocess.run') as run, patch('subprocess.Popen') as spawn:
                    with self.assertRaises(SystemExit) as result:
                        runpy.run_path(str(script), run_name='__main__')
                    self.assertEqual(result.exception.code, 0)
                    commands = [call.args[0] for call in run.call_args_list]
                    self.assertEqual(commands[0], [str(executable), str(depot / 'gn.py'), '--version'])
                    self.assertEqual(commands[1], [str(executable), str(depot / 'gn.py'), 'gen',
                                                  'out/Nullnium', '--check', '--fail-on-unused-args'])
                    spawn.assert_not_called()
            settings = (source / 'out/Nullnium/args.gn').read_text(encoding='utf-8')
            self.assertIn('target_cpu="x64"\n', settings)
            self.assertIn('use_remoteexec=false\n', settings)

    def test_missing_python_fails_before_gn_or_compilation(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-build-') as temporary:
            script = Path(__file__).resolve().parents[1] / 'build_chromium.py'
            with patch.object(sys, 'argv', [str(script), temporary, '--stage', 'generate']):
                with patch('subprocess.run') as run, patch('subprocess.Popen') as spawn:
                    with self.assertRaisesRegex(RuntimeError, 'not initialized'):
                        runpy.run_path(str(script), run_name='__main__')
                    run.assert_not_called()
                    spawn.assert_not_called()


if __name__ == '__main__':
    unittest.main()
