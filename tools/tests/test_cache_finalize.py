"""Finalization must preserve failed-build caches without uploading absent paths."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import finalize_cache


class CacheFinalizeTest(unittest.TestCase):
    def test_installed_server_reports_reasons_even_when_no_cache_files_exist(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-cache-') as temporary:
            root = Path(temporary)
            with patch.dict(os.environ, SCCACHE_DIR=str(root/'absent'), SCCACHE_PATH='sccache', GITHUB_OUTPUT=str(root/'output')):
                with patch('shutil.which', return_value='sccache'):
                    with patch('subprocess.run', return_value=subprocess.CompletedProcess([], 0)) as run:
                        finalize_cache.main()
            self.assertEqual([call.args[0][1] for call in run.call_args_list], ['--show-adv-stats', '--stop-server'])
            self.assertEqual((root/'output').read_text(), 'populated=false\n')

    def test_compile_never_started_skips_server_and_marks_cache_absent(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-cache-') as temporary:
            root = Path(temporary)
            with patch.dict(os.environ, SCCACHE_DIR=str(root/'absent'), GITHUB_OUTPUT=str(root/'output')):
                with patch('subprocess.run') as run:
                    finalize_cache.main()
            run.assert_not_called()
            self.assertEqual((root/'output').read_text(), 'populated=false\n')

    def test_server_shutdown_error_does_not_drop_existing_cache(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-cache-') as temporary:
            root = Path(temporary)
            cache = root/'cache'
            cache.mkdir()
            (cache/'object').write_bytes(b'cached compiler output')
            with patch.dict(os.environ, SCCACHE_DIR=str(cache), GITHUB_OUTPUT=str(root/'output')):
                with patch('shutil.which', return_value='sccache'):
                    with patch('subprocess.run', return_value=subprocess.CompletedProcess([], 1)):
                        finalize_cache.main()
            self.assertEqual((root/'output').read_text(), 'populated=true\n')
            self.assertEqual((cache/'object').read_bytes(), b'cached compiler output')


if __name__ == '__main__':
    unittest.main()
