"""Diagnostics must distinguish cache layers without misleading counts."""
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cache_diagnostics import cache_counts, capture, explain_reason, inventory


class CacheDiagnosticsTest(unittest.TestCase):
    def test_timed_out_ninja_still_exposes_rebuild_reasons(self):
        error = subprocess.TimeoutExpired(['ninja'], 1,
            output=b'partial plan', stderr=b'ninja explain: command line changed for obj/x.obj')
        with patch('cache_diagnostics.subprocess.run', side_effect=error):
            code, transcript = capture(['ninja'], cwd=Path('.'), env={})
        self.assertEqual(code, 124)
        self.assertIn('command line changed', transcript)

    def test_language_and_advanced_counts_are_not_added_twice(self):
        result = cache_counts({'stats': {'compile_requests': 20,
            'cache_hits': {'counts': {'C/C++': 20}, 'adv_counts': {'c++ [msvc]': 20}},
            'cache_misses': {'counts': {'C/C++': 0}, 'adv_counts': {'c++ [msvc]': 0}}}})
        self.assertEqual(result['hits'], 20)
        self.assertEqual(result['misses'], 0)

    def test_checkpoint_inventory_distinguishes_objects_and_cache(self):
        result = inventory({'files': {'out/obj/test.obj': {'size': 100},
            'out/gen/header.h': {'size': 20}, 'sccache/ab/key': {'size': 50},
            'out/.ninja_deps': {'size': 10}}})
        self.assertEqual(result['objects'], {'files': 1, 'bytes': 100})
        self.assertEqual(result['sccache'], {'files': 1, 'bytes': 50})
        self.assertEqual(result['generated'], {'files': 1, 'bytes': 20})

    def test_ninja_rebuild_reasons_do_not_conflate_commands_and_timestamps(self):
        self.assertEqual(explain_reason('ninja explain: command line changed for obj/x.obj'), 'command_changed')
        self.assertEqual(explain_reason('ninja explain: output obj/x.obj older than most recent input header.h'), 'input_newer')
        self.assertEqual(explain_reason('ninja explain: deps for obj/x.obj are missing'), 'dependency_database')
        self.assertEqual(explain_reason("ninja explain: depfile 'stdlib.d' is missing"), 'missing_depfile')
        self.assertEqual(explain_reason("ninja explain: output build_script.exe.pdb doesn't exist"), 'missing_output')
        self.assertIsNone(explain_reason('ninja: no work to do.'))


if __name__ == '__main__':
    unittest.main()
