"""Checkpoint integrity, timestamp fidelity and repository-wide free limits."""
import json
import os
import stat
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import checkpoint
import prune_checkpoints
import verify_compiler_cache


class CheckpointTest(unittest.TestCase):
    def test_directory_scan_keeps_windows_executable_mode_compatible(self):
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary)
            for name in ['tool.exe', 'tool.cmd', 'tool.bat', 'tool.com', 'library.dll']:
                (out/name).write_bytes(b'fixture')
            indexed = checkpoint.scan_files(out, 'out')
            for name, (path, info) in indexed.items():
                self.assertEqual(stat.S_IMODE(info.st_mode), stat.S_IMODE(path.stat().st_mode), name)

    def make_output(self, root):
        out = root/'out'
        (out/'obj').mkdir(parents=True)
        (out/'gen').mkdir()
        names = ['obj/first.o', 'gen/header.h', 'generator.exe', 'chrome.exe']
        for name in names:
            (out/name).write_bytes(('content: '+name).encode())
        (out/'.ninja_log').write_text('# ninja log v5\n'+''.join(f'0\t1\t1\t{name}\tdeadbeef\n' for name in names))
        (out/'.ninja_deps').write_bytes(b'opaque deps database')
        return out

    def test_round_trip_preserves_ns_and_completed_outputs_not_final_browser(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = self.make_output(root)
            timestamp = 1700000000123400000
            os.utime(out/'obj/first.o', ns=(timestamp, timestamp))
            manifest = checkpoint.pack(out, root/'cache', root/'checkpoint', 'same')
            self.assertNotIn('out/chrome.exe', manifest['files'])
            self.assertIn('out/generator.exe', manifest['files'])
            restored = root/'restored'
            checkpoint.restore(root/'checkpoint', restored, root/'restored-cache', 'same')
            self.assertEqual((restored/'obj/first.o').stat().st_mtime_ns, timestamp)
            self.assertEqual((restored/'.ninja_deps').read_bytes(), b'opaque deps database')

    def test_changed_identity_is_rejected_before_writing_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkpoint.pack(self.make_output(root), root/'cache', root/'checkpoint', 'old')
            with self.assertRaisesRegex(RuntimeError, 'identity differs'):
                checkpoint.restore(root/'checkpoint', root/'restored', root/'cache', 'new')
            self.assertFalse((root/'restored').exists())

    def test_unlogged_rust_depfiles_and_generator_pdbs_survive_resume(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = self.make_output(root)
            required = ['host/obj/rust/stdlib.d', 'host/build_script.exe.pdb']
            for name in required+['build.ninja', 'args.gn', 'obj/target.ninja.d', 'chrome.pdb']:
                (out/name).parent.mkdir(parents=True, exist_ok=True)
                (out/name).write_bytes(b'auxiliary output')
            manifest = checkpoint.pack(out, root/'cache', root/'checkpoint', 'same')
            for name in required:
                self.assertIn('out/'+name, manifest['files'])
            for name in ['build.ninja', 'args.gn', 'obj/target.ninja.d', 'chrome.pdb']:
                self.assertNotIn('out/'+name, manifest['files'])
            checkpoint.restore(root/'checkpoint', root/'restored', root/'cache', 'same')
            for name in required:
                self.assertEqual((root/'restored'/name).read_bytes(), b'auxiliary output')

    def test_directory_scan_does_not_follow_links_outside_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = self.make_output(root)
            (root/'outside').mkdir()
            (root/'outside/private').write_text('outside')
            try:
                (out/'linked').symlink_to(root/'outside', target_is_directory=True)
            except OSError:
                if os.name != 'nt':
                    self.skipTest('Directory symlinks are unavailable')
                # Junction creation does not require symlink privileges.
                result = subprocess.run(['cmd', '/c', 'mklink', '/J', str(out/'linked'), str(root/'outside')],
                                        capture_output=True, timeout=15)
                if result.returncode:
                    self.skipTest('Directory links are unavailable')
            self.assertFalse(any('private' in name for name in checkpoint.scan_files(out, 'out')))

    def test_unchanged_chunks_are_reused_without_recompression(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = checkpoint.pack(self.make_output(root), root/'cache', root/'checkpoint', 'same')
            old_bytes = (root/'checkpoint'/first['chunks'][0]).read_bytes()
            checkpoint.restore(root/'checkpoint', root/'restored', root/'cache', 'same')
            with patch('checkpoint.write_chunk', side_effect=AssertionError('Unchanged data was recompressed')):
                second = checkpoint.pack(root/'restored', root/'cache', root/'checkpoint', 'same')
            self.assertEqual(second['reused_chunks'], len(first['chunks']))
            self.assertTrue(second['upload_eligible'])
            self.assertEqual((root/'checkpoint'/second['chunks'][0]).read_bytes(), old_bytes)

    def test_truncated_new_checkpoint_cannot_replace_wider_previous_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkpoint.pack(self.make_output(root), root/'cache', root/'checkpoint', 'same')
            checkpoint.restore(root/'checkpoint', root/'restored', root/'cache', 'same')
            second = checkpoint.pack(root/'restored', root/'cache', root/'checkpoint', 'same', seconds=-1)
            self.assertFalse(second['upload_eligible'])
            self.assertIn('time_limit', second['partial_reasons'])
            self.assertGreater(second['coverage']['missing_previous_outputs'], 0)
            self.assertTrue((root/'checkpoint-base/manifest.json').is_file())

    def test_mixed_reused_and_changed_chunks_restore_current_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = self.make_output(root)
            (out/'obj/first.o').write_bytes(b'old object'*500)
            (out/'gen/header.h').write_bytes(b'unchanged header'*500)
            with patch('checkpoint.CHUNK_BYTES', 1024):
                checkpoint.pack(out, root/'cache', root/'checkpoint', 'same')
                checkpoint.restore(root/'checkpoint', root/'restored', root/'cache', 'same')
                changed = root/'restored/obj/first.o'
                timestamp = changed.stat().st_mtime_ns+1_000_000_000
                changed.write_bytes(b'new object'*500)
                os.utime(changed, ns=(timestamp, timestamp))
                manifest = checkpoint.pack(root/'restored', root/'cache', root/'checkpoint', 'same')
            self.assertGreater(manifest['reused_chunks'], 0)
            self.assertTrue(manifest['upload_eligible'])
            checkpoint.restore(root/'checkpoint', root/'again', root/'cache', 'same')
            self.assertEqual((root/'again/obj/first.o').read_bytes(), b'new object'*500)
            self.assertEqual((root/'again/gen/header.h').read_bytes(), b'unchanged header'*500)

    def test_saved_inventory_reports_output_and_compiler_cache_separately(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'cache').mkdir()
            (root/'cache/entry').write_bytes(b'compiler cache')
            manifest = checkpoint.pack(self.make_output(root), root/'cache', root/'checkpoint', 'same')
            self.assertEqual(manifest['inventory']['objects']['files'], 1)
            self.assertEqual(manifest['inventory']['sccache']['files'], 1)

    def test_compatibility_tracks_overlay_and_runner_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'tools').mkdir()
            (root/'chromium').mkdir()
            (root/'patches').mkdir()
            (root/'chromium.lock.json').write_text('{}')
            (root/'tools/build_chromium.py').write_text('settings')
            (root/'chromium/source.cc').write_text('first')
            with patch.dict(os.environ, ImageVersion='image-1'):
                first = checkpoint.compatibility(root, 'win-x64', root)
                (root/'chromium/source.cc').write_text('changed')
                self.assertNotEqual(first, checkpoint.compatibility(root, 'win-x64', root))
                (root/'chromium/source.cc').write_text('first')
            with patch.dict(os.environ, ImageVersion='image-2'):
                self.assertNotEqual(first, checkpoint.compatibility(root, 'win-x64', root))

    def test_normalization_leaves_output_and_git_state_untouched(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = self.make_output(root)
            (root/'.git').mkdir()
            (root/'.git/config').write_text('git state')
            (root/'source.cc').write_text('source')
            before = [(path, path.stat().st_mtime_ns) for path in [out/'.ninja_log', root/'.git/config']]
            checkpoint.normalize_inputs([root])
            self.assertEqual((root/'source.cc').stat().st_mtime_ns, checkpoint.INPUT_EPOCH_NS)
            for path, timestamp in before:
                self.assertEqual(path.stat().st_mtime_ns, timestamp)

    def test_path_traversal_and_symlink_escape_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for member in ['../escape', '/absolute', 'C:/escape', 'a/../../escape', 'a\\b']:
                with self.subTest(member=member), self.assertRaises(ValueError):
                    checkpoint.safe_path(root, member)

    def test_capacity_keeps_a_valid_partial_checkpoint(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = self.make_output(root)
            (out/'obj/first.o').write_bytes(os.urandom(12000))
            with patch('checkpoint.CHUNK_BYTES', 512):
                manifest = checkpoint.pack(out, root/'cache', root/'checkpoint', 'same', limit=8000)
            self.assertTrue(manifest['partial'])
            self.assertLessEqual(sum(path.stat().st_size for path in (root/'checkpoint').iterdir()), 8000)
            self.assertIn('out/.ninja_log', manifest['files'])
            checkpoint.restore(root/'checkpoint', root/'restored', root/'cache', 'same')

    def test_missing_archive_member_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkpoint.pack(self.make_output(root), root/'cache', root/'checkpoint', 'same')
            path = root/'checkpoint/manifest.json'
            manifest = json.loads(path.read_text())
            manifest['files']['out/missing.o'] = {'size': 1, 'mtime_ns': 1, 'mode': 420}
            path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, 'incomplete or corrupt'):
                checkpoint.restore(root/'checkpoint', root/'restored', root/'cache', 'same')

    def test_only_own_platform_same_ref_is_replaced(self):
        prefix = 'nullnium-resume-'+checkpoint.FORMAT+'-'
        entries = [{'id': 1, 'key': prefix+'win-x64-old', 'ref': 'refs/heads/main', 'size_in_bytes': 100},
                   {'id': 2, 'key': prefix+'linux-x64-old', 'ref': 'refs/heads/main', 'size_in_bytes': 100},
                   {'id': 3, 'key': prefix+'win-x64-other', 'ref': 'refs/heads/dev', 'size_in_bytes': 100}]
        self.assertEqual(prune_checkpoints.removal_plan(entries, 'win-x64', 'refs/heads/main', 1000), [])

    def test_verified_upload_keeps_a_previous_full_generation_and_other_os(self):
        prefix = 'nullnium-resume-'+checkpoint.FORMAT+'-'
        entries = [{'id': 1, 'key': prefix+'win-x64-old', 'ref': 'refs/heads/main', 'size_in_bytes': 100, 'created_at': '1'},
                   {'id': 2, 'key': prefix+'win-x64-new-initial', 'ref': 'refs/heads/main', 'size_in_bytes': 100, 'created_at': '2'},
                   {'id': 3, 'key': prefix+'win-x64-new', 'ref': 'refs/heads/main', 'size_in_bytes': 100, 'created_at': '3'},
                   {'id': 4, 'key': prefix+'linux-x64-other', 'ref': 'refs/heads/main', 'size_in_bytes': 100, 'created_at': '1'}]
        removed = prune_checkpoints.obsolete_after_verification(entries, 'win-x64', 'refs/heads/main', prefix+'win-x64-new')
        self.assertEqual([entry['id'] for entry in removed], [2])

    def test_storage_pressure_only_reclaims_own_platform(self):
        prefix = 'nullnium-resume-'+checkpoint.FORMAT+'-'
        entries = [{'id': 1, 'key': prefix+'win-x64-old', 'ref': 'refs/heads/main', 'size_in_bytes': 4_000_000_000},
                   {'id': 2, 'key': prefix+'linux-x64-other', 'ref': 'refs/heads/main', 'size_in_bytes': 4_000_000_000}]
        self.assertEqual([entry['id'] for entry in prune_checkpoints.removal_plan(entries, 'win-x64', 'refs/heads/main')], [1])

    def test_unrelated_storage_cannot_increase_the_free_budget(self):
        entries = [{'id': 1, 'key': 'unrelated', 'ref': 'refs/heads/main', 'size_in_bytes': 1_000_000_000}]
        with self.assertRaisesRegex(RuntimeError, 'free storage budget'):
            prune_checkpoints.removal_plan(entries, 'win-x64', 'refs/heads/main')

    def test_cache_probe_rejects_uncacheable_compilation(self):
        with self.assertRaisesRegex(RuntimeError, 'no cacheable requests'):
            verify_compiler_cache.verify_statistics({'stats': {'compile_requests': 2, 'requests_not_cacheable': 2}})
        with self.assertRaisesRegex(RuntimeError, 'no cacheable requests'):
            verify_compiler_cache.verify_statistics({'stats': {'compile_requests': 2, 'requests_not_cacheable': 2}}, restored=True)
        verify_compiler_cache.verify_statistics({'stats': {'compile_requests': 2, 'cache_misses': {'counts': {'C/C++': 2}}}})
        verify_compiler_cache.verify_statistics({'stats': {}}, restored=True)


if __name__ == '__main__':
    unittest.main()
