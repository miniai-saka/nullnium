"""Repair legacy checkpoints without changing existing MC headers or scripts."""
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from windows_resources import restore_message_payloads


class WindowsResourcesTest(unittest.TestCase):
    def fixture(self, root, generated='gen'):
        source, out = root/'src', root/'out'
        canonical = source/'third_party/win_build_output/mc/chrome/common/win'
        restored = out/generated/'chrome/common/win'
        canonical.mkdir(parents=True)
        restored.mkdir(parents=True)
        rc = b'LANGUAGE 0x9,0x1\n1 11 "MSG00409.bin"\n'
        (canonical/'eventlog_messages.rc').write_bytes(rc)
        (canonical/'MSG00409.bin').write_bytes(b'pinned message table')
        (restored/'eventlog_messages.rc').write_bytes(rc)
        (restored/'eventlog_messages.h').write_bytes(b'existing header')
        return source, out, canonical, restored

    def test_missing_unlogged_payload_is_restored_without_touching_tracked_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, out, _, restored = self.fixture(Path(temporary))
            tracked = [restored/'eventlog_messages.rc', restored/'eventlog_messages.h']
            timestamp = 1700000000123400000
            for path in tracked:
                os.utime(path, ns=(timestamp, timestamp))
            result = restore_message_payloads(source, out)
            self.assertEqual(len(result['restored_payloads']), 1)
            self.assertEqual((restored/'MSG00409.bin').read_bytes(), b'pinned message table')
            for path in tracked:
                self.assertEqual(path.stat().st_mtime_ns, timestamp)

    def test_existing_matching_payload_is_not_rewritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, out, _, restored = self.fixture(Path(temporary))
            restore_message_payloads(source, out)
            before = (restored/'MSG00409.bin').stat().st_mtime_ns
            self.assertEqual(restore_message_payloads(source, out)['restored_payloads'], [])
            self.assertEqual((restored/'MSG00409.bin').stat().st_mtime_ns, before)

    def test_windows_line_endings_do_not_invalidate_the_same_resource(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, out, _, restored = self.fixture(Path(temporary))
            rc = restored/'eventlog_messages.rc'
            rc.write_bytes(rc.read_bytes().replace(b'\n', b'\r\n'))
            self.assertEqual(len(restore_message_payloads(source, out)['restored_payloads']), 1)

    def test_resource_from_a_different_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, out, _, restored = self.fixture(Path(temporary))
            (restored/'eventlog_messages.rc').write_bytes(b'different resource')
            with self.assertRaisesRegex(RuntimeError, 'resource script differs'):
                restore_message_payloads(source, out)
            self.assertFalse((restored/'MSG00409.bin').exists())

    def test_existing_different_payload_is_rejected_without_overwriting_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, out, _, restored = self.fixture(Path(temporary))
            (restored/'MSG00409.bin').write_bytes(b'different payload')
            with self.assertRaisesRegex(RuntimeError, 'message payload differs'):
                restore_message_payloads(source, out)
            self.assertEqual((restored/'MSG00409.bin').read_bytes(), b'different payload')

    def test_secondary_toolchain_output_is_repaired(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, out, _, restored = self.fixture(Path(temporary), 'win_clang_x64/gen')
            self.assertEqual(len(restore_message_payloads(source, out)['restored_payloads']), 1)
            self.assertTrue((restored/'MSG00409.bin').is_file())

    def test_cold_build_does_not_create_outputs_ahead_of_the_mc_action(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, out, _, restored = self.fixture(Path(temporary))
            (restored/'eventlog_messages.rc').unlink()
            self.assertEqual(restore_message_payloads(source, out)['matched_scripts'], 0)
            self.assertFalse((restored/'MSG00409.bin').exists())


if __name__ == '__main__':
    unittest.main()
