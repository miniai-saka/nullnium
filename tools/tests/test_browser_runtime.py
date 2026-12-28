"""Regress missing Windows private assemblies without building Chromium locally."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from browser_runtime import (check_activation_context, copy_runtime, required_files,
                             source_version, validate_runtime)
from browser_smoke import cleanup_startup_directory, fixture, local_fixture, run_headless, startup_directory


VERSION = '159.0.8154.113'
MANIFEST = ("<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>"
            f"<assemblyIdentity name='{VERSION}' version='{VERSION}' type='win32'/>"
            "<file name='chrome_elf.dll'/></assembly>")


class BrowserRuntimeTest(unittest.TestCase):
    def runtime(self, root, windows=True):
        output = root/'out'
        output.mkdir()
        for name in required_files(windows, VERSION):
            (output/name).write_bytes(b'runtime fixture')
        if windows:
            (output/(VERSION+'.manifest')).write_text(MANIFEST, encoding='utf-8')
        return output

    def test_windows_stage_copies_required_version_assembly(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = self.runtime(root)
            (output/'notification_helper.exe').write_bytes(b'notification fixture')
            (output/'nullnium_tests.exe').write_bytes(b'test fixture')
            stage = root/'stage'
            copy_runtime(output, stage, True, VERSION)
            self.assertEqual((stage/(VERSION+'.manifest')).read_text(encoding='utf-8'), MANIFEST)
            self.assertTrue((stage/'notification_helper.exe').is_file())
            self.assertFalse((stage/'nullnium_tests.exe').exists())
            validate_runtime(stage, True, VERSION)

    def test_missing_version_manifest_stops_before_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = self.runtime(root)
            (output/(VERSION+'.manifest')).unlink()
            with self.assertRaisesRegex(RuntimeError, 'Missing browser runtime: .*manifest'):
                copy_runtime(output, root/'stage', True, VERSION)
            self.assertFalse((root/'stage').exists())

    def test_invalid_assembly_cannot_be_packaged(self):
        cases = [('<broken', 'Invalid browser assembly manifest'),
                 (MANIFEST.replace("name='"+VERSION+"'", "name='1.0.0.0'"), 'assembly identity'),
                 (MANIFEST.replace("version='"+VERSION+"'", "version='1.0.0.0'"), 'assembly identity'),
                 (MANIFEST.replace('chrome_elf.dll', 'chrome.dll'), 'does not reference chrome_elf'),
                 (MANIFEST.replace('</assembly>', "<file name='missing.dll'/></assembly>"),
                  'Missing browser assembly file'),
                 (MANIFEST.replace('</assembly>', "<file name='../outside.dll'/></assembly>"),
                  'Invalid browser assembly file reference')]
        for manifest, message in cases:
            with self.subTest(message=message), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                output = self.runtime(root)
                (output/(VERSION+'.manifest')).write_text(manifest, encoding='utf-8')
                with self.assertRaisesRegex(RuntimeError, message):
                    copy_runtime(output, root/'stage', True, VERSION)

    def test_source_version_must_match_the_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'chrome').mkdir()
            version = root/'chrome/VERSION'
            version.write_text('MAJOR=159\nMINOR=0\nBUILD=8154\nPATCH=113\n', encoding='utf-8')
            self.assertEqual(source_version(root, VERSION), VERSION)
            with self.assertRaisesRegex(RuntimeError, 'differs from chromium.lock'):
                source_version(root, '159.0.8154.112')
            version.write_text('MAJOR=159\nMAJOR=160\n', encoding='utf-8')
            with self.assertRaisesRegex(RuntimeError, 'Invalid Chromium'):
                source_version(root, VERSION)

    def test_linux_stage_does_not_require_a_windows_assembly(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = self.runtime(root, windows=False)
            copy_runtime(output, root/'stage', False, VERSION)
            validate_runtime(root/'stage', False, VERSION)

    @unittest.skipUnless(os.name == 'nt', 'Windows activation context API')
    def test_windows_api_rejects_missing_private_assembly_and_accepts_valid_layout(self):
        namespace = 'urn:schemas-microsoft-com:asm.v1'
        identity = "<assemblyIdentity name='Nullnium.Packaging.Fixture' version='1.0.0.0' type='win32'/>"
        for present in [False, True]:
            with self.subTest(present=present), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                application = root/'application.manifest'
                application.write_text(f"<assembly xmlns='{namespace}' manifestVersion='1.0'>"
                                       '<dependency><dependentAssembly>'+identity+
                                       '</dependentAssembly></dependency></assembly>', encoding='utf-8')
                if present:
                    (root/'fixture.dll').write_bytes(b'not loaded by CreateActCtx')
                    (root/'Nullnium.Packaging.Fixture.manifest').write_text(
                        f"<assembly xmlns='{namespace}' manifestVersion='1.0'>"+identity+
                        "<file name='fixture.dll'/></assembly>", encoding='utf-8')
                    check_activation_context(application, root)
                else:
                    with self.assertRaisesRegex(RuntimeError, 'Windows activation context failed'):
                        check_activation_context(application, root)

    def test_smoke_page_requires_an_executed_dom_attribute(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            arguments, expected = fixture(root)
            self.assertNotIn(expected, (root/'startup.html').read_text(encoding='utf-8'))
            self.assertEqual(arguments[-1], (root/'startup.html').as_uri())
            with self.assertRaisesRegex(RuntimeError, 'did not render and execute'):
                run_headless([sys.executable, '-c', 'print("no rendered DOM")'], expected, root,
                             'fixture-missing-dom', os.environ.copy(), 10)

    def test_smoke_rejects_failed_process_even_with_matching_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            with self.assertRaisesRegex(RuntimeError, 'browser exited with 17'):
                run_headless([sys.executable, '-c', 'print("matched DOM"); raise SystemExit(17)'],
                             'matched DOM', root, 'fixture-browser-failed', os.environ.copy(), 10)

    def test_http_fixture_requires_the_network_service(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            with local_fixture(root) as (arguments, expected):
                self.assertTrue(arguments[-1].startswith('http://127.0.0.1:'))
                with urllib.request.urlopen(arguments[-1], timeout=5) as response:
                    content = response.read().decode('utf-8')
                self.assertIn('Nullnium startup smoke', content)
                self.assertNotIn(expected, content)

    def test_service_failure_is_not_accepted_even_when_the_dom_matches(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            with self.assertRaisesRegex(RuntimeError, 'sandbox or service startup failure'):
                run_headless([sys.executable, '-c', 'print("matched DOM\\nSandbox cannot access executable")'],
                             'matched DOM', root, 'fixture-service-failed', os.environ.copy(), 10)

    def test_startup_cleanup_removes_runtime_files_beyond_max_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            with startup_directory(parent, 'startup-long-') as directory:
                nested = directory/('a'*90)/('b'*90)/('c'*90)
                path = str(nested)
                if os.name == 'nt':
                    path = '\\\\?\\'+path
                Path(path).mkdir(parents=True)
                (Path(path)/'runtime.txt').write_text('temporary runtime', encoding='utf-8')
            self.assertFalse(directory.exists())

    def test_startup_cleanup_refuses_a_different_parent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            sibling = root/'keep'
            sibling.mkdir()
            with self.assertRaisesRegex(RuntimeError, 'escaped its temporary parent'):
                cleanup_startup_directory(sibling, root/'wrong-parent')
            self.assertTrue(sibling.is_dir())


if __name__ == '__main__':
    unittest.main()
