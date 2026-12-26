"""Exercise GN preparation without fetching or compiling Chromium."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import depot_tools
import build_chromium
from process_runner import Outcome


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
            with patch('build_chromium.run', return_value=Outcome(0, 'success', 0)) as run:
                with patch('shutil.which', return_value=str(workspace/'cache tools/sccache')):
                    with patch('subprocess.Popen') as spawn:
                        self.assertEqual(build_chromium.main([str(workspace), '--stage', 'generate']), 0)
                        commands = [call.args[0] for call in run.call_args_list]
                        self.assertEqual(commands[0], [str(executable), str(depot / 'gn.py'), '--version'])
                        self.assertEqual(commands[1], [str(executable), str(depot / 'gn.py'), 'gen',
                                                      'out/Nullnium', '--check', '--fail-on-unused-args'])
                        spawn.assert_not_called()
            settings = (source / 'out/Nullnium/args.gn').read_text(encoding='utf-8')
            self.assertIn('target_cpu="x64"\n', settings)
            self.assertIn('use_remoteexec=false\n', settings)
            self.assertIn('use_siso=false\n', settings)
            self.assertIn('clang_use_chrome_plugins=false\n', settings)
            self.assertIn('use_clang_modules=false\n', settings)
            self.assertIn('cc_wrapper="\\"', settings)

    def test_missing_python_fails_before_gn_or_compilation(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-build-') as temporary:
            with patch('build_chromium.run') as run, patch('subprocess.Popen') as spawn:
                with self.assertRaisesRegex(RuntimeError, 'not initialized'):
                    build_chromium.main([temporary, '--stage', 'generate'])
                run.assert_not_called()
                spawn.assert_not_called()

    def test_object_targets_require_changed_network_code_and_reject_escape(self):
        target = 'obj/services/network/network_service/network_context.o'
        self.assertEqual(build_chromium.object_targets(['', target, target, 'Done.']), [target])
        with self.assertRaisesRegex(RuntimeError, 'network_context'):
            build_chromium.object_targets(['obj/base/base.o'])
        with self.assertRaisesRegex(RuntimeError, 'outside'):
            build_chromium.object_targets([target, 'obj/../../escape.o'])

    def test_memory_pressure_retries_fewer_jobs_but_time_budget_does_not(self):
        responses = [Outcome(75, 'memory_pressure', 1), Outcome(0, 'success', 1)]
        # These are simulated pressure events, not a real runner shortage.
        with patch('build_chromium.emit'), patch('build_chromium.parallel_jobs', return_value=4), patch('shutil.which', return_value=None):
            with patch('build_chromium.run', side_effect=responses) as run:
                result = build_chromium.compile_targets(Path('python'), Path('autoninja.py'), ['chrome'],
                                                       Path('.'), {}, 9999999999, 'test')
                self.assertEqual(result.code, 0)
                self.assertEqual([call.args[0][5] for call in run.call_args_list], ['4', '2'])
            with patch('build_chromium.run', return_value=Outcome(124, 'time_budget', 1)) as run:
                result = build_chromium.compile_targets(Path('python'), Path('autoninja.py'), ['chrome'],
                                                       Path('.'), {}, 0, 'test')
                self.assertEqual(result.code, 124)
                run.assert_called_once()

    def test_collect_errors_preserves_failure_and_only_changes_failure_limit(self):
        for collect_errors in [False, True]:
            with self.subTest(collect_errors=collect_errors):
                with patch('build_chromium.parallel_jobs', return_value=4):
                    with patch('build_chromium.run', return_value=Outcome(1, 'command_failed', 1)) as run:
                        result = build_chromium.compile_targets(
                            Path('python'), Path('autoninja.py'), ['obj/changed.o'],
                            Path('.'), {}, 9999999999, 'test', collect_errors=collect_errors)
                self.assertEqual(result.code, 1)
                self.assertEqual(result.reason, 'command_failed')
                command = run.call_args.args[0]
                self.assertEqual(command[:6], ['python', 'autoninja.py', '-C', 'out/Nullnium', '-j', '4'])
                self.assertEqual(command[6:], ['-k', '0', 'obj/changed.o'] if collect_errors else ['obj/changed.o'])
                run.assert_called_once()

    def test_precheck_uses_gn_outputs_instead_of_webui_template_name(self):
        for extension in ['o', 'obj']:
            with self.subTest(extension=extension), tempfile.TemporaryDirectory(prefix='nullnium-targets-') as temporary:
                root = Path(temporary)
                (root/'src/out/Nullnium').mkdir(parents=True)
                (root/'src/out/Nullnium/build.ninja').touch()
                network = 'obj/services/network/network_service/network_context.'+extension
                manifests = ['gen/'+directory+'/build_ts_manifest.json' for directory in build_chromium.WEBUI_DIRECTORIES]
                # Real build_ts outputs include many generated JS files. They
                # must not all become arguments to the Windows compiler driver.
                outputs = [network, *manifests]+[f'gen/chrome/browser/resources/settings/file_{index}.js' for index in range(1000)]

                def discover(command, **kwargs):
                    self.assertEqual(command[2:4], ['outputs', 'out/Nullnium'])
                    for directory in build_chromium.WEBUI_DIRECTORIES:
                        self.assertIn('//'+directory+':build_ts', command)
                    kwargs['transcript_path'].write_text('\n'.join(outputs), encoding='utf-8')
                    return Outcome(0, 'success', 0)

                with patch('build_chromium.python_executable', return_value=Path(sys.executable)):
                    with patch('build_chromium.run', side_effect=discover):
                        with patch('build_chromium.compile_targets', return_value=Outcome(0, 'success', 0)) as compile:
                            self.assertEqual(build_chromium.main([temporary, '--stage', 'precheck']), 0)
                targets = compile.call_args.args[2]
                self.assertEqual(targets, [network, *manifests])
                self.assertEqual(compile.call_args.kwargs, {'collect_errors': True})
                self.assertFalse(any(':' in target for target in targets))

    def test_missing_webui_manifest_fails_before_siso_scheduling(self):
        with self.assertRaisesRegex(RuntimeError, 'WebUI compile manifest'):
            build_chromium.precheck_targets(['obj/services/network/network_service/network_context.o'])

    def test_hash_bridge_requires_its_actual_object(self):
        target = 'obj/nullnium/download_support/download_support.obj'
        self.assertEqual(build_chromium.object_targets([target], required_basename='download_support'), [target])
        with self.assertRaisesRegex(RuntimeError, 'download_support'):
            build_chromium.object_targets(['obj/services/network/network_context.o'], required_basename='download_support')

    def test_hash_bridge_stage_isolates_the_changed_ownership_code(self):
        for extension in ['o', 'obj']:
            with self.subTest(extension=extension), tempfile.TemporaryDirectory(prefix='nullnium-bridge-') as temporary:
                root = Path(temporary)
                (root/'src/out/Nullnium').mkdir(parents=True)
                (root/'src/out/Nullnium/build.ninja').touch()
                target = 'obj/nullnium/download_support/download_support.'+extension

                def discover(command, **kwargs):
                    self.assertEqual(command[2:], ['outputs', 'out/Nullnium', 'nullnium/download_support.cc'])
                    kwargs['transcript_path'].write_text(target, encoding='utf-8')
                    return Outcome(0, 'success', 0)

                with patch('build_chromium.python_executable', return_value=Path(sys.executable)):
                    with patch('build_chromium.run', side_effect=discover):
                        with patch('build_chromium.compile_targets', return_value=Outcome(0, 'success', 0)) as compile:
                            self.assertEqual(build_chromium.main([temporary, '--stage', 'bridge']), 0)
                self.assertEqual(compile.call_args.args[2], [target])
                self.assertEqual(compile.call_args.args[-1], 'hash-bridge')

    def test_webui_stage_requests_typecheck_and_lint_outputs_before_cpp(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-webui-') as temporary:
            root = Path(temporary)
            (root/'src/out/Nullnium').mkdir(parents=True)
            (root/'src/out/Nullnium/build.ninja').touch()
            expected = [f'gen/{directory}/{name}' for directory in build_chromium.WEBUI_DIRECTORIES
                        for name in ['build_ts_manifest.json', 'eslint.config.mjs']]

            def discover(command, **kwargs):
                self.assertEqual(command[2:4], ['outputs', 'out/Nullnium'])
                self.assertEqual(set(command[4:]), {
                    f'//{directory}:{target}' for directory in build_chromium.WEBUI_DIRECTORIES
                    for target in ['build_ts', 'lint_ts']})
                kwargs['transcript_path'].write_text('\n'.join(expected), encoding='utf-8')
                return Outcome(0, 'success', 0)

            with patch('build_chromium.python_executable', return_value=Path(sys.executable)):
                with patch('build_chromium.run', side_effect=discover):
                    with patch('build_chromium.compile_targets', return_value=Outcome(0, 'success', 0)) as compile:
                        self.assertEqual(build_chromium.main([temporary, '--stage', 'webui']), 0)
            self.assertEqual(compile.call_args.args[2], expected)
            self.assertEqual(compile.call_args.args[-1], 'webui-types-and-eslint')

    def test_webui_lint_cannot_be_silently_omitted(self):
        manifests = [f'gen/{directory}/build_ts_manifest.json' for directory in build_chromium.WEBUI_DIRECTORIES]
        with self.assertRaisesRegex(RuntimeError, 'ESLint output'):
            build_chromium.webui_targets(manifests, include_lint=True)

    def test_failed_webui_stage_propagates_failure_without_cpp_build(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-webui-failure-') as temporary:
            root = Path(temporary)
            (root/'src/out/Nullnium').mkdir(parents=True)
            (root/'src/out/Nullnium/build.ninja').touch()
            outputs = [f'gen/{directory}/{name}' for directory in build_chromium.WEBUI_DIRECTORIES
                       for name in ['build_ts_manifest.json', 'eslint.config.mjs']]

            def discover(command, **kwargs):
                kwargs['transcript_path'].write_text('\n'.join(outputs), encoding='utf-8')
                return Outcome(0, 'success', 0)

            with patch('build_chromium.python_executable', return_value=Path(sys.executable)):
                with patch('build_chromium.run', side_effect=discover), patch('shutil.copy2') as copy:
                    with patch('build_chromium.compile_targets', return_value=Outcome(1, 'command_failed', 0)) as compile:
                        self.assertEqual(build_chromium.main([temporary, '--stage', 'webui']), 1)
            compile.assert_called_once()
            copy.assert_not_called()

    def test_time_budget_cannot_mark_an_incomplete_browser_successful(self):
        with tempfile.TemporaryDirectory(prefix='nullnium-budget-') as temporary:
            root = Path(temporary)
            (root/'src/out/Nullnium').mkdir(parents=True)
            (root/'src/out/Nullnium/build.ninja').touch()
            with patch('build_chromium.python_executable', return_value=Path(sys.executable)):
                with patch('build_chromium.shutil.copy2'), patch('build_chromium.run') as run:
                    with patch('build_chromium.compile_targets', return_value=Outcome(124, 'time_budget', 1)):
                        with patch.dict(os.environ, GITHUB_OUTPUT=str(root/'output'), GITHUB_STEP_SUMMARY=str(root/'summary')):
                            self.assertEqual(build_chromium.main([temporary, '--stage', 'compile']), 124)
                        self.assertEqual((root/'output').read_text(), 'completed=false\n')
                        run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
