"""Exercise offline provisioning through the actual unprivileged worker, with a disposable HOME."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REMOTE = Path(__file__).resolve().parents[1]/'src/SafeCode.Core/Remote'
sys.path.insert(0, str(REMOTE))
import agent


class UsagePlugins(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.plugins = self.home/'.claude-code-ui/plugins'
        self.claude = self.plugins/'claude-usage'
        self.codex = self.plugins/'codex-usage'
        self.log = self.enterContext(patch.object(agent, 'log'))
        self.worker = self.enterContext(patch.object(agent, 'user_files', side_effect=self.run_worker))
        self.enterContext(patch.multiple(agent, API_DIRECTORY=self.home/'api', NODE_ROOT=self.home/'node'))

    def run_worker(self, operation, relative, **params):
        request = dict(operation=operation, relative=relative, **params)
        return subprocess.run([sys.executable, '-I', '-c', agent.USER_FILES],
                              env={'HOME':str(self.home), 'PATH':''}, input=json.dumps(request),
                              text=True, capture_output=True, check=True, timeout=8)

    def fingerprint(self, path):
        return {p.relative_to(path): (p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes())
                for p in path.rglob('*') if p.is_file()}

    def test_fresh_and_repeat_without_git_node_or_network(self):
        agent.ensure_cloud_usage_plugins()
        for path in (self.claude, self.codex):
            manifest = json.loads((path/'manifest.json').read_text())
            self.assertEqual(manifest['name'], path.name)
            for key in ('entry', 'server', 'icon'):
                self.assertGreater((path/manifest[key]).stat().st_size, 0)
            self.assertTrue((path/'LICENSE').is_file())
        before = self.fingerprint(self.plugins)
        self.log.reset_mock()
        agent.ensure_cloud_usage_plugins()
        self.assertEqual(before, self.fingerprint(self.plugins))
        self.log.assert_not_called()

    def test_only_missing_plugin_is_installed_and_disabled_custom_checkout_is_untouched(self):
        agent.ensure_cloud_usage_plugins()
        config = self.plugins.parent/'plugins.json'
        config.write_text('{"claude-usage":{"enabled":false}}')
        renamed = self.plugins/'custom'
        self.claude.rename(renamed)
        (renamed/'dist/index.js').write_text('customized')
        before = self.fingerprint(renamed)
        shutil.rmtree(self.codex)
        agent.ensure_cloud_usage_plugins()
        self.assertEqual(before, self.fingerprint(renamed))
        self.assertEqual(config.read_text(), '{"claude-usage":{"enabled":false}}')
        self.assertFalse(self.claude.exists())
        self.assertTrue((self.codex/'dist/server.js').is_file())

    def test_incomplete_matching_build_only_recovers_missing_files(self):
        agent.ensure_cloud_usage_plugins()
        server = self.claude/'dist/server.js'
        content = server.read_bytes()
        server.unlink()
        (self.claude/'dist/index.js').write_text('local edits')
        before = self.fingerprint(self.plugins)
        agent.ensure_cloud_usage_plugins()
        after = self.fingerprint(self.plugins)
        self.assertEqual(after.pop(server.relative_to(self.plugins))[2], content)
        self.assertEqual(before, after)

    def test_conflict_or_failure_does_not_block_the_other_plugin(self):
        self.claude.mkdir(parents=True)
        (self.claude/'keep').write_text('custom')
        agent.ensure_cloud_usage_plugins()
        self.assertEqual([p.name for p in self.claude.iterdir()], ['keep'])
        self.assertTrue((self.codex/'dist/server.js').is_file())
        self.assertIn('Claude Usage 插件目录存在冲突', str(self.log.call_args_list))
        shutil.rmtree(self.codex)
        def fail_first(*args, **kwargs):
            if kwargs['name'] == 'claude-usage':
                raise RuntimeError('private details')
            return self.run_worker(*args, **kwargs)
        self.worker.side_effect = fail_first
        agent.ensure_cloud_usage_plugins()
        self.assertIn('Claude Usage 插件安装失败', str(self.log.call_args_list))
        self.assertNotIn('private details', str(self.log.call_args_list))
        self.assertTrue((self.codex/'dist/server.js').is_file())

    def test_untrusted_bundle_or_redirect_never_writes_plugins(self):
        with patch.object(agent, 'USAGE_PLUGINS_SHA256', '0'*64):
            agent.ensure_cloud_usage_plugins()
            self.worker.assert_not_called()
        self.plugins.parent.mkdir()
        other = self.home/'other'
        other.mkdir()
        self.plugins.symlink_to(other, target_is_directory=True)
        agent.ensure_cloud_usage_plugins()
        self.assertFalse(list(other.iterdir()))

    def test_background_cloud_setup_carries_the_verified_bundle(self):
        modules = self.home/'modules'
        modules.mkdir()
        for name in ('agent.py', 'network.py', 'socks_egress.py', 'cloudcli-lock.json.gz'):
            (modules/name).touch()
        archive = REMOTE/'usage-plugins.zip'
        shutil.copyfile(archive, modules/archive.name)
        with patch.multiple(agent, STATE=self.home, __file__=str(modules/'agent.py')), patch.object(agent, 'run'):
            job = agent.start_job({'op':'cloud'})
        job_file = self.home/'jobs'/job['jobId']/archive.name
        self.assertEqual(job_file.read_bytes(), archive.read_bytes())


if __name__ == '__main__':
    unittest.main()
