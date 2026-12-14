"""Exercise optional installation and the managed CloudCLI cutover with disposable files."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
REMOTE = ROOT/'src/SafeCode.Core/Remote'
sys.path[:0] = [str(REMOTE), str(ROOT/'tools/desktop-api')]
import agent
import configure_cloudcli as configure


class Deployment(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.home = self.root/'workspace'
        self.home.mkdir()
        self.enterContext(patch.object(agent, 'log'))

    def user_files(self, operation, relative, **params):
        request = {'operation': operation, 'relative': relative, **params}
        env = {'HOME': str(self.home), 'PATH': str(self.root)+':/usr/bin:/bin'}
        result = subprocess.run([sys.executable, '-I', '-c', agent.USER_FILES], input=json.dumps(request),
                                text=True, env=env, capture_output=True, timeout=8)
        if result.returncode:
            raise RuntimeError(result.stderr)

    def test_optional_codex_is_independent_and_existing_program_is_preserved(self):
        self.assertEqual(agent.TASKS[-3:], ['claude', 'codex', 'ssh'])
        self.assertIn('codex', agent.LONG_OPERATIONS)
        with (patch.object(agent, 'home', return_value=self.home), patch.object(agent, 'apt') as apt,
              patch.object(agent, 'codex_version', return_value='9.9.9') as version):
            agent.setup_codex({})
            apt.assert_not_called()
            target = self.home/'.local/bin/codex'
            target.parent.mkdir(parents=True)
            target.symlink_to(self.home/'missing')
            version.return_value = ''
            with self.assertRaisesRegex(RuntimeError, '未覆盖'):
                agent.setup_codex({})
            self.assertTrue(target.is_symlink())
            apt.assert_not_called()

    def test_tampered_archive_never_reaches_workspace(self):
        def download(args, **_):
            Path(args[args.index('-o')+1]).write_bytes(b'invalid content')
        staging = tempfile.TemporaryDirectory(dir=self.root)
        with (patch.object(agent, 'home', return_value=self.home), patch.object(agent, 'apt'),
              patch.object(agent.os, 'uname', return_value=SimpleNamespace(machine='x86_64')),
              patch.object(agent, 'secure_root_directory'), patch.object(agent, 'run', side_effect=download),
              patch.object(agent.tempfile, 'TemporaryDirectory', return_value=staging),
              patch.object(agent, 'user_files') as files):
            with self.assertRaisesRegex(RuntimeError, '校验失败'):
                agent.setup_codex({})
            files.assert_not_called()

    def test_native_cli_preserves_helpers_and_refuses_an_archive_escape(self):
        runner = self.root/'setpriv'
        runner.write_text('#!/bin/sh\nshift\nexec "$@"\n')
        runner.chmod(0o755)
        for arch in agent.CODEX_RELEASES:
            prefix = 'package/vendor/'+arch+'-unknown-linux-musl/'
            archive = self.root/'release.tar.gz'
            target = self.home/'.local/bin/codex'
            request = dict(source=str(archive), prefix=prefix, release=agent.CODEX_VERSION)
            for dangerous in (True, False):
                with tarfile.open(archive, 'w:gz') as package:
                    for name in ('bin/codex', '../escape' if dangerous else 'codex-resources/bwrap'):
                        body = ('#!/bin/sh\necho codex-cli '+agent.CODEX_VERSION+'\n').encode()
                        record = tarfile.TarInfo(prefix+name)
                        record.size, record.mode = len(body), 0o755
                        package.addfile(record, io.BytesIO(body))
                if dangerous:
                    with self.assertRaisesRegex(RuntimeError, '路径无效'):
                        self.user_files('install_codex', '.local/bin/codex', **request)
                    self.assertFalse(target.exists())
                    self.assertFalse(list(self.home.rglob('escape')))
                else:
                    self.user_files('install_codex', '.local/bin/codex', **request)
                    self.assertTrue((target.resolve().parents[1]/'codex-resources/bwrap').is_file())
                    with self.assertRaisesRegex(RuntimeError, '已有 Codex'):
                        self.user_files('install_codex', '.local/bin/codex', **request)
                    target.unlink()
        self.assertFalse((self.home/'.codex').exists())

    def test_lock_matches_approved_release_and_both_architectures(self):
        data = (REMOTE/'cloudcli-lock.json').read_bytes().replace(b'\r\n', b'\n')
        self.assertEqual(hashlib.sha256(data).hexdigest(), agent.CLOUDCLI_LOCK_SHA256)
        packages = json.loads(data)['packages']
        self.assertEqual(packages[str(agent.CLOUDCLI_PACKAGE)]['version'], agent.CLOUDCLI_VERSION)
        for platform in ('x64', 'arm64'):
            self.assertTrue(packages['node_modules/@vscode/ripgrep-linux-'+platform]['optional'])
        for name, record in packages.items():
            if name:
                self.assertTrue(record['resolved'].startswith('https://registry.npmjs.org/'))
                self.assertTrue(record['integrity'].startswith('sha512-'))
        (self.root/'cloudcli-lock.json.gz').write_bytes(gzip.compress(data+b' '))
        with (patch.object(agent, '__file__', str(self.root/'agent.py')),
              patch.object(agent, 'install_locked_cloudcli') as install):
            with self.assertRaisesRegex(RuntimeError, '清单校验失败'):
                agent.stage_cloudcli_release(self.root/'next')
            install.assert_not_called()

    def fixture(self):
        self.app = self.root/'cloudcli'
        self.manifest = self.app/agent.CLOUDCLI_PACKAGE/'package.json'
        self.manifest.parent.mkdir(parents=True)
        self.info = {'name':'@cloudcli-ai/cloudcli', 'version':'1.37.7'}
        self.manifest.write_text(json.dumps(self.info))
        self.db = self.home/'.local/state/safe-code-cloud/auth.db'
        self.db.parent.mkdir(parents=True)
        with sqlite3.connect(self.db) as db:
            db.execute('CREATE TABLE sessions(id TEXT)')
            db.execute("INSERT INTO sessions VALUES('original')")
        db.close()
        self.entry = SimpleNamespace(pw_name='workspace', pw_dir=str(self.home))
        self.unit = self.root/'cloud.service'
        self.enterContext(patch.multiple(agent, API_DIRECTORY=self.root/'api', CLOUD_UNIT=self.unit,
                                         API_UNIT=self.root/'api.service', NODE_ROOT=self.root/'node'))
        self.stock = agent.cloudcli_service_definition('workspace', self.home)
        self.unit.write_text(self.stock)
        self.rollback = Mock()
        self.service = self.enterContext(patch.object(agent, 'managed_service'))
        self.enterContext(patch.object(agent, 'user_files', side_effect=self.user_files))
        self.commands = []
        self.busy = False
        self.enterContext(patch.object(agent, 'run', side_effect=self.run_service))
        self.enterContext(patch.object(agent, 'wait_for_cloudcli_start'))
        self.enterContext(patch.object(agent, 'safe_code_api_admin',
                                      side_effect=lambda *_: {'enabled':True,'busy':self.busy}))
        self.stage = self.enterContext(patch.object(agent, 'stage_cloudcli_release', side_effect=self.prepare))
        paths = {self.app, self.app/'node_modules', self.manifest.parent.parent, self.manifest.parent, self.manifest}
        original = type(self.root).stat
        def stat(path, *args, **kwargs):
            result = original(path, *args, **kwargs)
            if path not in paths:
                return result
            return SimpleNamespace(st_uid=0, st_mode=result.st_mode & ~0o022)
        self.enterContext(patch.object(type(self.root), 'stat', stat))

    def prepare(self, path):
        path.mkdir()
        (path/'new-release').touch()

    def run_service(self, args, **kwargs):
        out = ''
        if args[0] == 'systemctl':
            if args[1] in ('stop', 'start'):
                self.commands.append((args[1], args[2]))
            if 'Environment' in args:
                out = f'HOME={self.home} SERVER_PORT=3011 DATABASE_PATH={self.db}'
        if '--probe-managed-cloudcli' in args:
            out = json.dumps({'web':True, 'busy':False})
        return subprocess.CompletedProcess(args, 0, out, '')

    def update(self):
        return agent.gateway_cloudcli_update(self.entry, ['config'], ['admin'], self.rollback)

    def test_external_custom_equal_or_newer_servers_are_not_replaced(self):
        self.fixture()
        for version in (agent.CLOUDCLI_VERSION, '1.37.102', '2.0.0'):
            self.manifest.write_text(json.dumps({**self.info, 'version':version}))
            with self.update() as changed:
                self.assertFalse(changed)
        self.unit.write_text('custom service')
        self.manifest.write_text(json.dumps(self.info))
        with self.update() as changed:
            self.assertFalse(changed)
        self.unit.unlink()
        with self.update() as changed:
            self.assertFalse(changed)
        self.assertFalse(self.commands)
        self.stage.assert_not_called()

    def test_background_update_includes_the_lock_and_upgrade_is_not_a_manual_repair(self):
        self.fixture()
        modules = self.root/'modules'
        modules.mkdir()
        for name in ('agent.py', 'network.py', 'socks_egress.py', 'cloudcli-lock.json.gz',
                     'gateway_web.py', 'gateway_firewall.py', 'browser-bridge.js', 'usage-plugins.zip'):
            (modules/name).write_bytes(b'test')
        state = self.root/'state'
        state.mkdir()
        self.enterContext(patch.multiple(agent, STATE=state, __file__=str(modules/'agent.py')))
        self.enterContext(patch.object(agent,'secure_root_directory'))
        self.enterContext(patch.object(agent,'migrate_default_cloudcli_memory_limit'))
        def bundle(_, path):
            (path/'server.py').write_text('GATEWAY_REVISION = 116\n')
            for name in ('configure_cloudcli.py','desktop_gateway.py','host_control_mcp.py'):
                (path/name).write_text('# fixture\n')
        self.enterContext(patch.object(agent,'gateway_install_files',side_effect=bundle))
        self.enterContext(patch.object(agent,'safe_code_api_admin',
                                       side_effect=lambda *a,**kw: {'enabled':True,'busy':False,'gatewayRevision':107}))
        agent.API_DIRECTORY.mkdir()
        (agent.API_DIRECTORY/'server.py').write_text('GATEWAY_REVISION = 107\n')
        def replace(*args):
            self.assertEqual((self.app/'new-release').exists(), updating)
            self.assertEqual(args[-2:], (None, None))
            return {'gatewayRevision':116}
        self.enterContext(patch.object(agent,'replace_gateway_programs',side_effect=replace))
        ensure_usage = self.enterContext(patch.object(agent, 'ensure_cloud_usage_plugins'))
        for updating in (False, True):
            options={'action':'repair','accepted':True,'reinstallCloudCLI':False,'updateManagedCloudCLI':updating}
            job = agent.start_job({'op':'safe_code_api_repair','options':options})
            folder = state/'jobs'/job['jobId']
            self.assertEqual((folder/'cloudcli-lock.json.gz').exists(), updating)
            for name in ('gateway_web.py', 'gateway_firewall.py', 'browser-bridge.js', 'usage-plugins.zip'):
                self.assertEqual((folder/name).read_bytes(), b'test')
            request = json.loads((folder/'request.json').read_text())
            result = agent.repair_safe_code_api(self.entry,['admin'],request['options'],['python'])
            self.assertEqual(result['gatewayRevision'],116)
            self.assertEqual(self.stage.call_count,int(updating))
            ensure_usage.assert_called_once_with()
            ensure_usage.reset_mock()

        job = agent.start_job({'op':'safe_code_api_repair','options':{'action':'cleanup'}})
        self.assertEqual((state/'jobs'/job['jobId']/'gateway_firewall.py').read_bytes(), b'test')

    def test_native_probe_refuses_busy_or_unknown_state(self):
        for value in ({'web':True,'busy':True},{'web':True},{'busy':False},None):
            with patch.object(agent,'run',return_value=subprocess.CompletedProcess([],0,json.dumps(value),'')):
                with self.assertRaisesRegex(RuntimeError,'空闲'):
                    agent.check_cloudcli_change(['config'],3001)

    def test_busy_after_staging_does_not_stop_anything(self):
        self.fixture()
        self.busy = True
        with self.assertRaisesRegex(RuntimeError, '排队'), self.update():
            self.fail()
        self.stage.assert_called_once()
        self.assertTrue(self.manifest.is_file())
        self.rollback.assert_called_once()
        self.assertFalse(self.commands)

    def test_running_cloud_session_or_failed_preparation_preserves_service(self):
        self.fixture()
        with patch.object(agent, 'check_cloudcli_change', side_effect=RuntimeError('会话运行中')):
            with self.assertRaisesRegex(RuntimeError, '运行中'), self.update():
                self.fail()
        self.stage.assert_not_called()
        self.stage.side_effect = RuntimeError('下载失败')
        with self.assertRaisesRegex(RuntimeError, '下载失败'), self.update():
            self.fail()
        self.assertTrue(self.manifest.is_file())
        self.assertFalse(self.commands)

    def test_failed_gateway_promotion_restores_program_and_database(self):
        self.fixture()
        with self.assertRaisesRegex(RuntimeError, '恢复原服务'), self.update() as changed:
            self.assertTrue(changed)
            self.assertTrue((self.app/'new-release').exists())
            with sqlite3.connect(self.db) as db:
                db.execute('DROP TABLE sessions')
            db.close()
            raise RuntimeError('网关启动失败')
        self.assertTrue(self.manifest.is_file())
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute('SELECT id FROM sessions').fetchall(), [('original',)])
        db.close()
        self.assertEqual(self.commands[-2:], [('start','cloud.service'),('start','api.service')])
        self.assertFalse(list(self.db.parent.glob('.upgrade-*')))

    def test_failed_cloud_start_restores_old_release_before_resuming_api(self):
        self.fixture()
        with patch.object(agent, 'wait_for_cloudcli_start', side_effect=[RuntimeError(),None]):
            with self.assertRaisesRegex(RuntimeError, '恢复原服务'), self.update():
                self.fail()
        self.assertTrue(self.manifest.exists())
        self.rollback.assert_called_once()
        self.assertEqual(self.commands[-1], ('start','api.service'))

    def test_public_host_and_legacy_limit_are_supported_without_rewriting_unit(self):
        self.fixture()
        original = self.stock.replace('HOST=127.0.0.1','HOST=0.0.0.0').replace(
            '\nRestart=',agent.CLOUDCLI_LEGACY_MEMORY_LIMIT+'Restart=')
        self.unit.write_text(original)
        with self.update() as changed:
            self.assertTrue(changed)
            self.assertTrue((self.app/'new-release').is_file())
            self.assertTrue(list(self.db.parent.glob('.upgrade-*')))
        self.assertFalse(list(self.db.parent.glob('.upgrade-*')))
        self.assertEqual(self.unit.read_text(), original)
        self.assertEqual(self.commands, [('stop','api.service'),('stop','cloud.service'),('start','cloud.service')])
        self.rollback.assert_not_called()

    def test_read_only_compatibility_probe_checks_agent_and_catalog_without_codex_login(self):
        config = {'port':3011, 'desktopQuestions':{'username':'test'}}
        with (patch.object(configure, 'load_cloudcli_config', return_value=config),
              patch.object(configure, 'agent_metadata', return_value={'permissionModes':{}}) as metadata,
              patch.object(configure, 'CloudCliBackend') as cloud):
            backend = cloud.return_value
            backend.running_sessions.return_value = [{'sessionId':'busy'}]
            self.assertTrue(configure.check_managed_cloudcli(3011, upgraded=False)['busy'])
            metadata.assert_not_called()
            backend.web_request.return_value = {'data':{'provider':'codex','models':{'OPTIONS':[]}}}
            self.assertTrue(configure.check_managed_cloudcli(3011, upgraded=True)['web'])
            metadata.assert_called_once_with(config, 'capabilities')
            backend.web_request.assert_called_once_with('GET','/api/providers/codex/models',timeout=5)


if __name__ == '__main__':
    unittest.main()
