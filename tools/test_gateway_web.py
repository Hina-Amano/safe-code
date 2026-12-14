"""Exercise the two client update routes without using a real service or account."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src/SafeCode.Core/Remote'))
import agent
import gateway_web as web


class DashboardUpdate(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.api = self.root / 'desktop-api'
        self.site = self.root / 'dashboard/site'
        self.unit = self.root / 'dashboard.service'
        self.entry = SimpleNamespace(pw_name='fixture', pw_dir=str(self.root / 'home'),
                                     pw_uid=os.getuid(), pw_gid=os.getgid())
        self.api.mkdir()
        (self.api / 'server.py').write_text('GATEWAY_REVISION = 107\n')
        self.site.mkdir(parents=True)
        self.unit.write_text('original web service')
        for name in ('gate.py', 'admin_web.py'):
            (self.site.parent / name).write_text('# unchanged')
        self.files = {name: (ROOT / 'web' / name).read_bytes() for name in web.SOURCES}
        for name in web.ASSETS:
            (self.site / name).write_bytes(b'/_admin/rpc' if name == 'browser-bridge.js' else b'old')
        self.before = self.snapshot()
        api_unit = self.root / 'api.service'
        api_unit.write_text('original service')
        self.enterContext(patch.multiple(agent, STATE=self.root, API_DIRECTORY=self.api, API_UNIT=api_unit,
                                         CLOUD_UNIT=self.root / 'cloud.service', WEB_UNIT=self.unit,
                                         WEB_DIRECTORY=self.site.parent, REDACTIONS=[],
                                         CODEX_BRIDGE_SOURCE_HASH=hashlib.sha256(b'fixture').hexdigest()))
        if os.getuid():
            original = type(self.root).stat
            def root_owner(path, *args, **kwargs):
                result = original(path, *args, **kwargs)
                if path.is_relative_to(self.root):
                    return os.stat_result((*result[:4], 0, *result[5:]))
                return result
            self.enterContext(patch.object(type(self.root), 'stat', root_owner))
        if sys.platform != 'linux':
            def swap(left, right):
                old = right.with_name('old')
                left.rename(old)
                right.rename(left)
                old.rename(right)
            self.enterContext(patch.object(web, 'exchange', swap))
            self.enterContext(patch.object(agent, 'protect_gateway_programs'))
        self.pid = str(os.getpid()) if sys.platform == 'linux' else '0'
        self.busy = False
        self.commands = []
        self.enterContext(patch.object(agent, 'run', side_effect=self.command))
        self.enterContext(patch.object(agent, 'safe_code_api_admin', side_effect=self.admin))
        self.enterContext(patch.object(agent, 'stage_gateway_configurator', return_value=['configure']))
        for name in ('log', 'provision_gateway_devices', 'migrate_default_cloudcli_memory_limit',
                     'secure_root_directory'):
            self.enterContext(patch.object(agent, name))
        self.ensure_usage = self.enterContext(patch.object(agent, 'ensure_cloud_usage_plugins'))
        self.enterContext(patch.object(agent.os, 'chown'))

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.site.iterdir()}

    def admin(self, command, query, **kwargs):
        if query['action'] == 'settings':
            return {'busy': self.busy}
        return {'enabled': True, 'backend': 'cloudcli',
                'gatewayRevision': agent.installed_gateway_revision(self.api / 'server.py')}

    def command(self, args, *unused, **kwargs):
        self.commands.append(args)
        value = ''
        if args[:2] == ['systemctl', 'show']:
            unit = self.root / args[-1]
            is_web = unit == self.unit
            script = (self.site.parent / 'admin_web.py' if is_web else
                      f'{self.api}/server.py --state {self.entry.pw_dir}/{agent.API_STATE} serve')
            value = {'FragmentPath': str(unit), 'User': 'fixture', 'WorkingDirectory': '' if is_web else str(self.api),
                     'ExecStart': f'argv[]=/usr/bin/python3 -B {script} ;', 'MainPID': self.pid,
                     'DropInPaths': ''}[args[3]]
        elif '--prepare-repair' in args:
            Path(args[-2]).mkdir()
            shutil.copyfile(Path(args[1]).parent / 'server.py', Path(args[-2]) / 'server.py')
            Path(args[-1]).write_text('new service')
        elif '--prepare-public-gateway' in args:
            value = json.dumps({'bind': '127.0.0.1', 'updated': 'fixture'})
        elif '--check-cloudcli' in args:
            value = '{"needsSetup":false}'
        return SimpleNamespace(returncode=0, stdout=value)

    def update(self, *, background=True):
        files = {name: b'fixture' for name in agent.API_FILES}
        files['server.py'] = b'GATEWAY_REVISION = 118\n'
        files.update({'web/' + name: data for name, data in self.files.items()})
        options = {'accepted': True, 'files': {k: base64.b64encode(v).decode() for k, v in files.items()}}
        if background:
            return agent.repair_safe_code_api(self.entry, [], dict(options, updateManagedCloudCLI=True), [])
        return agent.install_safe_code_api(self.entry, [], options, [])

    def check_success(self, result):
        self.assertEqual(result['gatewayRevision'], 118)
        self.assertEqual(self.snapshot(), web.render(self.files, 118))
        self.assertEqual(self.unit.read_text(), 'original web service')
        self.assertEqual((self.site.parent / 'gate.py').read_text(), '# unchanged')
        self.assertEqual((self.site.parent / 'admin_web.py').read_text(), '# unchanged')
        self.assertFalse(list(self.site.parent.glob('.gateway-web-*')))
        self.assertFalse(any(self.unit.name in args and 'show' not in args for args in self.commands))
        page = (self.site / 'gateway.html').read_bytes()
        self.assertIn(b"connect-src 'self'", page)
        self.assertIn(b'src="browser-bridge.js"', page)
        self.assertNotIn(b'user-errors.js', page)
        self.assertEqual(web.REVISION.search(page)[1], b'118')
        self.assertTrue((self.site / 'browser-bridge.js').read_bytes().startswith(self.files['user-errors.js']))

    def test_background_and_repeated_update(self):
        self.check_success(self.update())
        self.ensure_usage.assert_called_once_with()
        self.ensure_usage.reset_mock()
        with patch.object(web, 'exchange', side_effect=AssertionError('redundant swap')):
            self.check_success(self.update())
        self.ensure_usage.assert_called_once_with()

    def test_components_detect_drift_and_repair_without_restarting_api(self):
        check = lambda: agent.gateway_components_outdated(self.entry, 118)
        self.assertTrue(check())
        self.check_success(self.update())
        self.commands.clear()
        self.assertFalse(check())
        self.assertFalse(self.commands)
        (self.site / 'gateway.css').write_bytes(b'from an older client')
        self.assertTrue(check())
        self.busy = True
        with self.assertRaisesRegex(RuntimeError, '任务'):
            self.update()
        self.busy = False
        self.check_success(self.update())
        self.assertFalse(check())
        self.assertFalse(any('stop' in args or 'restart' in args for args in self.commands))
        with patch.object(agent, 'managed_cloudcli_upgrade', return_value=('1.0.0', 1234)):
            self.assertTrue(check())
        for name, data in web.render(self.files, 119).items():
            (self.site / name).write_bytes(data)
        self.assertFalse(check())
        self.unit.unlink()
        self.assertFalse(check())

    def test_foreground_upgrade_stopped_web_service_stays_stopped(self):
        self.pid = '0'
        self.check_success(self.update(background=False))
        self.ensure_usage.assert_called_once_with()

    def test_no_site_is_created_or_enabled(self):
        self.unit.unlink()
        shutil.rmtree(self.site.parent)
        self.assertEqual(self.update()['gatewayRevision'], 118)
        self.assertFalse(self.site.parent.exists() or self.unit.exists())

    def test_busy_leaves_both_unchanged(self):
        self.busy = True
        with self.assertRaisesRegex(RuntimeError, '任务'):
            self.update()
        self.assertEqual(self.snapshot(), self.before)
        self.assertFalse(any('stop' in args for args in self.commands))
        self.assertFalse(list(self.site.parent.glob('.gateway-web-*')))

    def test_abort_before_stop_for_incomplete_or_unsafe_package(self):
        del self.files['gateway-charts.js']
        with self.assertRaisesRegex(ValueError, '管理网页'):
            self.update()
        self.files['../outside'] = b'untrusted'
        with self.assertRaisesRegex(ValueError, '管理网页'):
            self.update()
        self.assertTrue(all(args[:2] == ['systemctl', 'show'] for args in self.commands))

    def test_unsupported_html_is_not_deployed(self):
        self.files['gateway.html'] += b'<script src="new-script.js"></script>'
        with self.assertRaisesRegex(web.DashboardError, '脚本或样式'):
            self.update()
        self.files['gateway.html'] = b'<head></head>'
        with self.assertRaisesRegex(web.DashboardError, '不兼容'):
            self.update()
        self.assertEqual(self.snapshot(), self.before)
        self.assertFalse(any('stop' in args for args in self.commands))

    def test_refuse_links_custom_layout_and_newer_page(self):
        (self.site / 'extra').touch()
        with self.assertRaisesRegex(web.DashboardError, '自定义'):
            self.update()
        (self.site / 'extra').unlink()
        html = self.site / 'gateway.html'
        html.unlink()
        html.symlink_to(self.unit)
        with self.assertRaisesRegex(web.DashboardError, '归属'):
            self.update()
        html.unlink()
        html.write_bytes(web.render(self.files, 119)['gateway.html'])
        with self.assertRaisesRegex(web.DashboardError, '版本更高'):
            self.update()
        self.assertFalse(any('stop' in args for args in self.commands))

    def test_recheck_both_inputs_before_swap(self):
        for changed in ('stage', 'live'):
            with agent.stage_gateway_web(self.entry, self.files, 118) as publish:
                path = self.site if changed == 'live' else next(self.site.parent.glob('.gateway-web-*/site'))
                (path / 'gateway.js').write_bytes(b'concurrent edit')
                with self.assertRaisesRegex(web.DashboardError, '发生变化'):
                    publish()
                self.assertEqual((self.site / 'gateway.js').read_bytes(),
                                 b'old' if changed == 'stage' else b'concurrent edit')

    def test_foreground_unhealthy_backend_never_publishes(self):
        with patch.object(agent, 'restart_gateway_and_read_status', side_effect=RuntimeError('服务未启动')):
            with self.assertRaisesRegex(RuntimeError, '已恢复'):
                self.update(background=False)
        self.assertEqual(self.snapshot(), self.before)
        self.assertEqual(agent.installed_gateway_revision(self.api / 'server.py'), 107)

    def test_unreadable_service_view_rolls_back_both_routes(self):
        self.pid = 'invalid'
        for background in (True, False):
            with self.assertRaisesRegex(RuntimeError, '网页服务'):
                self.update(background=background)
            self.assertEqual(self.snapshot(), self.before)
            self.assertEqual(agent.installed_gateway_revision(self.api / 'server.py'), 107)
            self.assertEqual(agent.API_UNIT.read_text(), 'original service')
            self.assertFalse(list(self.site.parent.glob('.gateway-web-*')))
        self.assertTrue(any('--rollback-public-gateway' in args for args in self.commands))


if __name__ == '__main__':
    unittest.main()
