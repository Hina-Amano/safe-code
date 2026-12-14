"""Verify an existing gateway can reload authorization without a program upgrade."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

module = Path(__file__).resolve().parents[1] / 'src/SafeCode.Core/Remote/agent.py'
spec = importlib.util.spec_from_file_location('agent', module)
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


class GatewayReauthorization(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = root/'state'
        self.state.mkdir()
        self.api = root/'desktop-api'
        self.api.mkdir()
        cloud_unit = root/'safe-code-cloudcli.service'
        cloud_unit.touch()
        self.server = self.api/'server.py'
        self.server.write_text('GATEWAY_REVISION = 99\n')
        components = {self.api/name for name in ('configure_cloudcli.py', 'desktop_gateway.py', 'host_control_mcp.py')}
        for component in components:
            component.write_text('# Managed fixture component\n')
        real_stat = type(root).stat

        def stat_fixture(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if path in components:
                return SimpleNamespace(st_mode=info.st_mode, st_uid=0)
            return info

        self.enterContext(patch.object(type(root), 'stat', stat_fixture))
        self.entry = SimpleNamespace(pw_name='workspace', pw_dir=str(root/'workspace'), pw_uid=os.getuid(), pw_gid=os.getgid())
        self.status = {'backend':'cloudcli','enabled':True,'gatewayRevision':99,'cloudcliWebAccountConfigured':False}
        self.request = {'accepted':True,'authorizeExisting':True,'cloudcli':{'login':{'username':'fixture','password':'fixture-password'}}}
        self.received = []
        self.enterContext(patch.multiple(agent, STATE=self.state, API_DIRECTORY=self.api, CLOUD_UNIT=cloud_unit, REDACTIONS=[]))
        self.enterContext(patch.object(agent, 'secure_root_directory'))
        self.enterContext(patch.object(agent, 'managed_service'))
        self.enterContext(patch.object(agent, 'active', return_value=True))
        self.enterContext(patch.object(agent.os, 'chown'))
        self.enterContext(patch.object(agent, 'run', side_effect=self.run_config))
        self.enterContext(patch.object(agent, 'safe_code_api_admin',
                                      side_effect=lambda _, query: self.status if query['action']=='public_status' else {'busy':False}))
        self.upgrade = self.enterContext(patch.object(agent, 'upgrade_safe_code_api'))
        self.bundle = self.enterContext(patch.object(agent, 'gateway_install_files',
                                                     side_effect=lambda _, folder: (folder/'server.py').write_text('GATEWAY_REVISION = 88\n')))
        self.restart = self.enterContext(patch.object(agent, 'restart_gateway_and_read_status',
                                                      return_value={**self.status, 'cloudcliWebAccountConfigured':True}))

    def run_config(self, args, **kwargs):
        result = ''
        self.received.append((args, kwargs))
        if args[:2] == ['systemctl','show']:
            result = 'SERVER_PORT=3001' if 'Environment' in args else self.entry.pw_name
        if '--check-cloudcli' in args:
            result = json.dumps({'needsSetup':False})
        if '--prepare-public-gateway' in args:
            result = json.dumps({'bind':'0.0.0.0','updated':'fixture-digest','finishOnboarding':True})
        return subprocess.CompletedProcess(args, 0, result, '')

    def test_existing_newer_gateway_authorizes_with_installed_components(self):
        result = agent.install_safe_code_api(self.entry, ['fixture-admin'], self.request, ['fixture-python'])
        self.assertTrue(result['cloudcliWebAccountConfigured'])
        self.assertEqual(result['gatewayRevision'], 99)
        self.assertEqual(self.server.read_text(), 'GATEWAY_REVISION = 99\n')
        self.restart.assert_called_once_with(['fixture-admin'], 99, True)
        self.bundle.assert_not_called()
        self.upgrade.assert_not_called()
        authorization = next(kw for args,kw in self.received if '--prepare-public-gateway' in args)
        self.assertEqual(json.loads(authorization['stdin']), {**self.request['cloudcli'], 'port':3001, 'allowRegister':False})

    def test_upgrade_uses_managed_cloudcli_before_updating_api_and_skips_for_authorization_only(self):
        def populate(_, folder):
            for name in ('configure_cloudcli.py', 'desktop_gateway.py', 'host_control_mcp.py'):
                (folder/name).write_text('# preflight')
            (folder/'server.py').write_text('GATEWAY_REVISION = 116\n')
        self.bundle.side_effect = populate
        self.upgrade.return_value = {**self.status, 'gatewayRevision':116}
        with (patch.object(agent, 'gateway_cloudcli_update') as promotion,
              patch.object(agent, 'ensure_cloud_usage_plugins') as ensure_usage, patch.object(agent, 'migrate_default_cloudcli_memory_limit')):
            promotion.return_value.__enter__.return_value = True
            agent.install_safe_code_api(self.entry, ['fixture-admin'], self.request, ['fixture-python'])
            promotion.assert_not_called()
            ensure_usage.assert_not_called()
            request = {**self.request, 'authorizeExisting':False}
            promoted = agent.install_safe_code_api(self.entry, ['fixture-admin'], request, ['fixture-python'])
            self.assertEqual(promoted['gatewayRevision'],116)
            promotion.assert_called_once()
            ensure_usage.assert_called_once_with()
            self.assertEqual(promotion.call_args.args[2], ['fixture-admin'])
            self.assertTrue(self.upgrade.call_args.kwargs['defer_recovery'])
            promotion.return_value.__exit__.assert_called_once()

    def test_explicit_program_upgrade_preserves_the_downgrade_guard(self):
        with self.assertRaisesRegex(ValueError, 'VPS 网关版本高于所选安装包'):
            agent.install_safe_code_api(self.entry, ['fixture-admin'],
                                        {**self.request,'authorizeExisting':False}, ['fixture-python'])
        self.bundle.assert_called_once()
        self.restart.assert_not_called()
        self.upgrade.assert_not_called()
        self.assertFalse(any('--prepare-public-gateway' in args for args,_ in self.received))

    def test_downgrade_guard_checks_running_and_on_disk_versions(self):
        for on_disk, running in ((90, 92), (92, 90), (92, None)):
            with self.subTest(on_disk=on_disk, running=running):
                with self.assertRaisesRegex(ValueError, '高于所选安装包'):
                    agent.check_gateway_revision(91, on_disk, running, True)
        with self.assertRaisesRegex(ValueError, '无法核对'):
            agent.check_gateway_revision(91, None, 89, True)
        agent.check_gateway_revision(91, None, None, False)
        agent.check_gateway_revision(91, 91, 91, True)

    def test_unhealthy_gateway_reload_restores_the_old_configuration(self):
        self.restart.side_effect = [RuntimeError('fixture load failure'), self.status]
        with self.assertRaisesRegex(RuntimeError, '已恢复之前的配置'):
            agent.install_safe_code_api(self.entry, ['fixture-admin'], self.request, ['fixture-python'])
        rollback = next(args for args,_ in self.received if '--rollback-public-gateway' in args)
        self.assertIn('fixture-digest', rollback)
        self.assertEqual(self.restart.call_args_list[-1].args, (['fixture-admin'], 99))
        self.upgrade.assert_not_called()


if __name__ == '__main__':
    unittest.main()
