"""Exercise the SSH-only firewall transaction without changing a host firewall."""
import hashlib
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'src/SafeCode.Core/Remote'))
import agent
import gateway_firewall as fw


class GatewayFirewallTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.port = 45479
        self.pin = hashlib.sha256(b'gateway').hexdigest()
        self.settings = dict(bind='0.0.0.0', port=self.port, origin='')
        self.proof = dict(port=self.port, pin=self.pin, origin=f'https://1.1.1.1:{self.port}')
        self.row = f'LISTEN 0 5 0.0.0.0:{self.port} 0.0.0.0:* users:(("python3",pid=71,fd=8))'
        self.status = 'Status: active\n22/tcp                     ALLOW       Anywhere'
        self.zone = 'public'
        self.rich = set()
        self.commands = self.enterContext(patch.object(fw, 'command', side_effect=self.run_command))
        self.which = self.enterContext(patch.object(fw.shutil, 'which', side_effect=lambda name: name == 'ufw'))
        self.enterContext(patch.object(fw.socket, 'create_connection'))
        ctx = self.enterContext(patch.object(fw.ssl, 'SSLContext')).return_value
        ctx.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = b'gateway'

    def run_command(self, tool, *args, **kwargs):
        if tool == 'ss':
            return self.row
        if tool == 'systemctl':
            return '71' if args[0] == 'show' else 'active'
        if tool == 'ufw':
            if args[0] == 'status':
                return self.status
            if args[0] == 'allow':
                self.status += f'\n{self.port}/tcp ALLOW Anywhere # {args[-1]}'
            elif args[:2] == ('--force', 'delete'):
                self.status = self.status.rsplit('\n', 1)[0]
            return ''
        if tool in ('iptables', 'ip6tables'):
            return ''
        if tool == 'ip':
            return '[{"dev":"eth0"}]'
        if tool == 'firewall-cmd':
            if args[0].startswith('--get-zone-of-interface='):
                return self.zone
            permanent = '--permanent' in args
            if '--list-rich-rules' in args:
                return '\n'.join(rule for rule, saved in self.rich if saved == permanent)
            if any(a.startswith('--query-port=') for a in args):
                return 'no'
            action, spec = args[1].split('-rich-rule=')
            if action == '--query':
                return 'yes' if (spec, permanent) in self.rich else 'no'
            if action == '--add':
                self.rich.add((spec, permanent))
            elif action == '--remove':
                self.rich.remove((spec, permanent))
            return ''
        self.fail((tool, args))

    def begin(self):
        return fw.begin(self.root, self.settings, self.port, self.pin, agent.write)

    def commit(self, token):
        fw.finish(self.root, token, self.proof, self.settings, agent.write)

    def test_ufw_trial_commit_repeat_and_retire(self):
        original = self.status
        token = self.begin()['trial']
        self.assertEqual(self.status, original)
        trial = self.commands.call_args.args
        self.assertIn('--datestop', trial)
        self.assertIn('ufw-user-input', trial)
        self.assertEqual(trial[trial.index('--dport')+1], str(self.port))
        self.assertIn('tcp', trial)
        with self.assertRaisesRegex(ValueError, '正在验证'):
            fw.ensure_no_trial(self.root)
        self.commit(token)
        self.assertIn('SafeCode-Gateway-' + token, self.status)
        self.assertFalse((self.root/fw.PENDING).exists())
        self.assertEqual(self.begin(), {})
        fw.cleanup(self.root)
        self.assertEqual(self.status, original)
        fw.cleanup(self.root)

    def test_never_remove_an_admin_replacement(self):
        self.commit(self.begin()['trial'])
        self.status = f'Status: active\n{self.port}/tcp ALLOW Anywhere # custom'
        fw.cleanup(self.root)
        self.assertIn('custom', self.status)

    def test_skip_existing_or_inactive_ufw(self):
        for row in ['45479/tcp DENY Anywhere', '45478:45480/tcp ALLOW 10.0.0.0/8',
                    '10.0.0.2 45479/tcp on eth0 LIMIT 10.0.0.1', '22,45479/tcp REJECT Anywhere', '']:
            self.status = 'Status: active\n' + row if row else 'Status: inactive'
            self.assertEqual(self.begin(), {})
        self.assertNotIn('iptables', [c.args[0] for c in self.commands.call_args_list])
        self.assertFalse(list(self.root.iterdir()))

    def test_invalid_listener_or_stale_probe_never_opens_a_port(self):
        for settings in [dict(port=1234), dict(bind='127.0.0.1'), dict(origin='https://relay.example:443')]:
            with self.assertRaises(ValueError):
                fw.listener({**self.settings, **settings}, self.port, self.pin)
        with self.assertRaisesRegex(ValueError, '证书'):
            fw.listener(self.settings, self.port, '0'*64)
        original = self.row
        for self.row in [original.replace('pid=71', 'pid=72'), original.replace('45479', '45478'),
                         original + '\n' + original, '']:
            with self.assertRaisesRegex(ValueError, '独占'):
                self.begin()
        self.which.assert_not_called()

    def test_cancel_and_expiry(self):
        token = self.begin()['trial']
        with self.assertRaises(ValueError):
            fw.finish(self.root, 'foreign', None, None, agent.write)
        fw.finish(self.root, token, None, None, agent.write)
        self.assertIn('-D', self.commands.call_args.args)
        token = self.begin()['trial']
        expiry = json.loads((self.root/fw.PENDING).read_text())['until']
        with patch.object(fw.time, 'time', return_value=expiry+1), self.assertRaises(ValueError):
            self.commit(token)
        self.assertFalse(list(self.root.iterdir()))

    def test_reject_change_between_trial_and_commit(self):
        for obj, changes in [(self.proof, dict(origin='https://127.0.0.1:45479')),
                             (self.settings, dict(origin='https://relay.example:45479')),
                             (self.settings, dict(port=45480)), (self.proof, dict(pin='0'*64))]:
            token = self.begin()['trial']
            with patch.dict(obj, changes), self.assertRaises(ValueError):
                self.commit(token)
            self.assertFalse(list(self.root.iterdir()))
            self.assertIn('-D', self.commands.call_args.args)

    def test_firewalld_uses_only_current_zone_and_expires_trial(self):
        self.which.side_effect = lambda name: name == 'firewall-cmd'
        token = self.begin()['trial']
        self.assertIn('--timeout=60', self.commands.call_args.args)
        self.assertIn('--zone=public', self.commands.call_args.args)
        self.commit(token)
        self.assertEqual({permanent for _, permanent in self.rich}, {True, False})
        self.assertEqual(self.begin(), {})
        fw.cleanup(self.root)
        self.assertFalse(self.rich)
        token = self.begin()['trial']
        self.zone = 'another'
        with self.assertRaises(ValueError):
            self.commit(token)
        self.assertFalse(self.rich)

    def test_firewalld_retains_restricted_rules(self):
        self.which.side_effect = lambda name: name == 'firewall-cmd'
        self.rich.add(('rule family="ipv4" source address="10.0.0.2" port port="45479" protocol="tcp" accept', True))
        self.assertEqual(self.begin(), {})

    def test_disabled_gateway_is_rejected_over_ssh(self):
        with patch.object(agent, 'STATE', self.root), patch.object(agent, 'secure_root_directory'), \
                patch.object(agent, 'safe_code_api_admin', return_value={'enabled': False}), \
                self.assertRaisesRegex(ValueError, '未启用'):
            agent.manage_binding_firewall([], dict(operation='begin', expectedPort=self.port, pin=self.pin))
        self.commands.assert_not_called()

    def test_ipv6_rules_are_family_specific(self):
        rule = dict(bind='::', port=45479, id='c'*32, until=1800000000)
        fw.ufw_trial(rule, '-A')
        self.assertIn('ip6tables', self.commands.call_args.args)
        self.assertIn('ufw6-user-input', self.commands.call_args.args)
        self.assertIn('::/0', fw.ufw_args(rule))
        self.assertIn('family="ipv6"', fw.rich_spec(rule, False))
        fw.check_origin('https://[2606:4700:4700::1111]:45479', ipaddress.ip_address('::'), 45479, detected=True)


if __name__ == '__main__':
    unittest.main()
