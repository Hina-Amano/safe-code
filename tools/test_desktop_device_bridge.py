import importlib.util
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import threading
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('device_bridge_fixture', ROOT/'tools/desktop-api/device_bridge.py')
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class DevicePairingTests(unittest.TestCase):
    def test_windows_whoami_with_legacy_console_encoding_keeps_account_verification(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            store = bridge.Devices(root, home=root)
            owner = 'a' * 64
            for directory in ('keys', 'device-required'):
                (root/directory).mkdir()
                (root/directory/owner).touch()
            pairing = store.prepare(owner, 'windows', 'fixture')
            row = store.enrolled(owner, 'windows', pairing['deviceId'], pairing['deviceProof'])
            run = subprocess.run
            def ssh_response(command, **options):
                self.assertEqual(command[-1], 'whoami')
                program = 'import sys; sys.stdout.buffer.write('+repr(output)+')'
                return run([sys.executable, '-c', program], **options)
            with patch.object(bridge.subprocess, 'run', side_effect=ssh_response):
                output = '计算机\\different\r\n'.encode('gbk')
                with self.assertRaises(bridge.DeviceError):
                    store.configure(row, 'tester', pairing['publicKey'])
                self.assertFalse(store.enrolled(owner, 'windows', pairing['deviceId'], pairing['deviceProof'])['ready'])
                output = '计算机\\tester\r\n'.encode('gbk')
                store.configure(row, 'tester', pairing['publicKey'])
                self.assertTrue(store.enrolled(owner, 'windows', pairing['deviceId'], pairing['deviceProof'])['ready'])

    def test_admin_list_and_live_pairing_agree_on_ready_pending_and_legacy_devices(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            legacy, required = root/'ssh-devices', root/'device-required'
            legacy.mkdir()
            required.mkdir()
            a, b, c, d, e = owners = [format(i, '064x') for i in range(5)]
            first, last = 'ssh-'+'1'*20, 'ssh-'+'f'*20
            for owner in owners[:3]:
                for device in (last, first):
                    (legacy/f'{owner}-{device}').touch()
            (legacy/f'{d}-{first}').symlink_to(legacy/f'{a}-{first}')
            (legacy/f'{e}-{first}-old').touch()
            (required/c).touch()

            def compare(expected):
                with patch.object(bridge.sqlite3, 'connect', wraps=bridge.sqlite3.connect) as connect:
                    self.assertEqual(bridge.listed_devices(root, owners), expected)
                    self.assertLessEqual(connect.call_count, 1)
                self.assertEqual([bridge.paired_device(root, owner) for owner in owners],
                                 [expected.get(owner) for owner in owners])

            compare({a:first, b:first})
            self.assertFalse((root/'device-bridge.sqlite3').exists())
            store = bridge.Devices(root, home=root)
            with closing(store.connect()) as db, db:
                for i, (owner, ready, expiry) in enumerate([
                    (a, 1, 60), (a, 1, 60), (a, 0, 400), (b, 0, 200),
                    (c, 0, 200), (c, 0, 300), (d, 0, 100)
                ]):
                    device = format(i+1, '020x')
                    db.execute('INSERT INTO devices(id,owner,proof,platform,hostname,alias,port,expires,ready) '
                               'VALUES (?,?,?,?,?,?,?,?,?)',
                               (device, owner, 'fixture', 'macos', 'test', 'mac-'+device, 45300+i, expiry, ready))
            with patch.object(bridge.time, 'time', return_value=100):
                compare({a:format(1,'020x'), b:first, c:format(6,'020x')})
                self.assertEqual(bridge.listed_devices(root, [e]), {})
                self.assertEqual(bridge.listed_devices(root, []), {})


    def paired(self, root, store, owner, platform='windows'):
        (root/'keys').mkdir(exist_ok=True)
        (root/'keys'/owner).touch()
        peer = store.prepare(owner, platform, 'example')
        args = (owner, platform, peer['deviceId'], peer['deviceProof'])
        with patch.object(store, '_check_ssh', return_value=True):
            store.configure(store.enrolled(*args), 'tester', peer['publicKey'])
        return args

    def test_binding_shares_verified_login_but_never_shares_authorization(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            store = bridge.Devices(root, home=root)
            with patch.object(bridge.time, 'monotonic', return_value=10) as clock:
                args = self.paired(root, store, 'a'*64)
                row = store.enrolled(*args)
                config = store.ssh_folder(args[2])/'config'
                with patch.object(bridge.socket, 'create_connection', side_effect=AssertionError('bare connection')), \
                     patch.object(bridge.subprocess, 'run') as login:
                    self.assertEqual(store.chat_binding(*args)['id'], args[2])
                    for other in [('b'*64, *args[1:]), (args[0], 'macos', *args[2:]), (*args[:3], 'a'*43)]:
                        with self.assertRaises(bridge.DeviceError):
                            store.chat_binding(*other)
                    login.assert_not_called()
                    clock.return_value += bridge.SSH_HEALTH_SECONDS
                    login.return_value.stdout = 'WIN\\tester\r\n'
                    with ThreadPoolExecutor(12) as pool:
                        calls = [pool.submit(store.chat_binding, *args) for _ in range(32)]
                        self.assertTrue(all(c.result()['id'] == args[2] for c in calls))
                    self.assertEqual(login.call_count, 1)
                    self.assertEqual(login.call_args[0][0], ['/usr/bin/ssh','-F',str(config),row['alias'],'whoami'])
                    self.assertTrue(login.call_args[1]['check'])
                    self.assertIn('StrictHostKeyChecking yes', config.read_text())
                    (root/'keys'/args[0]).unlink()
                    with self.assertRaises(bridge.DeviceError):
                        store.chat_binding(*args)
                    (root/'keys'/args[0]).touch()
                    with patch.object(bridge.time, 'time', return_value=row['expires']):
                        with self.assertRaises(bridge.DeviceOffline):
                            store.chat_binding(*args)
                    self.assertEqual(login.call_count, 1)

    def test_offline_backoff_and_explicit_reverification_after_reconnect(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            store = bridge.Devices(root, home=root)
            args = self.paired(root, store, 'a'*64, 'macos')
            row = store.enrolled(*args)
            with patch.object(bridge.time, 'monotonic', return_value=bridge.time.monotonic()+30) as clock, \
                 patch.object(bridge.subprocess, 'run') as login:
                login.side_effect = subprocess.TimeoutExpired('ssh', 8)
                for _ in range(10):
                    with self.assertRaises(bridge.DeviceOffline):
                        store.chat_binding(*args)
                self.assertEqual(login.call_count, 1)
                clock.return_value += bridge.SSH_RETRY_SECONDS
                login.side_effect = None
                login.return_value.stdout = 'another-account'
                with self.assertRaises(bridge.DeviceOffline):
                    store.chat_binding(*args)
                login.return_value.stdout = 'tester\n'
                store.configure(row, row['username'], row['hostkey'])
                self.assertEqual(store.chat_binding(*args)['id'], args[2])
                self.assertEqual(login.call_count, 3)
                login.side_effect = subprocess.CalledProcessError(255, 'ssh')
                with self.assertRaises(bridge.DeviceError):
                    store.configure(row, row['username'], row['hostkey'])
                with self.assertRaises(bridge.DeviceOffline):
                    store.chat_binding(*args)

    def test_device_probe_never_blocks_other_keys_or_outlives_unpair(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            store = bridge.Devices(root, home=root)
            first = self.paired(root, store, 'a'*64)
            other = self.paired(root, store, 'b'*64)
            row = store.enrolled(*first)
            started, resume = threading.Event(), threading.Event()

            def check(config, alias, username):
                if alias == row['alias']:
                    started.set()
                    self.assertTrue(resume.wait(5))
                return True

            with patch.object(bridge.time, 'monotonic', return_value=bridge.time.monotonic()+30), \
                 patch.object(store, '_check_ssh', side_effect=check) as login, ThreadPoolExecutor(2) as pool:
                checking = pool.submit(store.chat_binding, *first)
                try:
                    self.assertTrue(started.wait(2))
                    self.assertEqual(pool.submit(store.chat_binding, *other).result(2)['id'], other[2])
                    store.revoke(row)
                finally:
                    resume.set()
                with self.assertRaises(bridge.DeviceError):
                    checking.result(2)
                replacement = self.paired(root, store, first[0])
                self.assertEqual(store.enrolled(*replacement)['port'], row['port'])
                with self.assertRaises(bridge.DeviceError):
                    store.chat_binding(*first)
                self.assertEqual(store.chat_binding(*replacement)['id'], replacement[2])
                self.assertEqual(login.call_count, 2)

    def test_key_can_use_only_its_verified_ssh_device_and_stops_when_identity_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            owner, other, client = 'a'*64, 'b'*64, 'c'*20
            (root/'keys').mkdir()
            for key in (owner, other):
                (root/'keys'/key).touch()
            tunnel = root/'.ssh/safe-code-host'/client
            tunnel.mkdir(parents=True)
            (tunnel/'config').write_text(f'# Safe Code host bridge {client}\nHost win-fixture\n  HostName 127.0.0.1\n  Port 45300\n')
            public_key = tunnel/'identity.pub'
            public_key.write_text('ssh-ed25519 fixture')
            hosts = bridge.OwnerHosts(root, home=root)
            binding = hosts.bind(owner, client, 'fixture PC')
            device_id, proof = binding['deviceId'], binding['deviceProof']
            result = hosts.chat_binding(owner, 'windows', device_id, proof)
            self.assertEqual((result['hostname'], result['alias']), ('fixture PC', 'win-fixture'))
            self.assertTrue(result['command'].endswith(' win-fixture'))
            mac_result = hosts.chat_binding(owner, 'macos', device_id, proof)
            self.assertEqual(mac_result['hostname'], 'fixture PC')
            for key, platform, token in ((other,'windows',proof), (owner,'windows','x'*43), (owner,'macos','x'*43)):
                with self.assertRaises(bridge.DeviceError):
                    hosts.chat_binding(key, platform, device_id, token)
            public_key.write_text('ssh-ed25519 replacement')
            with self.assertRaises(bridge.DeviceError):
                hosts.chat_binding(owner, 'windows', device_id, proof)
            replacement = hosts.bind(owner, client, 'fixture PC')
            with self.assertRaises(bridge.DeviceError):
                hosts.revoke(owner, 'windows', device_id, proof)
            hosts.revoke(owner, 'windows', device_id, replacement['deviceProof'])
            hosts.revoke(owner, 'windows', device_id, replacement['deviceProof'])
            with self.assertRaises(bridge.DeviceError):
                hosts.chat_binding(owner, 'windows', device_id, replacement['deviceProof'])

    def test_two_keys_have_distinct_ports_aliases_and_proofs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            owner, other = 'a'*64, 'b'*64
            for subdir in ('keys', 'device-required'):
                (root/subdir).mkdir()
                for key in (owner, other):
                    (root/subdir/key).touch()
            devices = bridge.Devices(root, home=root)
            first = devices.prepare(owner, 'windows', 'Windows')
            second = devices.prepare(other, 'windows', 'Windows')
            for field in ('deviceId', 'deviceProof', 'alias', 'port', 'publicKey'):
                self.assertNotEqual(first[field], second[field])
            self.assertTrue(first['alias'].startswith('win-'))
            row = devices.enrolled(owner, 'windows', first['deviceId'], first['deviceProof'])
            with self.assertRaises(bridge.DeviceError):
                devices.enrolled(owner, 'windows', second['deviceId'], first['deviceProof'])
            with self.assertRaises(bridge.DeviceError):
                devices.enrolled(owner, 'macos', first['deviceId'], first['deviceProof'])

            user = {'metas': {'device': first['deviceId'], 'proof': first['deviceProof']}}
            self.assertTrue(devices.permit_frp({'op': 'Login', 'content': user}))
            proxy = {'user': user, 'proxy_name': first['alias'], 'proxy_type': 'tcp', 'remote_port': first['port']}
            self.assertTrue(devices.permit_frp({'op': 'NewProxy', 'content': proxy}))
            self.assertFalse(devices.permit_frp({'op': 'NewProxy', 'content': {**proxy, 'remote_port': second['port']}}))
            self.assertFalse(devices.permit_frp({'op': 'NewProxy', 'content': {**proxy, 'proxy_type': 'http'}}))
            self.assertFalse(devices.permit_frp({'op': 'NewProxy', 'content': {**proxy, 'group': 'shared'}}))
            devices.revoke(row)
            self.assertFalse(devices.permit_frp({'op': 'Login', 'content': user}))
            self.assertFalse(devices.ssh_folder(first['deviceId']).exists())
            (root/'keys'/other).unlink()
            self.assertFalse(devices.permit_frp({'op': 'Login', 'content': {
                'metas': {'device': second['deviceId'], 'proof': second['deviceProof']},
            }}))

    def test_shared_key_allows_only_one_device_and_can_be_bound_after_unpairing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            owner = 'd'*64
            for subdir in ('keys',):
                (root/subdir).mkdir()
                (root/subdir/owner).touch()
            devices = bridge.Devices(root, home=root)
            def pair(name):
                try:
                    return devices.prepare(owner, 'macos', name)
                except bridge.DeviceAlreadyBound:
                    return None

            with ThreadPoolExecutor(2) as work:
                results = list(work.map(pair, ('Mac One', 'Mac Two')))
            self.assertEqual(sum(device is not None for device in results), 1)
            first = next(device for device in results if device is not None)
            row = devices.enrolled(owner, 'macos', first['deviceId'], first['deviceProof'])
            with self.assertRaises(bridge.DeviceAlreadyBound):
                devices.prepare(owner, 'windows', 'Another Host')
            devices.revoke(row)
            replacement = devices.prepare(owner, 'windows', 'Replacement')
            self.assertNotEqual(replacement['deviceId'], first['deviceId'])
            with self.assertRaises(bridge.DeviceError):
                devices.enrolled(owner, 'macos', first['deviceId'], first['deviceProof'])

    def test_pending_registrations_expire_without_reusing_identity(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            owner = 'b'*64
            for subdir in ('keys',):
                (root/subdir).mkdir()
                (root/subdir/owner).touch()
            devices = bridge.Devices(root, home=root)
            with patch.object(bridge.time, 'time', return_value=100):
                first = devices.prepare(owner, 'macos', 'Mac')
            with patch.object(bridge.time, 'time', return_value=300):
                next_pairing = devices.prepare(owner, 'macos', 'Mac')
                self.assertFalse(devices.permit_frp({'op': 'Login', 'content': {
                    'metas': {'device': first['deviceId'], 'proof': first['deviceProof']},
                }}))
            self.assertFalse(devices.ssh_folder(first['deviceId']).exists())
            self.assertNotEqual(first['alias'], next_pairing['alias'])

    def test_ssh_and_frp_cannot_bind_the_same_key_to_different_devices(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            owner, ssh_id = 'a'*64, 'b'*20
            for name in ('keys',):
                (root/name).mkdir()
                (root/name/owner).touch()
            tunnel = root/'.ssh/safe-code-host'/ssh_id
            tunnel.mkdir(parents=True)
            (tunnel/'config').write_text(f'# Safe Code host bridge {ssh_id}\nHost win-fixture\n  HostName 127.0.0.1\n  Port 45300\n')
            (tunnel/'identity.pub').write_text('ssh-ed25519 fixture')
            hosts = bridge.OwnerHosts(root, home=root)
            devices = bridge.Devices(root, home=root)
            with ThreadPoolExecutor(2) as work:
                attempts = [work.submit(hosts.bind, owner, ssh_id, 'SSH One'),
                            work.submit(devices.prepare, owner, 'windows', 'FRP One')]
                self.assertEqual(sum(isinstance(attempt.exception(), bridge.DeviceAlreadyBound)
                                     for attempt in attempts), 1)
                winner = next(attempt.result() for attempt in attempts if attempt.exception() is None)
            self.assertEqual(bridge.paired_device(root, owner), winner['deviceId'])


if __name__ == '__main__':
    unittest.main()
