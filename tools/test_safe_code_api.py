from contextlib import ExitStack, nullcontext
"""Safe Code API management, queue and usage checks using disposable state."""
import base64
from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import hmac
import http.client
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools/desktop-api'), str(ROOT/'src/SafeCode.Core/Remote')]
from claude_usage import PluginUsageUnavailable, plugin_subscription
from desktop_gateway import CloudCliError, CloudCliWebAuthorizationError, GatewayError
import gateway_directory as directory
from management import KeyRegistry, RequestQueue, send_admin
from pricing import estimate

spec = importlib.util.spec_from_file_location('safe_code_api_server',ROOT/'tools/desktop-api/server.py')
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)
agent_spec = importlib.util.spec_from_file_location('safe_code_agent', ROOT/'src/SafeCode.Core/Remote/agent.py')
agent = importlib.util.module_from_spec(agent_spec)
agent_spec.loader.exec_module(agent)

def decode_new_ticket(ticket):
    assert ticket.startswith('sc2.')
    text = ticket[4:]
    data = base64.urlsafe_b64decode(text + '='*(-len(text)%4))
    body, tag = data[:-32], data[-32:]
    assert hmac.compare_digest(tag, hmac.digest(server.TICKET_AUTH_KEY, b'sc2.' + body, 'sha256'))
    assert b'https://' not in body
    plaintext = subprocess.run(
        ['/usr/bin/openssl', 'enc', '-d', '-aes-256-cbc', '-K', server.TICKET_ENCRYPTION_KEY,
         '-iv', body[:16].hex()],
        input=body[16:], capture_output=True, check=True,
    ).stdout
    return json.loads(plaintext)


class SafeCodeApiTest(unittest.TestCase):
    def setUp(self):
        premium = patch('management.premium_request')
        self.premium = premium.start()
        self.addCleanup(premium.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root/'keys').mkdir()
        self.digests = ['a'*64,'b'*64,'c'*64]
        for key in self.digests[:2]:
            (self.root/'keys'/key).touch()
        self.registry = KeyRegistry(self.root)

    def test_remote_issue_recovers_same_job_after_lost_ack_and_delayed_receipt(self):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        target = X25519PrivateKey.generate()
        sender, receiver = 'a'*32, 'b'*32
        clock = [0]
        submissions = []
        waited = []
        issued = []
        request = {'action':'issue', 'note':'receipt fixture'}
        expected = {'value':{'id':'fixture-id','ticket':'fixture-ticket'}}

        def post(path, payload):
            if path == '/v1/manage/target':
                return {'public':base64.b64encode(directory.public_bytes(target)).decode()}
            if path == '/v1/manage/submit':
                submissions.append(dict(payload))
                if len(submissions) == 1:
                    raise directory.DirectoryError(503, 'lost submission acknowledgment')
                self.assertEqual(submissions[0], payload)
                raise directory.DirectoryError(409, 'already submitted')
            self.assertEqual(path, '/v1/manage/wait')
            self.assertEqual(payload['id'], submissions[0]['id'])
            waited.append(clock[0])
            if len(waited) == 1:
                raise directory.DirectoryError(503, 'temporary relay outage')
            if clock[0] < 24:
                return {'sealed':None}
            data = base64.b64decode(submissions[0]['sealed'])
            context = f"SafeCode admin v1 {payload['id']} {sender} {receiver}".encode()
            box = directory.envelope(target, data[:32], context)
            issued.append(directory.decode(box, context+b' request', data[32:]))
            return {'sealed':directory.encode(box, context+b' response', expected)}

        def pause(_):
            clock[0] += 4

        with patch.object(directory.time,'monotonic',side_effect=lambda:clock[0]):
            result = directory.remote_issue(post, sender, receiver, request, pause=pause)
        self.assertEqual(result, expected)
        self.assertEqual(issued, [request])
        self.assertGreater(waited[-1], 19)

    def test_remote_issue_sends_the_same_receipt_after_failed_result_upload(self):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        sender, receiver, job = 'a'*32, 'b'*32, 'c'*32
        parent_key, child_key = X25519PrivateKey.generate(), X25519PrivateKey.generate()
        context = f'SafeCode admin v1 {job} {sender} {receiver}'.encode()
        box = directory.envelope(parent_key, directory.public_bytes(child_key), context)
        request = {'action':'issue','note':'receipt fixture'}
        result = {'id':'fixture-id','ticket':'fixture-ticket'}
        manage = unittest.mock.Mock(return_value=result)
        worker = directory.GatewayDirectory(self.root, manage, lambda: True)
        worker.identity = (receiver, None, child_key)
        saved = []

        def post(path, payload):
            self.assertEqual(path, '/v1/manage/result')
            self.assertEqual(payload['id'], job)
            saved.append(payload['sealed'])
            if len(saved) <= 2:
                raise directory.DirectoryError(503, 'upload transport closed')
            raise directory.DirectoryError(409, 'upload already completed')

        worker.post = post
        with patch.object(worker.stop,'wait'):
            worker.handle_job({'id':job,'parent':sender,
                               'sealed':directory.encode(box,context+b' request',request,
                                                         directory.public_bytes(parent_key))})
        manage.assert_called_once_with(request)
        self.assertEqual(len(saved), 3)
        self.assertEqual(len(set(saved)), 1)
        self.assertEqual(directory.decode(box, context+b' response', base64.b64decode(saved[0])),
                         {'value':result})

    def test_remote_issue_wait_does_not_block_local_admin(self):
        started = threading.Event()
        release = threading.Event()

        def manage(request):
            if directory.is_remote_issue(request):
                started.set()
                self.assertTrue(release.wait(5))
            return request['action']

        with server.AdminServer(str(self.root/'admin.sock'),manage) as admin:
            thread = threading.Thread(target=admin.serve_forever,daemon=True)
            thread.start()
            try:
                with ThreadPoolExecutor() as callers:
                    remote = callers.submit(send_admin,self.root,b'{"action":"issue","gateway_target":"fixture"}')
                    try:
                        self.assertTrue(started.wait(2))
                        self.assertEqual(send_admin(self.root,b'{"action":"list"}',timeout=2), {'value':'list'})
                    finally:
                        release.set()
                    self.assertEqual(remote.result(2), {'value':'issue'})
            finally:
                admin.shutdown()
                thread.join()

    def test_history_and_followups_report_the_failed_prerequisite(self):
        for endpoint, method in ((server.DESKTOP_HISTORY,server.PublicHandler.desktop_history),
                                 (server.DESKTOP_FOLLOWUPS,server.PublicHandler.desktop_followups)):
            with self.subTest(endpoint=endpoint):
                handler = Mock()
                handler.path = endpoint
                handler.headers = {'X-SafeCode-Device':'fixture', 'X-SafeCode-Device-Proof':'fixture-proof'}
                handler.server.registry.desktop_policy.return_value = (True,False)
                handler.manager.cloudcli = None
                method(handler)
                self.assertEqual(handler.device_error.call_args.args[::2], (503,'cloudcli_not_configured'))
                handler.manager.cloudcli = SimpleNamespace(config={})
                method(handler)
                self.assertEqual(handler.device_error.call_args.args[::2], (503,'cloudcli_web_auth_unavailable'))
                handler.server.devices.chat_binding.side_effect = server.DeviceOffline('fixture offline')
                method(handler)
                self.assertEqual(handler.device_error.call_args.args[::2], (503,'device_offline'))

    def test_web_model_catalog_reports_only_the_web_authorization_flag(self):
        handler = Mock(path='/v1/cloudcli/models?catalog=web', headers={})
        handler.server.config = {'cloudcli': {}}
        handler.authorized.return_value = handler.safecode_client.return_value = True
        cloud = handler.manager.cloudcli
        catalog = {'data': [{'id': 'example-model'}]}
        cloud.catalog.return_value = catalog
        for account in (None, {'username': 'fixture-private', 'password': 'fixture-only'}):
            cloud.config = {'desktopQuestions': account}
            server.PublicHandler.do_GET(handler)
            handler.reply.assert_called_with(200, {**catalog, 'cloudcliWebAccountConfigured': bool(account)})
            self.assertEqual(catalog, {'data': [{'id': 'example-model'}]})
        handler.authorized.return_value = False
        server.PublicHandler.do_GET(handler)
        self.assertEqual(handler.device_error.call_args.args[0],401)

    def test_desktop_history_stays_with_the_original_key_and_verified_machine(self):
        first, second, _ = self.digests
        self.assertEqual(self.registry.desktop_history_device(first, 'macos', 'machine-a', 'pair-a'), 'pair-a')
        self.assertEqual(self.registry.desktop_history_device(second, 'macos', 'machine-a', 'pair-b'), 'pair-b')
        self.assertEqual(self.registry.desktop_history_device(first, 'macos', 'machine-b', 'pair-c'), 'pair-c')
        registry = KeyRegistry(self.root)
        self.assertEqual(registry.desktop_history_device(first, 'macos', 'machine-a', 'pair-d'), 'pair-a')
        self.assertEqual(registry.desktop_history_device(second, 'macos', 'machine-a', 'pair-e'), 'pair-b')
        self.assertEqual(registry.desktop_history_device(first, 'macos', None, 'pair-f'), 'pair-f')

    def test_resuming_an_active_turn_uses_the_existing_queue_slot(self):
        handler = object.__new__(server.PublicHandler)
        handler.digest = self.digests[0]
        handler.platform = 'macos'
        handler.device = {'id': 'fixture-device'}
        handler.verify_admitted_device = unittest.mock.Mock()
        handler.check_model = unittest.mock.Mock()
        response = {'content': [{'type': 'text', 'text': 'The same turn'}]}
        payload = {'model': 'claude-fixture'}

        def resume(data, *, authorize, **options):
            self.assertIs(data, payload)
            authorize(payload['model'])
            return response

        backend = SimpleNamespace(resume_active=resume)
        queue = unittest.mock.Mock()
        handler.server = SimpleNamespace(account=lambda *args, **kwargs: SimpleNamespace(cloudcli=backend),
                                         queue=queue, registry=self.registry)
        self.assertIs(handler.execute_message(payload, stream=unittest.mock.Mock()), response)
        handler.verify_admitted_device.assert_called_once_with()
        handler.check_model.assert_called_once_with(payload['model'])
        queue.slot.assert_not_called()

    def test_developer_policy_is_disabled_by_default_and_clears_raw_on_disable(self):
        first, second, _ = self.digests
        self.assertEqual(self.registry.desktop_policy(first), (False, False))
        with self.assertRaisesRegex(ValueError, '开发者模式'):
            self.registry.update(first, '', 0, raw_messages=True)
        self.registry.update(first, '', 0, developer_mode=True, raw_messages=True)
        self.assertEqual(self.registry.desktop_policy(first), (True, True))
        self.assertEqual(self.registry.desktop_policy(second), (False, False))
        self.registry.update(first, '', 0, developer_mode=False)
        self.registry.update(first, '', 0, developer_mode=True)
        self.assertEqual(self.registry.desktop_policy(first), (True, False))

    def test_codex_uses_live_model_policy_without_developer_access(self):
        first, second, third = self.digests
        registry = self.registry
        for key in (first, second):
            self.assertTrue(registry.codex_allowed(key))
            self.assertEqual(registry.desktop_policy(key), (False, False))
        self.assertFalse(registry.codex_allowed(third))
        registry.update(first, '', 0, allowed_models=json.dumps(['sonnet']), developer_mode=True)
        self.assertFalse(registry.codex_allowed(first))
        registry.update(first, '', 0, allowed_models=json.dumps(['safecode-codex-gpt-example']), developer_mode=False)
        self.assertTrue(KeyRegistry(self.root).codex_allowed(first))
        registry.update(first, '', 0, expires_at=1)
        self.assertFalse(registry.codex_allowed(first))
        registry.update(first, '', 0, expires_at=None)
        registry.revoke(first)
        self.assertFalse(registry.codex_allowed(first))
        self.assertTrue(registry.codex_allowed(second))

    def test_codex_legacy_binding_is_only_rollback_metadata(self):
        first, second, _ = self.digests
        registry = KeyRegistry(self.root, legacy_codex_key=first)
        self.assertEqual(registry.codex_owner(), first)
        registry.update(first, '', 0, allowed_models=json.dumps(['opus']))
        self.assertFalse(registry.codex_allowed(first))
        self.assertTrue(registry.codex_allowed(second))
        registry.revoke(first)
        self.assertIsNone(registry.codex_owner())

    def test_codex_login_schedules_sync_without_grants_and_rejects_stale_editor(self):
        first, second, third = self.digests
        public = object.__new__(server.PublicServer)
        public.root = self.root
        public.registry = self.registry
        public.queue = server.RequestQueue(public.registry)
        public.devices = server.Devices(self.root)
        public.review_prompt = Mock()
        public.config = {'cloudcli': {}}
        (self.root/server.PUBLIC_ENABLED).touch()
        (self.root/server.PUBLIC_ORIGIN).write_text('https://fixture.example')
        public.next_codex_sync = 900
        self.assertEqual(public.manage({'action':'codex_login_complete'}), {'scheduled':False})
        self.assertEqual(public.next_codex_sync, 900)
        public.config['cloudcli']['desktopQuestions'] = {'username':'fixture','password':'fixture'}
        self.enterContext(patch.object(server, 'device_service_problem', return_value=None))
        self.assertFalse(public.manage({'action':'list'})['codex_policy_supported'])
        self.assertEqual(public.manage({'action':'codex_login_complete'}), {'scheduled':True})
        self.assertEqual(public.next_codex_sync, 0)
        self.assertIsNone(public.registry.codex_owner())
        for action in ('issue', 'update'):
            with self.assertRaisesRegex(ValueError, '按模型授权'):
                public.manage({'action': action, 'id':first, 'codex_access':True})
            with self.assertRaises(directory.DirectoryError):
                directory.check_operation({'action':action, 'codex_access':True})
        with self.assertRaises(directory.DirectoryError):
            directory.check_operation({'action':'codex_login_complete'})
        with patch.object(server, 'make_key', return_value=('fixture-ticket', third)):
            public.manage({'action':'issue','allowed_models':['safecode-codex-gpt-example']})
        self.assertTrue(public.codex_allowed(third))
        self.assertEqual(public.registry.desktop_policy(third), (False, False))
        public.manage({'action':'update', 'id':second, 'allowed_models':['sonnet']})
        self.assertFalse(public.codex_allowed(second))
        self.assertTrue(public.codex_allowed(first))

    def test_multi_gateway_routes_only_explicit_admin_actions(self):
        gateway = object.__new__(server.PublicServer)
        gateway.root = self.root
        target = 'a' * 32
        gateway.directory = server.GatewayDirectory(self.root, gateway.manage, lambda: True)
        with patch.object(server, 'installed_directory', return_value=None):
            self.assertEqual(gateway.manage_bound_gateway({'action':'multi.list'}, 'multi.list')['status'], 401)
        for request in ({'action':'multi.create', 'gateway_target':target},
                        {'action':'issue', 'gateway_target':'https://example.test'},
                        {'action':'set_origin', 'gateway_target':target}):
            with self.assertRaises(ValueError):
                gateway.manage_bound_gateway(request, request['action'])
        request = {'action':'list', 'gateway_target':target, 'details':True}
        reply = {'value':{'keys':[]}}
        with patch.object(Path, 'is_socket', return_value=True), patch.object(server, 'send_admin', return_value=reply) as call:
            self.assertEqual(gateway.manage_bound_gateway(request, 'list'), reply['value'])
            self.assertEqual(json.loads(call.call_args.args[1]), request)
            self.assertEqual(call.call_args.kwargs['socket_name'], 'multi-gateway.sock')
            call.return_value = {'error':'Remote binding is not authorized.', 'status':403}
            with self.assertRaisesRegex(ValueError, 'Remote binding is not authorized'):
                gateway.manage_bound_gateway(request, 'list')

    def test_project_bindings_are_issued_and_edited_per_key(self):
        public = object.__new__(server.PublicServer)
        public.root = self.root
        public.registry = self.registry
        public.lock = threading.RLock()
        public.queue = server.RequestQueue(public.registry)
        public.config = {'cloudcli': {'desktopQuestions': {'username': 'fixture', 'password': 'fixture'}}}
        public.devices = server.Devices(self.root)
        (self.root/server.PUBLIC_ENABLED).touch()
        (self.root/server.PUBLIC_ORIGIN).write_text('https://fixture.example')
        project = self.root/'Project'
        project.mkdir()
        project_id = 'a0f16de2-1919-4d82-b924-fab039267773'
        entry = {'project_id': project_id, 'name': 'Project', 'path': str(project.resolve())}
        binding = {'project_id': project_id, 'directory': '/Users/example/Project'}
        public.catalog_backend = unittest.mock.Mock()
        public.catalog_backend.managed_projects.return_value = [entry]
        with (patch.object(server, 'make_key', return_value=('fixture-ticket', self.digests[2])),
              patch.object(server, 'device_service_problem', return_value=None)):
            issued = public.manage({'action': 'issue', 'activation_code': 'Fixture-activation', 'project_bindings': [binding]})
        self.assertEqual(issued['id'], self.digests[2])
        self.assertEqual(self.registry.project_bindings(issued['id']), [{**entry, **binding}])
        self.assertEqual(self.registry.project_bindings(self.digests[0]), [])
        self.assertNotIn('project_bindings', self.registry.list()[0])
        updated = public.manage({'action': 'update', 'id': self.digests[0], 'project_bindings': [binding]})
        self.assertEqual(self.registry.project_bindings(updated['id']), [{**entry, **binding}])
        with self.assertRaisesRegex(ValueError, '重复'):
            public.manage({'action': 'update', 'id': updated['id'], 'project_bindings': [binding, binding]})
        public.manage({'action': 'update', 'id': updated['id'], 'note': 'Rename'})
        self.assertEqual(self.registry.project_bindings(updated['id']), [{**entry, **binding}])
        public.manage({'action': 'update', 'id': updated['id'], 'project_bindings': []})
        self.assertEqual(self.registry.project_bindings(updated['id']), [])
        windows = {**binding, 'directory': r'D:\创作中心\My Work'}
        public.manage({'action': 'update', 'id': updated['id'], 'project_bindings': [windows]})
        other = {**entry, 'project_id': 'd63678da-348b-487d-be2c-16e5213d03a2'}
        public.catalog_backend.managed_projects.return_value = [entry, other]
        alias = {'project_id': other['project_id'], 'directory': 'd:/创作中心/MY WORK/'}
        with self.assertRaisesRegex(ValueError, '重复'):
            public.manage({'action': 'update', 'id': updated['id'], 'project_bindings': [windows, alias]})
        for invalid in (r'D:relative', r'D:\folder\..\other', r'D:\bad.CON\file?', r'\\.\PhysicalDrive0'):
            with self.subTest(directory=invalid), self.assertRaises(ValueError):
                public.manage({'action': 'update', 'id': updated['id'], 'project_bindings': [{**windows, 'directory': invalid}]})
        self.assertEqual(self.registry.project_bindings(updated['id']), [{**entry, **windows}])
        self.assertEqual(self.registry.project_bindings(issued['id']), [{**entry, **binding}])

    def test_turn_footer_uses_key_ledger_and_ignores_expired_windows(self):
        gateway = object.__new__(server.PublicServer)
        gateway.registry = self.registry
        gateway.config = {'cloudcli': None}
        gateway.subscription = {'windows': {}}
        gateway.subscription_path = self.root/'snapshot'
        digest, other = self.digests[:2]
        self.registry.update(digest, '', 0, budget_nanos=1_000_000_000)
        model = 'claude-sonnet-5-5'
        usage = {'input_tokens': 40_000}
        sample = {'source': 'cloudcli_plugin', 'sampled_at': 100, 'windows': {'five_hour': {'used': 25}, 'seven_day': {'used': 9}}}
        gateway.remember_subscription(sample)
        gateway.remember_subscription({**sample, 'sampled_at': 50, 'windows': {'five_hour': {'used': 100}}})
        self.assertEqual(json.loads(gateway.subscription_path.read_text()), gateway.subscription)
        self.registry.record(other, model, False, usage)
        self.assertEqual(gateway.account_footer(digest, model, usage),
                         ('Key 余额 $0.9200', '账户额度 · 5 h 75% · 7 d 91%'))
        self.registry.record(digest, model, False, usage)
        self.assertEqual(self.registry.balance(digest)['remaining_nanos'], 920_000_000)
        self.assertEqual(gateway.account_footer(other, model, usage)[0], 'Key 余额 不限额')
        gateway.remember_subscription({'source': 'cloudcli_plugin', 'sampled_at': 101, 'windows': {'five_hour': {'used': 0, 'resets_at': 1}}})
        self.assertEqual(gateway.account_footer(digest, model, {})[1],
                         '账户额度 · 5 h 暂无记录 · 7 d 暂无记录')

    def test_turn_footer_subtracts_only_the_unbilled_part_of_realtime_usage(self):
        gateway = object.__new__(server.PublicServer)
        gateway.registry = self.registry
        gateway.config = {'cloudcli': None}
        gateway.subscription = {'windows': {}}
        digest = self.digests[0]
        self.registry.update(digest, '', 0, budget_nanos=1_000_000_000)
        model = 'claude-sonnet-5-5'
        summary = {'input_tokens': 40_000}
        meter = server.RealtimeUsage(self.registry, digest, self.root)
        receipt = {('native-message', model): {**dict.fromkeys(server.USAGE_FIELDS, 0), 'input_tokens': 10_000}}
        meter.unlogged = self.registry.record_live_usage(digest, 'native-session', receipt)
        meter.samples = receipt
        self.assertEqual(self.registry.balance(digest)['remaining_nanos'], 980_000_000)
        self.assertEqual(gateway.account_footer(digest, model, summary, meter)[0], 'Key 余额 $0.9200')
        metered_tokens, covered = meter.take_settlement()
        self.assertEqual(metered_tokens, 10_000)
        self.registry.record(digest, model, False, server.unmetered_usage(summary, covered))
        self.assertEqual(self.registry.balance(digest)['remaining_nanos'], 920_000_000)

    def test_concurrent_replies_share_a_bounded_plugin_refresh_and_retry_on_the_next_completion(self):
        gateway = object.__new__(server.PublicServer)
        gateway.config = {'cloudcli': {'desktopQuestions': {'fixture': True}}}
        gateway.lock = threading.Lock()
        gateway.usage_lock = threading.Lock()
        gateway.reply_subscription_done = None
        gateway.subscription_path = self.root/'snapshot'
        sampled = int(time.time())
        gateway.subscription = {'state':'available','source':'cloudcli_plugin','sampled_at':sampled-10,
                                'windows':{'five_hour':{'used':30}}}
        entered, release = threading.Event(), threading.Event()
        def plugin(method, path, **options):
            if path == '/api/plugins':
                return {'plugins':[{'name':'claude-usage','enabled':True}]}
            self.assertEqual((method,path), ('GET','/api/plugins/claude-usage/rpc/live'))
            entered.set()
            if not release.wait(5):
                raise TimeoutError('fixture never released')
            return {'fetchedAt':sampled*1000,'limits':[{'kind':'session','percent':40}]}

        web_request = Mock(side_effect=plugin)
        gateway.catalog_backend = SimpleNamespace(web_request=web_request)
        with patch.dict(os.environ, {}, clear=True), patch.object(server, 'REPLY_SUBSCRIPTION_WAIT', .05), \
                ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(gateway.subscription_after_reply)
            try:
                self.assertTrue(entered.wait(2))
                second = pool.submit(gateway.subscription_after_reply)
                self.assertEqual(first.result(timeout=1)['windows']['five_hour']['used'], 30)
                self.assertEqual(second.result(timeout=1)['windows']['five_hour']['used'], 30)
                self.assertEqual(web_request.call_count, 2)
            finally:
                release.set()
                self.assertTrue(gateway.reply_subscription_done.wait(2))
            self.assertEqual(gateway.subscription['windows']['five_hour']['used'], 40)
            gateway.subscription_after_reply()
            self.assertTrue(gateway.reply_subscription_done.wait(2))
            self.assertEqual(web_request.call_count, 4)

    def test_automatic_reply_refresh_reports_unsupported_login(self):
        gateway = object.__new__(server.PublicServer)
        gateway.config = {'cloudcli': {'desktopQuestions': {'fixture': True}}}
        gateway.lock = threading.Lock()
        gateway.usage_lock = threading.Lock()
        gateway.reply_subscription_done = None
        gateway.subscription = {'state': 'unavailable', 'windows': {}}
        gateway.catalog_backend = SimpleNamespace(web_request=Mock())
        with patch.object(server, 'plugin_subscription', side_effect=PluginUsageUnavailable(
                'claude_usage_login_unsupported', '当前登录方式无法查询额度。')) as plugin:
            result = gateway.subscription_after_reply()
        self.assertEqual(result['code'], 'claude_usage_login_unsupported')
        plugin.assert_called_once()

    def wait_for(self, predicate):
        start=time.monotonic()
        while not predicate():
            if time.monotonic()-start>2:
                self.fail('timed out')
            time.sleep(0.01)

    def test_key_queue_waits_a_full_minute_after_owner_last_request(self):
        first, second = self.digests[:2]
        queue = RequestQueue(self.registry, concurrency=0, key_mode=True)
        clock = [100.0]
        admitted = threading.Event()
        canceled = threading.Event()

        def wait_for_next():
            with queue.slot(second, canceled.is_set):
                admitted.set()

        with patch('management.time', SimpleNamespace(monotonic=lambda: clock[0], time=time.time)), ThreadPoolExecutor(1) as pool:
            try:
                with queue.slot(first):
                    request = pool.submit(wait_for_next)
                    self.wait_for(lambda: queue.snapshot()[1] == {second: 1})
                    with queue.slot(first):
                        self.assertEqual(queue.snapshot()[0], {first: 2})
                    clock[0] += 9
                    self.assertFalse(admitted.is_set())
                self.assertEqual(queue.key_status()['release_in'], 60)
                clock[0] += 59
                queue.wake()
                self.assertFalse(admitted.is_set())
                self.assertEqual(queue.key_status()['release_in'], 1)
                with queue.slot(first):
                    self.assertFalse(admitted.is_set())
                self.assertEqual(queue.key_status()['release_in'], 60)
                clock[0] += 60
                queue.wake()
                request.result(timeout=2)
                self.assertTrue(admitted.is_set())
                self.assertEqual(queue.key_status()['key_id'], second)
            finally:
                canceled.set()
                queue.wake()

    def test_gpt_standard_prices_and_context_boundary(self):
        for slug, rates in {
            '6.3-astra': (8000, 40000, 400, 10000), '6.2-astra': (8000, 40000, 400, 10000),
            '6.2-sol': (2000, 10000, 100, 2500), '6.1-sol': (2000, 10000, 100, 2500),
            '6.1-terra': (1000, 5000, 50, 1250), '6-astra': (10000, 50000, 1000, 12500),
            '6-sol': (2000, 10000, 200, 2500), '6-luna': (100, 500, 10, 125),
            '5.6-luna': (200, 1200, 20, 250), '5.6-sol': (5000, 30000, 500, 6250),
            '5.6-terra': (2000, 12000, 200, 2500), '5.5': (5000, 30000, 500, 5000),
        }.items():
            with self.subTest(slug=slug):
                model = 'safecode-codex-gpt-' + slug
                for i, rate in enumerate(rates):
                    self.assertEqual(estimate(model, [int(j == i) for j in range(4)]), (rate, 0))
                normal = 270000*rates[0] + 1000*(rates[2]+rates[3])
                self.assertEqual(estimate(model, [270000, 1, 1000, 1000]), (normal+rates[1], 0))
                self.assertEqual(estimate(model, [270000, 1, 1001, 1000]),
                                 (2*(normal+rates[2])+3*rates[1]//2, 0))
                self.assertEqual(estimate(model, [10**6, 0, 0, 0], historical=True), (10**6*rates[0], 0))
        self.assertEqual(estimate('gpt-6.3-astra', [0, 0, 0, 3], twelve_hour_writes=2), (50000, 0))
        for unknown in ('safecode-codex-gpt-6.3-astra-extra', 'gpt-6.3', 'safecode-codex-gpt-example'):
            self.assertEqual(estimate(unknown, [1, 2, 3, 4]), (0, 10))

    def test_gpt_unpriced_upgrade_is_atomic_and_does_not_recharge(self):
        first, second, _ = self.digests
        gpt = 'safecode-codex-gpt-6.3-astra'
        self.registry.update(first, '', 0, budget_nanos=2_000_000_000)
        with self.registry.connect() as db:
            for key, model, tokens, cost, unknown in (
                    (first, gpt, [150000, 965, 0, 0], 0, 150965),
                    (first, 'safecode-codex-gpt-other', [9, 3, 0, 0], 0, 12),
                    (second, gpt, [210000, 3, 100000, 0], 0, 310003),
                    (second, 'claude-sonnet-5-5', [1, 2, 3, 4], 73, 0)):
                self.registry._upsert_usage(db, key, model, 3, 1, tokens, 42, cost, unknown)
        self.assertEqual(self.registry.balance(first)['used_nanos'], 0)
        for _ in range(2):
            registry = KeyRegistry(self.root)
            balance = registry.balance(first)
            self.assertEqual(balance['used_nanos'], 1_238_600_000)
            self.assertEqual(balance['remaining_nanos'], 761_400_000)
            self.assertEqual(sum(m['unpriced_tokens'] for m in balance['models']), 12)
            self.assertEqual(registry.balance(second)['used_nanos'], 1_720_120_073)
        registry.record(first, 'safecode-claude-desktop-ultra/6.3-astra', False, {'output_tokens': 20000})
        registry = KeyRegistry(self.root)
        self.assertTrue(registry.balance_exhausted(first))
        self.assertEqual(registry.balance(first)['remaining_nanos'], 0)
        row, = [r for r in registry.usage(first) if r['model'] == gpt]
        self.assertEqual((row['requests'], row['failures'], row['cost_nanos'], row['unpriced_tokens']),
                         (4, 1, 2_038_600_000, 0))

    def test_gpt_rollback_settles_only_the_new_legacy_counts(self):
        key, model = self.digests[0], 'safecode-codex-gpt-6.3-astra'
        self.registry.record(key, model, False, {'input_tokens':300000,'output_tokens':8})
        paid = self.registry.balance(key)['used_nanos']
        self.assertEqual(paid, 300000*16000+8*60000)
        for i in (1, 2):
            with self.registry.connect() as db:
                self.registry._upsert_usage(db, key, model, 1, 0, [9, 7, 0, 0], 20, 0, 16)
            for _ in range(2):
                registry = KeyRegistry(self.root)
                self.assertEqual(registry.balance(key)['used_nanos'], paid+i*(9*8000+7*40000))
        registry.revoke(key)
        registry.delete(key)
        with registry.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM codex_billed_counts WHERE key_id=?', (key,)).fetchone())

    def test_codex_turn_separates_cache_and_prices_each_call_once(self):
        native = '019af27c-51a4-73e3-bb3d-126456789abc'
        path = self.root/'.codex/sessions/2026/12/12'/('rollout-example-'+native+'.jsonl')
        path.parent.mkdir(parents=True)
        model = 'gpt-6.3-astra'
        events = []
        def emit(kind, **data):
            events.append(json.dumps({'timestamp':'2026-12-12T04:00:01Z',
                         'type':'turn_context' if kind == 'turn_context' else 'event_msg',
                         'payload':dict(type=kind, **data)}))
        emit('task_started', turn_id='test')
        emit('turn_context', model=model, turn_id='test')
        def sample(total, value, output, read, write):
            emit('token_count', info={'total_token_usage':dict(input_tokens=total, output_tokens=total//1000),
                 'last_token_usage':dict(input_tokens=value, output_tokens=output, cached_input_tokens=read,
                                         cache_write_input_tokens=write, reasoning_output_tokens=31)})
        sample(205000, 200000, 200, 4500, 100)
        sample(205000, 200000, 200, 4500, 100)
        sample(405000, 200000, 200, 99000, 125)
        emit('task_complete', turn_id='test')
        path.write_text('\n'.join(events)+'\n')
        def read(**kwargs):
            params = dict(home=self.root, native=native, model=model, dispatch_ms=1, reported=(405000,405))
            return server.codex_turn_usage(**{**params, **kwargs})
        totals, calls = read()
        self.assertEqual(totals, (405000, 405))
        self.assertEqual(calls, [(195400, 200, 4500, 100), (100875, 200, 99000, 125)])
        self.assertEqual(read(reported=(0,0)), (totals, calls))
        for mismatch in (dict(reported=(405000,404)), dict(model='gpt-6.2-sol'), dict(native='../file'),
                         dict(dispatch_ms=2000000000000)):
            self.assertIsNone(read(**mismatch))
        key = self.digests[0]
        self.registry.record(key, 'safecode-codex-'+model, False, dict(zip(server.TOKEN_FIELDS, map(sum, zip(*calls)))),
                             codex_calls=calls)
        self.assertEqual(self.registry.balance(key)['used_nanos'], 296275*8000+400*40000+103500*400+225*10000)
        path.write_text('\n'.join(events[:-1]))
        self.assertIsNone(read())
        path.write_text('\n'.join(events).replace('"cached_input_tokens": 4500', '"cached_input_tokens": 200001'))
        self.assertIsNone(read())
        other = path.rename(self.root/'other')
        path.symlink_to(other)
        self.assertIsNone(read())

    def test_official_rates_and_historical_migration(self):
        self.assertEqual(estimate('claude-opus-5-5[1m]', [1_000_000]*4, one_hour_writes=500_000),
                         (30_700_000_000, 0))
        self.assertEqual(estimate('claude-haiku-5-5', [100_000, 0, 0, 0]), (10_000_000, 0))
        self.assertEqual(estimate('claude-haiku-5-5', [99_999, 0, 2, 0]), (49_999_600, 0))
        self.assertEqual(estimate('unknown', [1, 2, 3, 4]), (0, 10))
        path = self.root/'legacy'
        path.mkdir()
        (path/'keys').mkdir()
        (path/'keys'/self.digests[0]).touch()
        with sqlite3.connect(path/'gateway.sqlite3') as db:
            db.executescript('''
                CREATE TABLE keys (id TEXT PRIMARY KEY,note TEXT NOT NULL DEFAULT '',rpm INTEGER NOT NULL DEFAULT 0,
                    created INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,budget_nanos INTEGER);
                CREATE TABLE usage (key_id TEXT,model TEXT,requests INTEGER,failures INTEGER,
                    input INTEGER,output INTEGER,cache_read INTEGER,cache_write INTEGER,last_used INTEGER,
                    PRIMARY KEY(key_id,model));
            ''')
            db.execute('INSERT INTO keys(id,note,created) VALUES(?,?,0)', (self.digests[0], '原有密钥'))
            db.execute('INSERT INTO usage VALUES (?,?,1,0,100,10,20,40,0)',
                       (self.digests[0], 'claude-sonnet-5'))
        for _ in range(2):
            registry = KeyRegistry(path)
            self.assertEqual(registry.usage(self.digests[0])[0]['cost_nanos'], 404_000)
            legacy, = registry.list()
            self.assertEqual((legacy['note'], legacy['expires_at'], legacy['allowed_models']), ('原有密钥', None, None))
            self.assertTrue(registry.enabled(legacy['id']))

    def test_legacy_keys_usage_and_revoke(self):
        first, second, _ = self.digests
        self.assertEqual({first,second},{key['id'] for key in self.registry.list()})
        self.registry.update(first,'笔记本',12)
        self.registry.record(first,'claude-test',False,{'input_tokens':80,'output_tokens':3,'cache_read_input_tokens':40})
        self.registry.record(first,'claude-test',True,{'input_tokens':10})
        self.registry.revoke(first)
        next_registry = KeyRegistry(self.root)
        key = next(row for row in next_registry.list() if row['id']==first)
        self.assertEqual((key['note'],key['rpm'],key['requests'],key['enabled']),('笔记本',12,2,False))
        usage = next_registry.usage(first)[0]
        self.assertEqual((usage['input'],usage['output'],usage['cache_read'],usage['failures']),(90,3,40,1))
        self.assertEqual(next_registry.usage(second),[])
        self.assertEqual(key['tokens'],133)
        overview=next_registry.overview()
        self.assertEqual(overview['models'][0]['requests'],2)
        self.assertEqual(overview['stats']['requests'],0)
        self.assertEqual(overview['trend'],[])

    def test_fifo_timeout_frequency_limit_and_revocation(self):
        first,second,third=self.digests
        (self.root/'keys'/third).touch()
        self.registry.register(third)
        queue=RequestQueue(self.registry,max_wait=.55,per_key=1)
        order=[]
        def wait_slot(key):
            try:
                with queue.slot(key):
                    order.append(key)
            except GatewayError as error:
                order.append(error.status)

        with queue.slot(first):
            b=threading.Thread(target=wait_slot,args=(second,));b.start()
            self.wait_for(lambda:queue.snapshot()[1].get(second)==1)
            with self.assertRaises(GatewayError) as full:
                with queue.slot(second): pass
            self.assertEqual(full.exception.status,429)
            c=threading.Thread(target=wait_slot,args=(third,));c.start()
            self.wait_for(lambda:queue.snapshot()[1].get(third)==1)
        b.join(2);c.join(2)
        self.assertEqual(order,[second,third])
        with queue.slot(first):
            b=threading.Thread(target=wait_slot,args=(second,));b.start()
            b.join(2)
            self.assertEqual(order[-1],429)
            c=threading.Thread(target=wait_slot,args=(third,));c.start()
            self.wait_for(lambda:queue.snapshot()[1].get(third)==1)
            self.registry.revoke(third);queue.wake()
            c.join(2)
            self.assertEqual(order[-1],401)
        self.registry.update(first,'limited',1)
        with self.assertRaises(GatewayError) as rate:
            with queue.slot(first): pass
        self.assertEqual(rate.exception.status,429)
        self.assertEqual(queue.snapshot(), ({}, {}, 1))
        with self.assertRaises(ConnectionAbortedError):
            with queue.slot(second,lambda:True):pass
        self.assertEqual(queue.snapshot(), ({}, {}, 1))

    def test_default_queue_has_no_automatic_wait_deadline(self):
        first, second, _ = self.digests
        queue = RequestQueue(self.registry)
        admitted = threading.Event()
        waiting = threading.Event()
        clock = 1000

        def wait_slot():
            with queue.slot(second, on_wait=waiting.set):
                admitted.set()

        with patch('management.time.monotonic', side_effect=lambda: clock):
            with queue.slot(first):
                thread = threading.Thread(target=wait_slot)
                thread.start()
                self.assertTrue(waiting.wait(2))
                clock += 3600
                queue.wake()
                self.assertFalse(admitted.wait(.1))
            thread.join(2)
        self.assertTrue(admitted.is_set())
        self.assertEqual(queue.snapshot(), ({}, {}, 1))

    def test_resize_admits_queued_requests_and_drains_active_requests(self):
        first, second, _ = self.digests
        queue = RequestQueue(self.registry, max_wait=3)
        second_active = threading.Event()
        release_second = threading.Event()
        third_active = threading.Event()

        def run_second():
            with queue.slot(second):
                second_active.set()
                release_second.wait(3)

        def run_third():
            with queue.slot(second):
                third_active.set()

        threads = [threading.Thread(target=run_second), threading.Thread(target=run_third)]
        try:
            with queue.slot(first):
                threads[0].start()
                self.wait_for(lambda: queue.snapshot()[1].get(second) == 1)
                queue.resize(2)
                self.assertTrue(second_active.wait(1))
                queue.resize(1)
                self.assertEqual(queue.snapshot(), ({first: 1, second: 1}, {}, 1))
                threads[1].start()
                self.wait_for(lambda: queue.snapshot()[1].get(second) == 1)
            self.assertEqual(queue.snapshot(), ({second: 1}, {second: 1}, 1))
            self.assertFalse(third_active.is_set())
        finally:
            release_second.set()
            for thread in threads:
                if thread.ident is not None:
                    thread.join(3)
        self.assertTrue(third_active.is_set())
        self.assertEqual(queue.snapshot(), ({}, {}, 1))

    def test_port_configuration_and_failed_restart_rollback(self):
        config_path = self.root/'config.json'
        original = {'bind': '127.0.0.1', 'port': 45143, 'publicOrigin': 'https://fixture.example'}
        config_path.write_text(json.dumps(original))
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1', 0))
            occupied.listen()
            with self.assertRaisesRegex(ValueError, '占用'):
                server.configure_port(self.root, 45143, occupied.getsockname()[1])
        self.assertEqual(json.loads(config_path.read_text()), original)
        with self.assertRaisesRegex(ValueError, '已变更'):
            server.configure_port(self.root, 45142, 45144)

        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            new_port = probe.getsockname()[1]

        def configure(command, **options):
            _, expected, port, *flags = command
            server.configure_port(self.root, int(expected), int(port), check_available=not flags)

        def restart(command, port):
            self.assertEqual(json.loads(config_path.read_text())['port'], port)
            if port == new_port:
                raise RuntimeError('simulated startup failure')
            return {'port': port}

        with (patch.object(agent, 'STATE', self.root),
              patch.object(agent, 'secure_root_directory'),
              patch.object(agent, 'run', side_effect=configure),
              patch.object(agent, 'safe_code_api_admin', return_value={'port': 45143, 'busy': False}),
              patch.object(agent, 'restart_safe_code_api', side_effect=restart) as restarted):
            with self.assertRaisesRegex(RuntimeError, '已恢复原监听端口'):
                agent.change_safe_code_api_port([], {'port': new_port, 'expectedPort': 45143})
            self.assertEqual([call.args[1] for call in restarted.call_args_list], [new_port, 45143])
        self.assertEqual(json.loads(config_path.read_text()), original)

    def test_recent_requests_limits_token_bearing_rows_after_filtering(self):
        registry = self.registry
        first, second = self.digests[:2]
        request = {'model': 'sonnet', 'outcome': 'failed', 'status': 500, 'wait_ms': 0, 'duration_ms': 3}
        for tokens in range(1, 106):
            registry.record(first, 'sonnet', True, {'input_tokens': tokens}, request=request)
        registry.record(second, 'sonnet', False, {'cache_read_input_tokens': 106},
                        request={**request, 'outcome': 'success', 'status': 200})
        for _ in range(110):
            registry.record_unadmitted(first, {**request, 'outcome': 'limited', 'status': 429})
        self.assertEqual([row['tokens'] for row in registry.recent_requests()], list(range(106, 6, -1)))
        self.assertEqual([row['tokens'] for row in registry.recent_requests(first)], list(range(105, 5, -1)))
        self.assertEqual([row['tokens'] for row in registry.recent_requests(second)], [106])
        self.assertEqual(registry.overview()['stats']['limited'], 110)

    def test_origin_candidates_use_public_ips_and_keep_existing_port_mapping(self):
        settings = {'port': 45144, 'bind': '0.0.0.0'}
        hints = {'sshHost': 'host.example', 'resolved': ['127.0.0.1', '8.8.8.8', '10.1.1.1'],
                 'assignedIps': ['8.8.8.8', '224.0.0.1', '169.254.0.2'], 'egressIp': '1.1.1.1'}
        self.assertEqual(list(agent.gateway_origin_candidates(settings, hints)),
                         ['https://8.8.8.8:45144', 'https://1.1.1.1:45144'])
        custom = 'https://relay.example:7443'
        self.assertEqual(list(agent.gateway_origin_candidates(dict(settings, origin=custom), hints)), [custom])
        self.assertEqual(list(agent.gateway_origin_candidates(dict(settings, bind='::'),
                         {'sshHost':'[2606:4700:4700::1111]'})), ['https://[2606:4700:4700::1111]:45144'])

    def binding_server(self):
        public = object.__new__(server.PublicServer)
        public.root = self.root
        public.registry = self.registry
        public.queue = server.RequestQueue(self.registry)
        public.server_address = ('0.0.0.0', 45144)
        public.config = {'cloudcli': {'configured':True}}
        public.devices = Mock()
        public.lock = threading.Lock()
        public.manage_bound_gateway = Mock(return_value={'code':'fixture'})
        (self.root/server.PUBLIC_ENABLED).touch()
        self.enterContext(patch.object(server, 'certificate_pin', return_value='a'*64))
        self.enterContext(patch.object(server, 'device_service_problem', return_value=None))
        return public, {'origin':'https://1.1.1.1:45144', 'pin':'a'*64, 'port':45144}

    def test_binding_preflight_saves_before_create_without_issuing(self):
        public, proof = self.binding_server()
        before = self.registry.list()
        def forward(data, operation):
            self.assertEqual(public.public_origin, proof['origin'])
            self.assertEqual(data, {'action':'multi.create', 'review':'fixture'})
            return {'code':'fixture'}
        public.manage_bound_gateway.side_effect = forward
        public.manage({'action':'multi.create', 'review':'fixture', 'binding':proof})
        public.manage_bound_gateway.assert_called_once()
        self.assertEqual(self.registry.list(), before)
        self.assertEqual(len(list((self.root/'keys').iterdir())), 2)
        self.assertEqual([c.args[1:3] for c in self.premium.call_args_list], [('check', 'extra_api_key')])

    def test_binding_rejects_failed_readiness_before_submitting_review(self):
        public, proof = self.binding_server()
        request = {'action':'multi.create', 'review':'fixture'}
        for invalid in (None, dict(proof, pin='b'*64), dict(proof, port=44),
                        dict(proof, origin='https://127.0.0.1:45144'), dict(proof, origin='https://1.1.1.1:443')):
            with self.assertRaisesRegex(ValueError, '未消耗激活次数'):
                public.manage(dict(request, binding=invalid))
        for dependency, failure in ((public.registry, 'check_issue'), (server, 'encode_ticket'), (server, 'atomic_write')):
            with patch.object(dependency, failure, side_effect=OSError()), self.assertRaisesRegex(ValueError, '未消耗'):
                public.manage(dict(request, binding=proof))
        public.devices = None
        with self.assertRaisesRegex(ValueError, '设备服务'):
            public.manage(dict(request, binding=proof))
        self.assertFalse(public.public_origin)
        public.manage_bound_gateway.assert_not_called()
        for action in ('binding_save', 'binding_probe', 'binding_firewall'):
            with self.assertRaises(directory.DirectoryError):
                directory.check_operation({'action':action, 'binding':proof})

    def test_registered_gateway_backfill_and_custom_origin_race(self):
        public, proof = self.binding_server()
        self.assertNotIn('bindingRegistered', public.manage({'action':'public_status'}))
        folder = self.root/'gateway-directory'
        folder.mkdir()
        (folder/'registered').touch()
        self.assertTrue(public.manage({'action':'public_status'})['bindingOriginMissing'])
        request = {'action':'binding_save','binding':proof}
        self.assertEqual(public.manage(request)['origin'], proof['origin'])
        status = public.manage({'action':'public_status'})
        self.assertFalse(status.get('bindingOriginMissing'))
        self.assertTrue(status['bindingRegistered'])
        self.assertEqual(public.manage(request)['origin'], proof['origin'])
        self.premium.assert_not_called()
        public.manage_bound_gateway.assert_not_called()
        custom = 'https://relay.example:5443'
        public.manage({'action':'set_origin', 'origin':custom})
        with self.assertRaisesRegex(ValueError, '公网地址已变化'):
            public.manage(request)
        self.assertEqual(public.public_origin, custom)

    def test_direct_origin_uses_current_port_and_preserves_custom_forwarding(self):
        settings = {'port': 45144, 'publicIp': None, 'bind': '0.0.0.0'}
        hints = {'sshHost': '8.8.4.4', 'assignedIps': ['10.1.2.3'], 'egressIp': '1.1.1.1'}
        self.assertEqual(agent.gateway_public_origin(settings, hints), 'https://8.8.4.4:45144')
        self.assertEqual(agent.gateway_public_origin(
            settings, {**hints, 'sshHost': 'vps.example', 'resolved': ['8.8.4.4']}),
            'https://8.8.4.4:45144')
        self.assertEqual(agent.gateway_public_origin(
            {**settings, 'bind': '127.0.0.1', 'origin': 'https://forward.example:5443'}, hints),
            'https://forward.example:5443')
        with self.assertRaisesRegex(ValueError, '回环'):
            agent.gateway_public_origin({**settings, 'bind': '127.0.0.1'}, hints)
        with self.assertRaisesRegex(ValueError, '未识别到'):
            agent.gateway_public_origin(settings, {'sshHost': '192.0.2.1'})

    def test_upgrade_client_issues_and_refreshes_tickets_with_an_older_gateway(self):
        app = self.root/'desktop-api'
        app.mkdir()
        (app/'server.py').touch()
        state = self.root/agent.API_STATE
        (state/'keys').mkdir(parents=True)
        key_id = 'c'*64
        (state/'keys'/key_id).touch()
        pem = '-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n'
        (state/'cert.pem').write_text(pem)
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        entry = SimpleNamespace(pw_uid=1000, pw_name='fixture', pw_dir=str(self.root))
        origin = 'https://8.8.4.4:45144'
        hints = {'sshHost':'8.8.4.4'}
        bind = '0.0.0.0'

        def manage(command, request):
            if request == {'action':'public_status'}:
                return {'enabled':True, 'backend':'cloudcli'}
            if request == {'action':'settings'}:
                return {'origin':'', 'bind':bind, 'port':45144}
            self.assertEqual(request, {'action':'issue', 'note':'fixture', 'origin':origin})
            return {'ticket':'fixture'}

        def work_account(action, relative, **parameters):
            return subprocess.run([sys.executable, '-I', '-c', agent.USER_FILES], text=True, check=True,
                env={'HOME':str(self.root)}, input=json.dumps({'operation':action, 'relative':relative, **parameters}),
                capture_output=True, timeout=5)

        with (patch.object(agent, 'API_DIRECTORY', app),
              patch.object(agent, 'account', return_value={'username':'fixture'}),
              patch.object(agent.pwd, 'getpwnam', return_value=entry),
              patch.object(agent, 'safe_code_api_admin', side_effect=manage),
              patch.object(agent, 'user_files', side_effect=work_account)):
            issued = agent.safe_code_api({'action':'issue', 'hints':hints, 'note':'fixture'})
            self.assertEqual(issued, {'ticket':'fixture'})
            options = {'action':'ticket_endpoint', 'hints':hints, 'keyId':key_id}
            self.assertEqual(agent.safe_code_api({'action':'gateway_certificate'}), {'pin':pin})
            with self.assertRaisesRegex(RuntimeError,'远程网关'):
                agent.safe_code_api({'action':'gateway_certificate','gateway_target':'a'*32})
            self.assertEqual(agent.safe_code_api(options), {'origin':origin, 'pin':pin})
            check = {'action':'key_host_reuse', 'keyId':key_id, 'pin':pin}
            self.assertEqual(agent.safe_code_api(check), {'allowed':True})
            self.assertEqual(agent.safe_code_api({**check,'pin':'f'*64}), {'allowed':False})
            (state/'device-required').mkdir()
            required = state/'device-required'/key_id
            required.touch()
            self.assertEqual(agent.safe_code_api(check), {'allowed':False})
            required.unlink()
            bind = '127.0.0.1'
            self.assertEqual(agent.safe_code_api(check), {'allowed':False})
            bind = '0.0.0.0'
            (state/'keys'/key_id).unlink()
            self.assertEqual(agent.safe_code_api(check), {'allowed':False})
            with self.assertRaises(subprocess.CalledProcessError):
                agent.safe_code_api(options)
        self.assertFalse((state/'public-origin').exists())

    def test_gateway_chooses_and_saves_next_port_when_default_is_occupied(self):
        current = {'bind': '0.0.0.0', 'port':45143}
        (self.root/'config.json').write_text(json.dumps(current))
        busy = OSError(errno.EADDRINUSE, 'occupied')
        chosen = SimpleNamespace(server_port=45144)
        with patch.object(server, 'PublicServer', side_effect=[busy, chosen]) as listen:
            self.assertIs(server.open_public_server(self.root, current), chosen)
            self.assertEqual([call.args[1]['port'] for call in listen.call_args_list], [45143, 45144])
        saved = json.loads((self.root/'config.json').read_text())
        self.assertEqual(saved, {'bind':'0.0.0.0', 'port':45144, 'autoPort':45144})
        (self.root/'public-origin').write_text('https://forward.example')
        with patch.object(server, 'PublicServer', side_effect=busy) as listen:
            with self.assertRaises(OSError):
                server.open_public_server(self.root, saved)
            listen.assert_called_once()

    def test_plan_refresh_preserves_claude_and_isolates_codex_cache(self):
        gateway = server.PublicServer.__new__(server.PublicServer)
        gateway.config = {'cloudcli': {'desktopQuestions': True}}
        gateway.codex_usage_lock = threading.Lock()
        gateway.codex_subscription_path = self.root/'codex-sample'
        gateway.last_codex_check = float('-inf')
        gateway.codex_subscription = {}
        gateway.subscription = {'state': 'unavailable', 'windows': {}}
        gateway.refresh_subscription = Mock(return_value=gateway.subscription)
        sample = {'state': 'available', 'source': 'cloudcli_plugin', 'sampled_at': 10,
                  'windows': {'seven_day': {'used': 22, 'resets_at': 200}}}
        gateway.read_codex_subscription = Mock(side_effect=[sample, PluginUsageUnavailable('busy','稍后重试',True)])
        with patch.object(server, 'codex_account_models', return_value={'gpt-example': []}):
            value = gateway.refresh_plan_limits()
            self.assertEqual(value, {**gateway.subscription, 'codex': sample})
            self.assertEqual(gateway.refresh_plan_limits(minimum_interval=60), value)
            self.assertEqual(gateway.refresh_plan_limits()['codex']['state'], 'stale')
            self.assertEqual(json.loads(gateway.codex_subscription_path.read_text()), sample)
            self.assertEqual(gateway.subscription['windows'], {})

    def test_codex_plan_is_independent_and_does_not_require_five_hours(self):
        from claude_usage import codex_subscription
        registry = {'plugins': [{'name': 'codex-usage', 'enabled': True}]}
        week = {'windowDurationMins': 10080, 'usedPercent': 22, 'resetsAt': '2099-12-19T04:00:52.000Z'}
        short = dict(week, windowDurationMins=300, usedPercent=0.5)
        bad = dict(week, usedPercent=True)
        for rows in ([week], [week, short], [short, bad]):
            read = Mock(side_effect=[registry, {'limits': [
                {'id': 'unrelated', 'windows': [short]}, {'id': 'codex', 'windows': rows, 'credits': 'private'}]}])
            limits = codex_subscription(read)
            self.assertEqual(set(limits['windows']), {('five_hour' if r is short else 'seven_day') for r in rows if r is not bad})
            self.assertNotIn('private', str(limits))
            self.assertEqual(read.call_args.args, ('GET', '/api/plugins/codex-usage/rpc/rate-limits'))
        for invalid in ([], [bad], [dict(week, resetsAt='2020-01-01T00:00:00Z')], [dict(short, usedPercent=101)]):
            with self.assertRaises(PluginUsageUnavailable):
                codex_subscription(Mock(side_effect=[registry, {'limits': [{'id': 'codex', 'windows': invalid}]}]))

    def test_usage_plugin_maps_the_two_account_windows_and_keeps_measurement_time(self):
        sampled = int(time.time())
        registry = {'plugins': [{'name': 'claude-usage', 'enabled': True}]}
        read = Mock(side_effect=[registry, {
            'fetchedAt': sampled * 1000 + 500, 'stale': True, 'error': 'untrusted upstream message',
            'limits': [
                {'kind': 'session', 'percent': 36, 'resetsAt': '2030-01-01T18:40:00+08:00'},
                {'kind': 'weekly_all', 'percent': 10.5, 'resetsAt': '2030-01-01T10:40:00Z'},
                {'kind': 'weekly_scoped', 'percent': 71}, {'kind': {}, 'percent': 12},
            ],
        }])
        with patch.dict(os.environ, {}, clear=True):
            value = plugin_subscription(read)
        self.assertEqual(value['state'], 'stale')
        self.assertEqual(value['sampled_at'], sampled)
        self.assertEqual(value['windows'], {
            'five_hour': {'used': 36, 'resets_at': 1893494400},
            'seven_day': {'used': 10.5, 'resets_at': 1893494400},
        })
        self.assertNotIn('upstream', value['reason'])
        self.assertEqual(read.call_args_list, [
            call('GET', '/api/plugins', timeout=4),
            call('GET', '/api/plugins/claude-usage/rpc/live', timeout=12, response_limit=65536),
        ])

    def test_usage_plugin_missing_or_disabled_never_calls_plugin_backend(self):
        for plugins, code, wording in (
            ([], 'claude_usage_plugin_missing', '安装'),
            ([{'name':'claude-usage','enabled':False}], 'claude_usage_plugin_disabled', '启用'),
        ):
            with self.subTest(code=code), patch.dict(os.environ, {}, clear=True):
                read = Mock(return_value={'plugins': plugins})
                with self.assertRaises(PluginUsageUnavailable) as caught:
                    plugin_subscription(read)
                self.assertEqual(caught.exception.code, code)
                self.assertIn(wording + ' Claude Usage 插件', str(caught.exception))
                read.assert_called_once_with('GET', '/api/plugins', timeout=4)

    def test_usage_plugin_distinguishes_claude_login_from_cloudcli_web_authorization(self):
        error = CloudCliWebAuthorizationError('untrusted upstream authorization error')
        registry = {'plugins': [{'name': 'claude-usage', 'enabled': True}]}
        for replies, code, wording in (
            ([error], 'claude_usage_web_authorization', '授权 CloudCLI 网页账户'),
            ([registry, error], 'claude_usage_claude_authorization', 'Claude Code 中重新登录'),
        ):
            with self.subTest(code=code), patch.dict(os.environ, {}, clear=True):
                with self.assertRaises(PluginUsageUnavailable) as caught:
                    plugin_subscription(Mock(side_effect=replies))
                self.assertEqual(caught.exception.code, code)
                self.assertIn(wording, str(caught.exception))

    def test_install_checks_cloudcli_and_upgrades_existing_service_without_enabling_public(self):
        app = self.root/'desktop-api'
        unit = self.root/'safe-code-desktop-api.service'
        cloud_unit = self.root/'safe-code-cloudcli.service'
        entry = SimpleNamespace(pw_uid=1000, pw_gid=1000, pw_name='fixture', pw_dir=str(self.root))
        files = {name: base64.b64encode(b'fixture').decode() for name in agent.API_FILES}
        versioned = b'GATEWAY_REVISION = 91\n'
        files['server.py'] = base64.b64encode(versioned).decode()
        cloud_config = self.root/'.config/safe-code/cloudcli-gateway.json'
        cloud_config.parent.mkdir(parents=True)
        cloud_config.touch()
        start_fails = True
        expected_bind = '127.0.0.1'

        def run(args, check=True, **kwargs):
            if args[0] == 'systemctl':
                if args[1] == 'is-active':
                    return SimpleNamespace(returncode=0)
                if 'Environment' in args:
                    return SimpleNamespace(stdout='SERVER_PORT=3456\n')
                return SimpleNamespace(stdout='fixture\n' if 'User' in args else 'not-found\n')
            if '--check-cloudcli' in args:
                return SimpleNamespace(returncode=0,stdout=json.dumps({'needsSetup':False}))
            if '--prepare-public-gateway' in args:
                if cloud_unit.is_file():
                    self.assertEqual(json.loads(kwargs['stdin'])['port'],3456)
                preflight = {'bind':expected_bind} if cloud_config.exists() else {'cloudcliKeyRequired':True}
                return SimpleNamespace(stdout=json.dumps(preflight))
            if args[0] == '/bin/bash':
                self.assertEqual(args[2:], ['fixture', expected_bind, '45143'])
                self.assertEqual(kwargs['env']['SAFECODE_INITIAL_API_INSTALL'], '1')
                self.assertEqual({file.name for file in Path(args[1]).parent.iterdir()}, agent.API_FILES)
                app.mkdir()
                (app/'server.py').write_bytes(versioned)
                unit.touch()
                if start_fails:
                    raise RuntimeError('simulated service start failure')
                return SimpleNamespace(stdout='')
            return SimpleNamespace(stdout='true\n', returncode=0)

        with (patch.object(agent, 'STATE', self.root),
              patch.object(agent, 'API_DIRECTORY', app),
              patch.object(agent, 'API_UNIT', unit),
              patch.object(agent, 'CLOUD_UNIT', cloud_unit),
              patch.object(agent, 'NODE_ROOT', self.root/'node'),
              patch.object(agent, 'CODEX_BRIDGE_SOURCE_HASH', hashlib.sha256(b'fixture').hexdigest()),
              patch.object(agent, 'account', return_value={'username': 'fixture'}),
              patch.object(agent.pwd, 'getpwnam', return_value=entry),
              patch.object(agent, 'secure_root_directory'),
              patch.object(agent, 'managed_service') as managed,
              patch.object(agent, 'ensure_cloud_usage_plugins') as install_usage,
              patch.object(agent, 'protect_gateway_programs'),
              patch.object(agent.os, 'access', return_value=True),
              patch.object(agent.os, 'chown'),
              patch.object(agent.shutil, 'which', return_value='/usr/bin/node'),
              patch.object(agent, 'run', side_effect=run) as runner,
              patch.object(agent, 'safe_code_api_admin', return_value={'enabled': False, 'backend':'cloudcli','gatewayRevision':91})):
            self.assertEqual(agent.safe_code_api({'action':'public_status'}), {'installed':False,'enabled':False,'cloudcliConfigured':True})
            with self.assertRaisesRegex(ValueError, '确认安装'):
                agent.safe_code_api({'action':'install','files':files})
            runner.assert_not_called()
            install = {'action':'install','accepted':True,'files':files}
            with self.assertRaisesRegex(RuntimeError, 'simulated service start failure'):
                agent.safe_code_api(install)
            self.assertFalse(app.exists())
            self.assertFalse(unit.exists())
            self.assertTrue(cloud_config.is_file())
            self.assertTrue(any(call.args[0][1:3]==['disable','--now'] for call in runner.call_args_list))
            start_fails = False
            cloud_config.unlink()
            self.assertEqual(agent.safe_code_api(install), {'cloudcliKeyRequired':True})
            self.assertFalse(app.exists())
            cloud_config.touch()
            self.assertEqual(agent.safe_code_api(install), {'enabled':False, 'backend':'cloudcli','gatewayRevision':91})
            install_usage.assert_called_once_with()
            install_usage.reset_mock()
            (self.root/'legacy-key-data').write_text('fixture')
            stock = agent.cloudcli_service_definition(entry.pw_name, entry.pw_dir)
            self.assertNotIn('MemoryMax=', stock)
            cloud_unit.write_text(stock.replace('\n[Install]\n', '\nMemoryMax=1G\n[Install]\n'))
            runner.reset_mock()
            self.assertEqual(agent.safe_code_api(install), {'enabled':False, 'backend':'cloudcli','gatewayRevision':91})
            install_usage.assert_called_once_with()
            self.assertEqual(cloud_unit.read_text(), stock)
            managed.assert_called_once()
            runner.assert_any_call(['systemctl','daemon-reload'], timeout=120)
            self.assertFalse(any(c.args[0] == ['systemctl','restart',cloud_unit.name] for c in runner.call_args_list))
            self.assertEqual((self.root/'legacy-key-data').read_text(), 'fixture')
            self.assertEqual((app/'server.py').read_bytes(), versioned)
            self.assertTrue(unit.is_file())

    def test_cloudcli_memory_migration_preserves_custom_limits_and_rolls_back_on_reload_failure(self):
        with (patch.object(agent, 'CLOUD_UNIT', self.root/'safe-code-cloudcli.service'),
              patch.object(agent, 'managed_service'), patch.object(agent, 'run') as runner):
            unit = agent.CLOUD_UNIT
            entry = SimpleNamespace(pw_name='fixture', pw_dir='/home/fixture')
            stock = agent.cloudcli_service_definition(entry.pw_name, entry.pw_dir)
            public = stock.replace('Environment=HOST=127.0.0.1\n', 'Environment=HOST=0.0.0.0\n')
            legacy = public.replace('\n[Install]\n', '\nMemoryMax=1G\n[Install]\n')
            custom = legacy.replace('MemoryMax=1G', 'MemoryMax=2G')
            override = unit.with_name(unit.name+'.d')/'50-admin-memory.conf'
            override.parent.mkdir()
            override.write_text('[Service]\nMemoryMax=2G\n')
            unit.write_text(custom)
            agent.migrate_default_cloudcli_memory_limit(entry)
            self.assertEqual(unit.read_text(), custom)
            runner.assert_not_called()

            unit.write_text(legacy)
            runner.side_effect = [RuntimeError('reload failed'), SimpleNamespace(returncode=0)]
            agent.migrate_default_cloudcli_memory_limit(entry)
            self.assertEqual(unit.read_text(), legacy)
            self.assertEqual(runner.call_args_list, [call(['systemctl','daemon-reload'], timeout=120),
                                                    call(['systemctl','daemon-reload'], check=False, timeout=120)])

            runner.side_effect = None
            runner.reset_mock()
            agent.migrate_default_cloudcli_memory_limit(entry)
            self.assertEqual(unit.read_text(), public)
            self.assertEqual(override.read_text(), '[Service]\nMemoryMax=2G\n')
            agent.migrate_default_cloudcli_memory_limit(entry)
            runner.assert_called_once_with(['systemctl','daemon-reload'], timeout=120)

    def test_repair_uses_ssh_agent_instead_of_gateway_admin_socket(self):
        app = self.root/'desktop-api'
        app.mkdir()
        script = app/'server.py'
        script.touch()
        entry = SimpleNamespace(pw_uid=1000, pw_name='fixture', pw_dir=str(self.root))
        files = {name: base64.b64encode(b'x' * 8192).decode() for name in agent.API_FILES}
        work_python = ['runuser', '-u', entry.pw_name, '--', 'env', '-i', 'HOME='+entry.pw_dir,
                       'PATH=/usr/bin:/bin', 'LANG=C.UTF-8', '/usr/bin/python3']
        command = [*work_python, '-B', str(script), '--state', str(self.root/agent.API_STATE)]
        with (patch.object(agent, 'API_DIRECTORY', app),
              patch.object(agent, 'account', return_value={'username': entry.pw_name}),
              patch.object(agent.pwd, 'getpwnam', return_value=entry),
              patch.object(agent, 'repair_safe_code_api', return_value={'enabled': True}) as repair,
              patch.object(agent, 'read_cloudcli_login', return_value={'state': 'unavailable'}) as login,
              patch.object(agent, 'safe_code_api_admin') as admin):
            options = {'action': 'repair', 'accepted': True, 'files': files, 'reinstallCloudCLI': True}
            self.assertEqual(agent.safe_code_api(options), {'enabled': True})
            repair.assert_called_once_with(entry, command, options, work_python)

            script.unlink()
            repair.reset_mock()
            options = {**options, 'reinstallCloudCLI': False}
            self.assertEqual(agent.safe_code_api(options), {'enabled': True})
            repair.assert_called_once_with(entry, command, options, work_python)
            lookup = {'action': 'cloudcli_login'}
            self.assertEqual(agent.safe_code_api(lookup), {'state': 'unavailable'})
            login.assert_called_once_with(work_python)
            with self.assertRaisesRegex(RuntimeError, '不支持此远程网关操作'):
                agent.safe_code_api({**lookup, 'gateway_target': 'fixture'})
            login.assert_called_once_with(work_python)
            admin.assert_not_called()

    def test_cleanup_removes_only_managed_state_and_is_repeatable(self):
        folder = self.root.resolve()
        app = folder/'opt/desktop-api'
        cloud = app.with_name('cloudcli')
        unit_dir = folder/'units'
        unit_dir.mkdir()
        api = unit_dir/agent.API_UNIT.name
        cloud_unit = unit_dir/agent.CLOUD_UNIT.name
        frp = unit_dir/'safe-code-desktop-frps.service'
        auth = unit_dir/'safe-code-desktop-device-auth.service'
        device = app.with_name('desktop-device')
        manifest = device/'managed.json'
        home = folder/'home'
        state = home/agent.API_STATE
        database = home/'.local/state/safe-code-cloud/auth.db'
        config = home/'.config/safe-code/cloudcli-gateway-onboarding.json'
        project = home/'work/project.txt'
        history = home/'.claude/projects/native.jsonl'
        independent = home/'.cloudcli/auth.db'
        for path in (state/'key.pem', database, database.with_name('auth.db-wal'), config, project,
                     history, independent, home/'.ssh/safe-code-devices/demo/identity', app/'server.py',
                     cloud/'package.json', api, cloud_unit, frp, auth, manifest):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('fixture')
        manifest.write_text(json.dumps({'user':'fixture', 'state':str(state),
                                        'units':{frp.name:frp.read_text(),auth.name:auth.read_text()}}))
        running = {unit.name for unit in (api, cloud_unit, frp, auth)}
        transitions = []
        protected = True
        uid = os.stat(app).st_uid
        actual_stat = Path.stat

        def stat(path, *args, **kwargs):
            info = actual_stat(path, *args, **kwargs)
            if path in (app, cloud, device, frp, auth, manifest) and uid:
                return SimpleNamespace(st_uid=0, st_mode=info.st_mode)
            return info

        def run(args, **kwargs):
            transitions.append(args)
            if args[1:3] == ['disable','--now']:
                running.remove(args[-1])
            if 'ExecStartPre' in args and protected:
                return SimpleNamespace(stdout='/srv/startup-validation')
            if 'Environment' in args:
                return SimpleNamespace(stdout=f'HOME={home} DATABASE_PATH={database}')
            unit = unit_dir/args[-1]
            if 'FragmentPath' in args:
                return SimpleNamespace(stdout=str(unit))
            return SimpleNamespace(stdout='loaded' if 'LoadState' in args and unit.exists() else
                                   'not-found' if 'LoadState' in args else '')

        def user_files(operation, relative, **parameters):
            self.assertEqual(operation, 'gateway_cleanup')
            self.assertFalse(running)
            completed = subprocess.run([sys.executable, '-I', '-c', agent.USER_FILES],
                input=json.dumps({'operation':operation,'relative':relative,**parameters}), text=True,
                capture_output=True, env={**os.environ,'HOME':str(home)})
            self.assertEqual(completed.returncode, 0, completed.stderr)

        entry = SimpleNamespace(pw_name='fixture',pw_dir=str(home),pw_uid=1000)
        confirmed = {'action':'cleanup','accepted':True,'confirmation':'delete_gateway_and_cloudcli'}
        with (patch.object(Path, 'stat', stat),
              patch.object(agent, 'STATE', folder),
              patch.object(agent, 'API_DIRECTORY', app), patch.object(agent, 'API_UNIT', api),
              patch.object(agent, 'CLOUD_UNIT', cloud_unit), patch.object(agent, 'cleanup_paths'),
              patch.object(agent, 'account', return_value={'username':'fixture'}),
              patch.object(agent.pwd, 'getpwnam', return_value=entry),
              patch.object(agent, 'secure_root_directory'),
              patch.object(agent, 'managed_service'), patch.object(agent, 'run', side_effect=run),
              patch.object(agent, 'active', side_effect=lambda unit:unit in running),
              patch.object(agent, 'user_files', side_effect=user_files),
              patch.object(agent, 'safe_code_api_admin', return_value={'busy':True}) as admin):
            with self.assertRaisesRegex(ValueError, '再次确认'):
                agent.safe_code_api({'action':'cleanup','accepted':True})
            with self.assertRaisesRegex(RuntimeError, '不支持此远程网关操作'):
                agent.safe_code_api({**confirmed,'gateway_target':'elsewhere'})
            with self.assertRaisesRegex(RuntimeError, '自定义启动钩子'):
                agent.remove_managed_gateway_and_cloudcli(entry, [])
            self.assertTrue(database.is_file())
            protected = False
            with self.assertRaisesRegex(RuntimeError, '排队'):
                agent.remove_managed_gateway_and_cloudcli(entry, [])
            self.assertTrue(database.is_file())
            admin.return_value={'busy':False}
            for _ in range(2):
                self.assertTrue(agent.safe_code_api(confirmed)['cloudcliUninstalled'])
        self.assertFalse(state.exists())
        self.assertFalse(database.parent.exists())
        self.assertFalse(config.exists())
        self.assertFalse((home/'.ssh/safe-code-devices').exists())
        self.assertFalse(any(path.exists() for path in (api, cloud_unit, frp, auth, app, cloud, device)))
        self.assertEqual([path.read_text() for path in (project, history, independent)], ['fixture']*3)
        self.assertEqual([args[-1] for args in transitions if args[1:3]==['disable','--now']],
                         [api.name, frp.name, auth.name, cloud_unit.name])

    def test_cloudcli_login_only_returns_verified_credentials_through_the_foreground_agent(self):
        account = {'username': 'fixture-web', 'password': 'fixture password'}
        requests = []
        status = {"needsSetup": True}

        class LoginHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200 if self.path == '/api/auth/status' else 404)
                self.end_headers()
                self.wfile.write(json.dumps(status).encode())

            def do_POST(self):
                supplied = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                requests.append((self.path, supplied))
                accepted = self.path == '/api/auth/login' and supplied == account
                self.send_response(200 if accepted else 401)
                self.end_headers()
                self.wfile.write(b'{"token":"fixture.payload.signature"}' if accepted else b'{}')

        with http.server.HTTPServer(('127.0.0.1', 0), LoginHandler) as cloudcli:
            thread = threading.Thread(target=cloudcli.serve_forever, daemon=True)
            thread.start()
            try:
                port = cloudcli.server_port
                path = self.root/'.config/safe-code/cloudcli-gateway.json'
                path.parent.mkdir(parents=True)
                config = {'apiKey': 'fixture-key-01234567', 'port': port, 'projectPath': str(self.root),
                          'models': ['claude-haiku-4-5'], 'desktopQuestions': account}

                def save_config(questions, mode=0o600):
                    path.write_text(json.dumps({**config, 'desktopQuestions': questions}))
                    path.chmod(mode)

                with (patch.dict(os.environ, {'HOME': str(self.root)}),
                      patch.object(agent, 'API_DIRECTORY', ROOT/'src/SafeCode.Core/Remote')):
                    save_config(account)
                    self.assertEqual(agent.read_cloudcli_login([sys.executable], port),
                                     {'state': 'verified', **account})
                    self.assertEqual(agent.read_cloudcli_login([sys.executable]), {'state': 'verified', **account})
                    self.assertEqual(requests, [('/api/auth/login', account)] * 2)
                    save_config({**account, 'password': 'old fixture password'})
                    self.assertEqual(agent.read_cloudcli_login([sys.executable], port), {'state': 'unverified'})
                    save_config({'tokenFile': '/run/cloudcli/fixture-token'})
                    self.assertEqual(agent.read_cloudcli_login([sys.executable]), {'state': 'needs_setup'})
                    status['needsSetup'] = False
                    self.assertEqual(agent.read_cloudcli_login([sys.executable], port), {'state': 'account_exists'})
                    path.unlink()
                    self.assertEqual(agent.read_cloudcli_login([sys.executable], port), {'state': 'account_exists'})
                    with patch.object(agent, 'API_DIRECTORY', self.root/'gateway-not-installed'):
                        self.assertEqual(agent.read_cloudcli_login([sys.executable], port), {'state': 'account_exists'})
                        status['needsSetup'] = 'invalid'
                        self.assertEqual(agent.read_cloudcli_login([sys.executable], port), {'state': 'unavailable'})
                    save_config(account, mode=0o644)
                    self.assertEqual(agent.read_cloudcli_login([sys.executable], port), {'state': 'unavailable'})
                    save_config(account)
                    self.assertEqual(agent.read_cloudcli_login([sys.executable], (port % 65535) + 1),
                                     {'state': 'unavailable'})
                    with patch.object(agent, 'JOB_DIR', self.root):
                        with self.assertRaises(ValueError):
                            agent.read_cloudcli_login([sys.executable], port)
                    self.assertEqual(len(requests), 3)
            finally:
                cloudcli.shutdown()
                thread.join()

    def test_gateway_provisions_verified_node_without_cloudcli(self):
        node_root = self.root/'node'
        filename = 'node-v22.1.0-linux-x64.tar.gz'
        executable = b'#!/bin/sh\necho true\n'
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode='w:gz') as bundle:
            entry = tarfile.TarInfo('node-v22.1.0-linux-x64/bin/node')
            entry.mode = 0o755
            entry.size = len(executable)
            bundle.addfile(entry, io.BytesIO(executable))
        artifact = archive.getvalue()
        verified = True
        downloads = []

        def run(args, **kwargs):
            if args[0] != 'curl':
                return subprocess.run(args, text=True, capture_output=True, **kwargs)
            if str(args[-1]).endswith('index.json'):
                return SimpleNamespace(stdout=json.dumps([{'version':'v22.1.0','lts':'fixture'}]))
            if str(args[-1]).endswith('SHASUMS256.txt'):
                digest = hashlib.sha256(artifact).hexdigest() if verified else '0'*64
                return SimpleNamespace(stdout=digest+'  '+filename+'\n')
            self.assertTrue(args[-3].endswith(filename))
            Path(args[-1]).write_bytes(artifact)
            downloads.append(args[-3])
            return SimpleNamespace(stdout='')

        with (patch.object(agent, 'STATE', self.root),
              patch.object(agent, 'NODE_ROOT', node_root),
              patch.object(agent.os, 'uname', return_value=SimpleNamespace(machine='x86_64')),
              patch.object(agent.shutil, 'which', side_effect=lambda cmd:'/usr/bin/curl' if cmd=='curl' else None),
              patch.object(agent, 'run', side_effect=run)):
            verified = False
            with self.assertRaisesRegex(RuntimeError, '校验失败'):
                agent.gateway_node()
            self.assertFalse(node_root.exists())
            verified = True
            self.assertEqual(agent.gateway_node(), node_root/'bin/node')
            self.assertEqual(agent.gateway_node(), node_root/'bin/node')
            self.assertEqual(len(downloads), 2)

    def test_failed_gateway_turn_without_final_usage_releases_partial_accounting(self):
        manager = server.PublicManager(self.root, {'instance': 'fixture'}, require_cloudcli=False)
        manager.conversations.append(SimpleNamespace(turn_id='failed-turn', pending={'tool': True}))
        manager.accounting.before = {}
        manager.count_usage({'id': 'completed-piece', 'usage': {'input_tokens': 10}}, 'failed-turn')
        self.assertEqual(manager.take_usage()['input_tokens'], 10)
        self.assertIn('failed-turn', manager.turn_messages)

        manager.accounting.before = {}
        manager.count_usage({'id': 'completed-piece', 'usage': {'input_tokens': 12}}, 'failed-turn')
        manager.record_result('failed-turn', {})
        manager.conversations.clear()
        self.assertEqual(manager.take_usage()['input_tokens'], 2)
        self.assertFalse(manager.usage)
        self.assertFalse(manager.turn_messages)
        self.assertFalse(manager.completed_usage)

        disconnected = SimpleNamespace(turn_id='disconnected-turn', pending={'tool': True})
        manager.conversations.append(disconnected)
        manager.accounting.before = {}
        manager.count_usage({'id': 'known-piece', 'usage': {'input_tokens': 3}}, 'disconnected-turn')
        self.assertEqual(manager.take_usage()['input_tokens'], 3)
        manager.accounting.before = {}
        disconnected.pending.clear()
        manager.finish_conversation_request(disconnected)
        self.assertEqual(manager.accounting.finished['input_tokens'], 0)
        self.assertFalse(manager.turn_messages)
        self.assertFalse(manager.usage)

    def test_concurrent_accounting_preserves_other_turn_usage(self):
        manager = server.PublicManager(self.root, {'instance': 'fixture'}, require_cloudcli=False)
        worker_has_usage = threading.Event()
        finish_worker = threading.Event()
        totals = []

        def count_other_turn():
            manager.accounting.before = {}
            manager.count_usage({'id': 'second-message', 'usage': {'input_tokens': 11}}, 'second-turn')
            manager.record_result('second-turn', {'input_tokens': 11})
            worker_has_usage.set()
            finish_worker.wait(3)
            totals.append(manager.take_usage()['input_tokens'])

        worker = threading.Thread(target=count_other_turn)
        worker.start()
        try:
            self.assertTrue(worker_has_usage.wait(1))
            manager.accounting.before = {}
            manager.count_usage({'id': 'first-message', 'usage': {'input_tokens': 7}}, 'first-turn')
            self.assertEqual(manager.take_usage()['input_tokens'], 7)
        finally:
            finish_worker.set()
            worker.join(3)
        self.assertEqual(totals, [11])

    @patch.object(server, 'device_service_problem', return_value=None)
    @patch.object(server, 'load_cloudcli_config', return_value={'fixture': True})
    def test_online_grant_after_the_first_active_key(self, _config, _device_service):
        openssl = ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=fixture']
        subprocess.run([*openssl, '-keyout', self.root/'key.pem', '-out', self.root/'cert.pem'], check=True, capture_output=True)
        for digest in self.digests[:2]:
            self.registry.revoke(digest)
        with server.PublicServer(self.root, {'bind':'127.0.0.1','port':0,'deviceFrpPort':45300,'publicOrigin':'https://fixture.example'}) as public:
            public.manage({'action':'enable_public','accepted':True})
            self.assertFalse(public.manage({'action':'list'})['activation_required'])

            self.premium.side_effect = directory.DirectoryError(503, '在线验证暂不可用。')
            def free_issue():
                try:
                    return public.manage({'action':'issue'})['id']
                except directory.DirectoryError:
                    return None

            with ThreadPoolExecutor(2) as pool:
                issued = [key for key in pool.map(lambda _: free_issue(), range(2)) if key]
            self.assertEqual(len(issued), 1)
            self.assertEqual(self.premium.call_count, 1)
            self.assertIn('高级功能', public.manage({'action':'list'})['extra_key_notice'])
            self.assertFalse(public.manage({'action':'list'})['activation_required'])
            with self.assertRaisesRegex(ValueError, '在线验证'):
                public.manage({'action':'issue','activation_code':'Fixture-activation'})
            destination = self.root/'unissued.key'
            with self.assertRaisesRegex(ValueError, '在线验证'):
                server.issue(self.root, 'https://fixture.example', destination)
            self.assertFalse(destination.exists())
            self.premium.side_effect = None
            second = public.manage({'action':'issue'})['id']
            with self.registry.connect() as db:
                self.assertEqual([r[0] for r in db.execute('SELECT feature FROM premium_receipts')], ['extra_api_key'])
            self.assertEqual({row['id'] for row in self.registry.list() if row['enabled']}, {issued[0], second})
            public.manage({'action':'revoke','id':second})
            public.manage({'action':'revoke','id':issued[0]})
            self.assertIsNone(public.manage({'action':'list'})['extra_key_notice'])
            self.premium.reset_mock()
            self.assertIsNotNone(free_issue())
            self.premium.assert_not_called()

    def test_session_conflict_log_uses_only_a_fixed_reason_and_the_returned_request_id(self):
        handler = object.__new__(server.PublicHandler)
        handler.path = '/v1/messages'
        handler.digest = self.digests[0]
        handler.device_failure = None
        handler.headers = {'X-SafeCode-Diagnostics': '1'}
        cases = (
            ('session_route', 'session_unmatched', 'session_unmatched'),
            ('session_route', 'question_closing', 'question_closing'),
            ('session_route', 'previous_unconfirmed', 'previous_unconfirmed'),
            ('session_route', 'source_session_running', 'source_session_running'),
            ('session_route', 'source_state_unknown', 'source_state_unknown'),
            ('session_route', 'side_reply_pending', 'side_reply_pending'),
            ('session_route', 'private content', 'session_conflict'),
            ('gateway_validation', 'permission_mode_missing', 'permission_mode_missing'),
            ('gateway_validation', 'permission_mode_mismatch', 'permission_mode_mismatch'),
            ('gateway_validation', 'private content', 'validation_conflict'),
            ('gateway_queue', 'permission_mode_in_flight', 'permission_mode_in_flight'),
            ('gateway_queue', 'permission_mode_mismatch', 'permission_mode_mismatch'),
        )
        for stage, reason, expected in cases:
            handler.route_conflict = reason
            with handler.request_diagnostic('cloudcli'):
                server.diagnostic(stage=stage)
                with self.assertLogs(server.__name__, level='WARNING') as logs:
                    report = handler.diagnostic_result(409, 'invalid_request_error')
            self.assertEqual([r.getMessage() for r in logs.records], [
                f"SafeCode Desktop 409 request={report['id']} endpoint=messages "
                f"stage={stage} reason={expected} elapsed_ms={report['gatewayMs']}"])
            self.assertNotIn('route_reason', report)
        with self.assertNoLogs(server.__name__, level='WARNING'):
            handler.route_conflict = 'private content'
            for stage in ('device_check', 'gateway_queue'):
                with handler.request_diagnostic('cloudcli'):
                    server.diagnostic(stage=stage)
                    handler.diagnostic_result(409, 'invalid_request_error')
            handler.headers.clear()
            with handler.request_diagnostic('cloudcli'):
                server.diagnostic(stage='gateway_validation')
                self.assertIsNone(handler.diagnostic_result(409, 'invalid_request_error'))

    def test_device_error_preserves_codes_for_current_and_legacy_desktops(self):
        handler = object.__new__(server.PublicHandler)
        handler.headers = {'X-SafeCode-Client': 'safecode-desktop'}
        handler.reply = lambda status, body: (status, body['error'])
        cases = [(403, 'device_not_allowed', '此 Key 无法使用设备控制。', 'Device control is unavailable for this Key'),
                 (404, 'unknown_endpoint', '找不到请求的接口。', 'Unknown endpoint')]
        for status, code, chinese, old in cases:
            for language, explanation in [('', old), ('zh-CN', chinese)]:
                handler.headers['Accept-Language'] = language
                actual, error = handler.device_error(status, chinese, code)
                self.assertEqual((actual, error['code'], error['message']), (status, code, explanation))

    def test_streamed_503_logs_the_diagnostic_sent_in_the_error_event(self):
        handler = object.__new__(server.PublicHandler)
        handler.headers = {'X-SafeCode-Diagnostics': '1'}
        handler.path = '/v1/messages'
        handler.digest = self.digests[0]
        handler.device_failure = None
        handler.sse_started = True
        handler.wfile = io.BytesIO()
        with handler.request_diagnostic('cloudcli'):
            server.diagnostic(stage='cloudcli_response')
            with self.assertLogs(server.__name__, level='WARNING') as logs:
                handler.message_error(object(), 503, 'api_error', 'private error detail')
        event = handler.wfile.getvalue().decode().splitlines()
        self.assertEqual(event[0], 'event: error')
        payload = json.loads(event[1].removeprefix('data: '))
        self.assertNotIn('code', payload['error'])
        self.assertIn('网关未能完成请求（HTTP 503）', payload['error']['message'])
        self.assertNotIn('private error detail', payload['error']['message'])
        report = payload['safeCodeDiagnostic']
        self.assertEqual(report['gatewayStatus'], 503)
        self.assertEqual([r.getMessage() for r in logs.records], [
            f"SafeCode Desktop 503 request={report['id']} endpoint=messages "
            f"stage=cloudcli_response reason=api_error elapsed_ms={report['gatewayMs']}"])

    def test_device_lease_expired_at_admission_reports_offline_without_dispatch(self):
        for queued_stream in (False, True):
            with self.subTest(queued_stream=queued_stream):
                handler = object.__new__(server.PublicHandler)
                handler.path = '/v1/messages'
                handler.headers = {'X-SafeCode-Diagnostics':'1', 'X-SafeCode-Device-Proof':'fixture'}
                handler.digest, handler.platform = self.digests[0], 'macos'
                handler.device = {'id':'fixture-device'}
                handler.device_failure = None
                handler.sse_started = queued_stream
                handler.wfile = io.BytesIO()
                handler.reply = Mock()
                account = Mock(return_value=None)
                handler.server = SimpleNamespace(
                    account=account, registry=self.registry,
                    queue=SimpleNamespace(slot=lambda *args, **kwargs: nullcontext()),
                    devices=SimpleNamespace(enrolled=Mock(return_value={'expires':time.time()-1})))
                stream = Mock() if queued_stream else None
                with handler.request_diagnostic('cloudcli'):
                    with self.assertRaises(GatewayError) as rejected:
                        handler.execute_message({'model':'claude-test'}, stream=stream)
                    with self.assertLogs(server.__name__, level='WARNING') as logs:
                        handler.message_error(stream, rejected.exception.status, 'api_error', str(rejected.exception))
                        report = handler.diagnostic_result(503, 'api_error') if not queued_stream else None
                self.assertEqual(rejected.exception.status, 503)
                self.assertIn('stage=device_check reason=device_offline', logs.output[0])
                account.assert_called_once_with(handler.digest, handler.platform, handler.device, create=False)
                if queued_stream:
                    handler.reply.assert_not_called()
                    event = handler.wfile.getvalue().decode().splitlines()
                    self.assertEqual(event[0], 'event: error')
                    payload = json.loads(event[1].removeprefix('data: '))
                    self.assertEqual(payload['safeCodeDiagnostic']['stage'], 'device_check')
                else:
                    status, payload = handler.reply.call_args.args
                    self.assertEqual((status, report['stage']), (503, 'device_check'))
                self.assertEqual(payload['error']['code'], 'device_offline')

    @patch.object(server, 'device_service_problem', return_value=None)
    @patch.object(server, 'load_cloudcli_config', return_value={'fixture': True})
    def test_local_admin_and_public_api_boundary(self, _config, _device_service):
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048',
                        '-nodes','-days','1','-subj','/CN=fixture','-keyout',self.root/'key.pem',
                        '-out',self.root/'cert.pem'],check=True,capture_output=True)
        with server.PublicServer(self.root,{'bind':'127.0.0.1','port':0,
                                           'deviceFrpPort':45300,'publicOrigin':'https://fixture.example'}) as public:
            fake=server.PublicManager(self.root,{'instance':'fixture'},require_cloudcli=False)
            fake.catalog=lambda: {'data':[{'id':'claude-test'}]}
            def model(data, **options):
                fake.count_usage({'id':'fixture','usage':{'input_tokens':7}}, 'turn')
                fake.record_result('turn',{'input_tokens':7,'output_tokens':2})
                return {'model':'claude-test','usage':{'input_tokens':7,'output_tokens':2}}
            fake.run=model
            public.account=lambda *args, **kwargs: fake
            with server.AdminServer(str(self.root/'admin.sock'),public.manage) as admin:
                for endpoint in (public,admin):
                    threading.Thread(target=endpoint.serve_forever,daemon=True).start()
                    self.addCleanup(endpoint.shutdown)

                desktop_headers = {'X-SafeCode-Client': 'safecode-desktop'}
                bindings = {}
                public.owner_hosts.home = self.root
                client = 'a'*20
                tunnel = self.root/'.ssh/safe-code-host'/client
                tunnel.mkdir(parents=True)
                (tunnel/'config').write_text(f'# Safe Code host bridge {client}\nHost fixture\n  HostName 127.0.0.1\n  Port 45300\n')
                (tunnel/'identity.pub').write_text('ssh-ed25519 fixture')

                def pair(token):
                    owner = hashlib.sha256(token.encode()).hexdigest()
                    binding = public.owner_hosts.bind(owner, client, 'Fixture device')
                    bindings[token] = {'X-SafeCode-Device':binding['deviceId'], 'X-SafeCode-Device-Proof':binding['deviceProof']}

                def admin_request(action, **args):
                    return send_admin(self.root,json.dumps({'action':action,**args}).encode())

                def manage(action, **args):
                    if action == 'issue':
                        args.setdefault('activation_code', 'Fixture-activation')
                    return admin_request(action, **args)['value']

                def request(method, path, key=None, body=None, extra_headers=None, response_headers=None):
                    conn=http.client.HTTPSConnection('127.0.0.1',public.server_port,
                                                     context=ssl._create_unverified_context(),timeout=3)
                    try:
                        headers = {'Authorization': 'Bearer '+key} if key else {}
                        conn.request(method, path, body, {**headers, **(extra_headers or {})})
                        response=conn.getresponse()
                        if response_headers is not None:
                            response_headers.update(response.headers)
                        return response.status,response.read()
                    finally:
                        conn.close()

                self.assertEqual(manage('public_status'), {'enabled': False, 'backend':'cloudcli',
                                 'gatewayRevision':server.GATEWAY_REVISION, 'cloudcliWebAccountConfigured':False})
                for operation in ('list', 'settings', 'issue', 'enable_public'):
                    self.assertEqual(admin_request(operation), {'error': server.PUBLIC_DISABLED_MESSAGE})
                self.assertEqual(admin_request('enable_public', accepted='true'), {'error': server.PUBLIC_DISABLED_MESSAGE})
                earlier_ticket, legacy_id = server.make_key(self.root, 'https://fixture.example')
                legacy_key = decode_new_ticket(earlier_ticket)['key']
                self.registry.register(legacy_id)
                (self.root/'keys'/legacy_id).touch()
                self.assertEqual(request('GET','/v1/models?test=1',legacy_key)[0],403)
                self.assertEqual(request('POST','/v1/messages',legacy_key)[0],403)
                counter_path='/v1/messages/count_tokens'
                self.assertEqual(request('POST',counter_path,legacy_key)[0],403)
                with self.assertRaisesRegex(ValueError, '启用公网'):
                    server.issue(self.root, 'https://fixture.example', self.root/'unissued.key')
                self.assertFalse((self.root/'unissued.key').exists())
                self.assertEqual(manage('enable_public', accepted=True), {'enabled': True, 'backend':'cloudcli',
                                 'gatewayRevision':server.GATEWAY_REVISION, 'cloudcliWebAccountConfigured':False})
                runtime = manage('public_status', runtime=True)
                self.assertEqual((runtime['enabled'], runtime['active'], runtime['waiting']), (True, 0, 0))
                self.assertEqual(runtime['subscription'], {'state': 'unavailable', 'windows': {}})
                registry = {'plugins': [{'name': 'claude-usage', 'enabled': True}]}
                sample = {'fetchedAt': int(time.time()) * 1000, 'limits': [{'kind': 'session', 'percent': 23.5}]}
                web_request = Mock(side_effect=[registry, sample, registry, CloudCliError('fixture limit', 429), {'plugins': []}])
                backend = SimpleNamespace(web_request=web_request)
                with patch.dict(public.config['cloudcli'], {'desktopQuestions': {'fixture': True}}), \
                        patch.object(server, 'codex_account_models', return_value={}), \
                        patch.object(public, 'cloudcli_management_backend', return_value=backend), \
                        patch.dict(os.environ, {}, clear=True):
                    self.assertEqual(manage('list', details=True)['subscription'], runtime['subscription'])
                    web_request.assert_not_called()
                    refresh_headers = {**desktop_headers, 'X-SafeCode-Refresh-Subscription': '1'}
                    self.assertEqual(request('GET','/v1/key/balance',extra_headers=refresh_headers)[0],401)
                    web_request.assert_not_called()
                    status, response = request('GET','/v1/key/balance',legacy_key,extra_headers=refresh_headers)
                    self.assertEqual(status,200)
                    value = json.loads(response)['subscription']
                    self.assertEqual(value['windows'], {'five_hour': {'used': 23.5}})
                    self.assertEqual(value['source'], 'cloudcli_plugin')
                    self.assertEqual(manage('public_status', runtime=True)['subscription'], value)
                    cached = request('GET','/v1/key/balance',legacy_key,extra_headers=refresh_headers)
                    self.assertEqual(json.loads(cached[1])['subscription'],value)
                    self.assertEqual(web_request.call_count,2)
                    stale = manage('refresh_subscription')
                    self.assertEqual(stale['state'], 'stale')
                    self.assertEqual(stale['sampled_at'], value['sampled_at'])
                    self.assertEqual(stale['windows'], value['windows'])
                    self.assertEqual(stale['code'], 'claude_usage_rate_limited')
                    missing = manage('refresh_subscription')
                    self.assertEqual((missing['code'], missing['windows']), ('claude_usage_plugin_missing', {}))
                saved = json.loads(public.subscription_path.read_text())
                self.assertEqual(saved, value)
                public.subscription = saved
                self.assertEqual(runtime['concurrency'], 0)
                self.assertFalse(manage('list')['key_queue']['enabled'])
                self.assertIn('error', admin_request('set_key_queue', enabled='true'))
                self.assertTrue(manage('set_key_queue', enabled=True)['enabled'])
                with server.PublicServer(self.root,{'bind':'127.0.0.1','port':0}) as queued:
                    self.assertTrue(queued.manage({'action':'list'})['key_queue']['enabled'])
                self.assertFalse(manage('set_key_queue', enabled=False)['enabled'])
                with ExitStack() as slots:
                    for _ in range(35):
                        slots.enter_context(public.queue.slot(legacy_id))
                    self.assertEqual(manage('list')['active_count'], 35)
                self.assertEqual(manage('set_concurrency', concurrency=0),
                                 {'concurrency': 0, 'concurrency_text': '0'})
                self.assertEqual(manage('set_concurrency', concurrency='0'),
                                 {'concurrency': 0, 'concurrency_text': '0'})
                for invalid in (True, -5, 2.5, '1e3', '00'):
                    self.assertIn('error', admin_request('set_concurrency', concurrency=invalid))
                self.assertEqual(manage('set_concurrency', concurrency='30'),
                                 {'concurrency': 30, 'concurrency_text': '30'})
                self.assertEqual(manage('list')['concurrency'], 30)
                for capacity in (public.turns, public.webfetch_turns, public.workers):
                    for _ in range(30):
                        self.assertTrue(capacity.acquire(blocking=False))
                    for _ in range(30):
                        capacity.release()
                self.assertEqual(manage('set_concurrency', concurrency=2),
                                 {'concurrency': 2, 'concurrency_text': '2'})
                with public.queue.slot(legacy_id), public.queue.slot(legacy_id):
                    summary = manage('list')
                    self.assertEqual((summary['active_count'], summary['concurrency']), (2, 2))
                    legacy = next(key for key in summary['keys'] if key['id'] == legacy_id)
                    self.assertEqual(legacy['active_count'], 2)
                with server.PublicServer(self.root,{'bind':'127.0.0.1','port':0}) as reopened:
                    self.assertEqual(reopened.manage({'action':'public_status'}), {'enabled':True, 'backend':'cloudcli',
                                     'gatewayRevision':server.GATEWAY_REVISION, 'cloudcliWebAccountConfigured':False})
                    self.assertEqual(reopened.manage({'action':'list'})['concurrency'], 2)
                self.assertEqual(request('GET','/v1/cloudcli/models',legacy_key)[0],403)
                self.assertEqual(request('GET','/v1/cloudcli/models',legacy_key,extra_headers=desktop_headers)[0],200)
                for path in ('/v1/messages', '/v1/cloudcli/messages', counter_path, '/v1/cloudcli/messages/count_tokens',
                             *(f'/v1/cloudcli/messages/{mode}' for mode in (*server.DESKTOP_PERMISSION_MODES, 'native'))):
                    for headers in ({}, desktop_headers, {**desktop_headers, 'X-SafeCode-Device':'ssh-'+'a'*20}):
                        status, body = request('POST', path, legacy_key, '{}', headers)
                        self.assertEqual((status, json.loads(body)['error']['code']), (403, 'device_pairing_required'))
                self.assertEqual(request('POST','/v1/device-control',legacy_key,'{"action":"capability"}')[0],403)
                pair(legacy_key)

                settings = manage('settings')
                self.assertEqual(settings, {'bind': '127.0.0.1', 'port': public.server_port,
                                            'publicIp': None, 'origin': 'https://fixture.example',
                                            'busy': False})
                with public.queue.slot(self.digests[0]):
                    self.assertTrue(manage('settings')['busy'])
                public.config['publicIp'] = '8.8.8.8'
                self.assertEqual(manage('settings')['publicIp'], '8.8.8.8')

                def post(path, key=None, body=True):
                    return request('POST', path, key, json.dumps({'model':'claude-test'}) if body else None,
                                   {**desktop_headers, **bindings.get(key, {})})

                created=manage('issue',note='设备一',rpm=1)
                ticket_payload = decode_new_ticket(created['ticket'])
                self.assertEqual(ticket_payload['url'], 'https://fixture.example')
                key=ticket_payload['key']
                self.assertEqual(hashlib.sha256(key.encode()).hexdigest(),created['id'])
                status, body = request('POST', '/v1/messages')
                self.assertEqual((status, json.loads(body)['error']['type']), (401, 'authentication_error'))
                device_headers = {**desktop_headers, 'X-SafeCode-Device': 'ssh-'+'a'*20, 'X-SafeCode-Device-Proof': 'fixture'}
                for failure, status_code, kind, code in (
                        (server.DeviceOffline('private address'), 503, 'api_error', 'device_offline'),
                        (server.DeviceError('private proof'), 403, 'permission_error', 'device_pairing_rejected')):
                    with patch.object(public.owner_hosts, 'chat_binding', side_effect=failure):
                        status, body = request('POST', '/v1/messages', key, extra_headers=device_headers)
                    error = json.loads(body)['error']
                    self.assertEqual((status, error['type'], error['code']), (status_code, kind, code))
                    self.assertNotIn('private', error['message'])
                with patch.object(public.owner_hosts, 'chat_binding', side_effect=server.DeviceOffline('private address')):
                    opted_in = {**device_headers, 'X-SafeCode-Diagnostics': '1'}
                    for path, endpoint in [(counter_path, 'count_tokens'), ('/v1/cloudcli/messages', 'messages')]:
                        headers = {}
                        with self.assertLogs(server.__name__, level='WARNING') as logs:
                            status, _ = request('POST', path, key, '{}', opted_in, headers)
                        report = json.loads(headers['X-SafeCode-Gateway-Diagnostic'])
                        self.assertEqual((status, report['stage']), (503, 'device_check'))
                        self.assertEqual([row.getMessage() for row in logs.records], [
                            f"SafeCode Desktop 503 request={report['id']} endpoint={endpoint} "
                            f"stage=device_check reason=device_offline elapsed_ms={report['gatewayMs']}"])
                    with self.assertNoLogs(server.__name__, level='WARNING'):
                        self.assertEqual(request('POST', counter_path, key, '{}', device_headers)[0], 503)
                        self.assertEqual(request('POST', counter_path, None, '{}', opted_in)[0], 401)
                self.assertEqual(post('/admin',key,False)[0],404)
                self.assertEqual(request('GET','/v1/key/balance')[0],401)
                self.assertEqual(request('GET','/v1/key/balance',key)[0],403)
                status, balance = request('GET','/v1/key/balance',key,extra_headers=desktop_headers)
                self.assertEqual(status,200)
                self.assertEqual(json.loads(balance),{'budget_nanos':None,'used_nanos':0,'remaining_nanos':None,
                                                      'models':[],'subscription':saved})
                self.assertEqual(request('GET','/v1/key/balance?id='+created['id'],legacy_key)[0],404)
                self.assertNotIn(key,json.dumps(manage('list')))
                self.assertEqual(post('/v1/cloudcli/messages',key)[0],403)
                pair(key)
                self.assertEqual(post('/v1/cloudcli/messages',key)[0],200)
                self.assertEqual(post('/v1/messages',key)[0],429)
                details=manage('usage',id=created['id'])
                model_usage=details['models'][0]
                self.assertEqual((model_usage['requests'],model_usage['input'],model_usage['output']),(1,7,2))
                success, = details['recent']
                self.assertEqual((success['outcome'],success['status'],success['tokens']),('success',200,9))
                self.assertGreaterEqual(success['wait_ms'],0)
                self.assertGreaterEqual(success['duration_ms'],0)
                overview=manage('list',details=True)
                self.assertEqual((overview['stats']['requests'],overview['stats']['tokens'],overview['stats']['limited']),(2,9,1))
                self.assertEqual(overview['trend'][0]['tokens'],9)
                self.assertEqual(overview['recent'],details['recent'])
                self.assertNotIn(key,json.dumps(overview))
                analytics = manage('list', details=True, analytics='1h')['analytics']
                self.assertEqual((analytics['step'], analytics['count']), (300, 12))
                self.assertEqual(sum(point['requests'] for point in analytics['timeline']), 2)
                self.assertEqual(sum(point['tokens'] for point in analytics['timeline']), 9)
                self.assertEqual(sum(point['limited'] for point in analytics['timeline']), 1)
                self.assertEqual(analytics['latency']['duration_ms']['samples'], 1)
                self.assertEqual(analytics['latency']['wait_ms']['samples'], 2)
                self.assertEqual(analytics['latency']['duration_ms']['p95_ms'], success['duration_ms'])
                self.assertNotIn('analytics', manage('list', details=True, analytics=['1h']))
                self.assertIn('请先撤销', admin_request('delete', id=created['id'])['error'])
                self.assertEqual(manage('usage', id=created['id']), details)
                owner = created['id']
                ssh_devices = self.root/'ssh-devices'
                ssh_devices.mkdir(exist_ok=True)
                device_id = 'ssh-'+'a'*20
                self.assertIn('error', admin_request('unbind', id=owner, deviceId='ssh-'+'b'*20))
                self.assertEqual(manage('unbind', id=owner, deviceId=device_id), {'id':owner})
                self.assertEqual(manage('unbind', id=owner, deviceId=device_id), {'id':owner})
                self.assertFalse((ssh_devices/(owner+'-'+device_id)).exists())
                bindings.pop(key)
                self.assertEqual(post('/v1/messages',key)[0],403)
                self.assertEqual(request('GET','/v1/key/balance',key,extra_headers=desktop_headers)[0],200)
                manage('revoke',id=owner)
                status, response = request('POST','/v1/device-control',key,json.dumps({'action':'revoke'}),desktop_headers)
                self.assertEqual((status,json.loads(response)),(200,{'revoked':True}))
                self.assertEqual(request('POST','/v1/device-control',key,json.dumps({'action':'prepare'}),desktop_headers)[0],401)
                self.assertEqual(manage('usage', id=created['id']), details)
                self.assertEqual(manage('delete', id=created['id']), {'id': created['id']})
                self.assertEqual(manage('delete', id=created['id']), {'id': created['id']})
                public.registry.record(created['id'], success['model'], False, {'output_tokens': 1}, request=success)
                public.registry.record_unadmitted(created['id'], {**success, 'outcome': 'limited', 'status': 429})
                self.assertEqual(manage('usage', id=created['id']), {'models': [], 'recent': []})
                key_ids = {entry['id'] for entry in manage('list')['keys']}
                self.assertNotIn(created['id'], key_ids)
                self.assertIn(legacy_id, key_ids)
                self.assertEqual(manage('list', details=True)['stats']['requests'], 0)
                self.assertEqual(post('/v1/messages',key,False)[0],401)
                self.assertEqual(post(counter_path,key,False)[0],401)
                self.assertEqual(post(counter_path,body=False)[0],401)
                counter=manage('issue',note='Token count only',rpm=1)
                counter_key=decode_new_ticket(counter['ticket'])['key']
                pair(counter_key)
                with patch.object(public, 'account', wraps=public.account) as account:
                    for _ in range(2):
                        status, body=post(counter_path+'?beta=true',counter_key)
                        self.assertEqual(status,404)
                        self.assertEqual(json.loads(body)['error'], {'type':'not_found_error',
                            'message':'当前 CLI 桥接不支持 Token 计数。', 'code':'token_count_unsupported'})
                    account.assert_not_called()
                self.assertEqual(manage('usage',id=counter['id']), {'models': [], 'recent': []})
                self.assertEqual(manage('list',details=True)['stats']['requests'],0)
                self.assertEqual(post('/v1/messages',counter_key)[0],200)
                self.assertEqual(post('/v1/messages',counter_key)[0],429)
                with patch.object(fake, 'run', side_effect=server.GatewayError('Simulated model request error',400)):
                    self.assertEqual(post('/v1/messages',legacy_key)[0],400)
                self.assertEqual(manage('usage',id=legacy_id)['recent'], [])
                capped = manage('issue', budget_cents=0)
                capped_key = decode_new_ticket(capped['ticket'])['key']
                pair(capped_key)
                self.assertEqual(json.loads(request('GET','/v1/key/balance',capped_key,extra_headers=desktop_headers)[1])['remaining_nanos'],0)
                self.assertEqual(post('/v1/messages', capped_key)[0], 402)
                manage('update', id=capped['id'], budget_cents=1)
                public.registry.record(capped['id'], 'claude-opus-5-5', False, {'output_tokens': 500})
                balance = json.loads(request('GET','/v1/key/balance',capped_key,extra_headers=desktop_headers)[1])
                self.assertEqual([(model['model'],model['output']) for model in balance['models']], [('claude-opus-5-5',500)])
                self.assertEqual(balance['used_nanos'],sum(model['cost_nanos'] for model in balance['models']))
                self.assertNotIn('claude-opus-5-5',[model['model'] for model in
                    json.loads(request('GET','/v1/key/balance',counter_key,extra_headers=desktop_headers)[1])['models']])
                manage('update', id=capped['id'], note='保留额度')
                self.assertEqual(post('/v1/messages', capped_key)[0], 402)
                manage('update', id=capped['id'], budget_cents=2)
                self.assertEqual(post('/v1/messages', capped_key)[0], 200)
                self.assertIn('error', admin_request('set_origin', origin='https://fixture.example/path'))
                origin = 'https://new.fixture.example:45143'
                self.assertEqual(manage('set_origin', origin=origin+'/')['origin'], origin)
                self.assertEqual(manage('settings')['origin'], origin)
                self.assertEqual(decode_new_ticket(manage('issue', note='设备二', rpm=10)['ticket'])['url'], origin)
                with server.PublicServer(self.root,{'bind':'127.0.0.1','port':0}) as reopened:
                    self.assertEqual(reopened.manage({'action':'settings'})['origin'], origin)
                admin.shutdown()
            public.shutdown()


if __name__=='__main__':
    unittest.main()
