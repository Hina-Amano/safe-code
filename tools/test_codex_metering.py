"""Codex billing uses a proven live parent and a unique native turn, never a cwd match."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
from unittest import TestCase, mock
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'src/SafeCode.Core/Remote'), str(ROOT / 'tools/desktop-api')]
from management import KeyRegistry
import realtime_usage as meter
import server


class CodexBilling(TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        (self.home / 'keys').mkdir()
        self.registry = KeyRegistry(self.home)
        self.a, self.b = 'a'*64, 'b'*64
        for key in (self.a, self.b):
            (self.home / 'keys' / key).touch()
            self.registry.register(key, budget_nanos=200_000_000)
        self.parent = str(uuid.uuid4())
        self.session = 'cloud-session'
        auth = self.home / '.local/state/safe-code-cloud/auth.db'
        auth.parent.mkdir(parents=True)
        with sqlite3.connect(auth) as db:
            db.execute('CREATE TABLE sessions(session_id,provider,provider_session_id,jsonl_path)')
            db.execute('INSERT INTO sessions VALUES(?,?,?,NULL)', (self.session, 'claude', self.parent))
        self.folder = self.home / '.codex/sessions/2026/12/13'
        self.folder.mkdir(parents=True)
        self.dispatch = 1797120000000
        self.timestamp = datetime.fromtimestamp(self.dispatch/1000+1, timezone.utc).isoformat()
        self.model = 'safecode-codex-gpt-6.2-astra'
        self.req = dict(model=self.model, outcome='success', status=200, wait_ms=0, duration_ms=500)

    def rollout(self, *, images=0, complete=True, source='exec', slug='gpt-6.2-astra', large=False):
        native = str(uuid.uuid4())
        path = self.folder / ('rollout-fixture-'+native+'.jsonl')
        with path.open('w') as out:
            def emit(tag, **payload):
                print(json.dumps(dict(timestamp=self.timestamp, type=tag, payload=payload)), file=out)
            emit('session_meta', id=native, source=source, originator='codex_exec')
            emit('event_msg', type='task_started', turn_id='turn')
            emit('turn_context', turn_id='turn', model=slug)
            emit('response_item', type='message', role='user', content=[dict(type='input_image', image_url='ref')])
            emit('response_item', type='function_call', name='view_image', call_id='view')
            emit('response_item', type='function_call_output', call_id='view',
                 output=[dict(type='input_image', image_url='ref')])
            emit('response_item', type='function_call', name='image_gen__imagegen', call_id='failed')
            emit('response_item', type='function_call_output', call_id='failed',
                 output=[dict(type='input_text', text='no image')])
            if images:
                emit('response_item', type='function_call', name='imagegen', namespace='mcp__image_gen', call_id='gen')
                parts = [dict(type='input_image', image_url='data:image/png;base64,'+'A'*12) for _ in range(images)]
                if large:
                    parts[0]['image_url'] += 'A'*(9*1024*1024)
                emit('response_item', type='function_call_output', call_id='gen', output=parts)
                emit('response_item', type='function_call_output', call_id='gen', output=parts[-1:])
            first = dict(input_tokens=108787, output_tokens=651, cached_input_tokens=99584)
            last = dict(input_tokens=10, output_tokens=4, cached_input_tokens=0)
            for total, sample in ((first, first), (first, first), (dict(input_tokens=108797, output_tokens=655), last)):
                emit('event_msg', type='token_count', info=dict(total_token_usage=total, last_token_usage=sample))
            if complete:
                emit('event_msg', type='task_complete', turn_id='turn')
        return native, path

    def witness(self, native, path, key=None, dispatch=None):
        info = path.stat()
        self.registry.bind_codex_exec(key or self.a, self.parent, dispatch or self.dispatch, native,
                                     info.st_dev, info.st_ino)

    def settle(self):
        meter.settle_codex_exec(self.registry, self.home, self.registry.pending_codex_exec())

    def verify(self, images):
        balance = self.registry.balance(self.a)
        self.assertEqual((balance['used_nanos'], balance['remaining_nanos']), (139_737_600, 60_262_400))
        row, = balance['models']
        self.assertEqual(row['model'], self.model)
        self.assertEqual([row[k] for k in ('input', 'output', 'cache_read', 'cache_write')], [9213, 655, 99584, 0])
        self.assertEqual(row.get('generated_images', 0), images)
        self.assertEqual(self.registry.usage(self.a)[0].get('generated_images', 0), images)
        self.assertEqual([r['tokens'] for r in self.registry.recent_requests(self.a)], [109452])
        self.assertEqual(self.registry.balance(self.b)['models'], [])
        with self.registry.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM codex_billed_counts').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM codex_turn_receipts').fetchone()[0], 1)

    def direct(self, native, *, error=None):
        manager = SimpleNamespace(cloudcli=SimpleNamespace(config={}, agent_capabilities=lambda:dict(sessionStatus=True)),
                                  accounting=SimpleNamespace())
        response = dict(sessionId=self.session, provider='codex', providerSessionId=native)
        with mock.patch.object(server, 'agent_metadata', return_value=response, side_effect=error), \
                mock.patch.object(Path, 'home', return_value=self.home):
            total, tokens = server.PublicManager.read_codex_usage(manager, self.session, self.model, self.dispatch, (108797,655))
        self.assertEqual(total, (108797,655))
        self.registry.record(self.a, self.model, False, tokens, request=self.req, codex_turn=manager.accounting.codex_turn)

    def test_direct_text_then_replay(self):
        native, _ = self.rollout(source='vscode')
        self.direct(native)
        self.direct(native)
        self.verify(0)

    def test_direct_large_image_output_preserves_start_cache_and_multiple_images(self):
        native, _ = self.rollout(images=2, source='vscode', large=True)
        self.direct(native)
        self.verify(2)

    def test_direct_agent_status_unavailable_uses_exact_local_codex_binding(self):
        native, _ = self.rollout(images=1)
        error = server.CloudCliError('读取会话状态失败。', 503, route_reason='source_state_unknown')
        manager = SimpleNamespace(cloudcli=SimpleNamespace(config={}, agent_capabilities=lambda:dict(sessionStatus=True)),
                                  accounting=SimpleNamespace())
        def missing(response=None, error=error):
            with mock.patch.object(server, 'agent_metadata', return_value=response, side_effect=error), \
                    mock.patch.object(Path, 'home', return_value=self.home):
                self.assertIsNone(server.PublicManager.read_codex_usage(
                    manager, self.session, self.model, self.dispatch, (108797,655)))
        missing()  # A Claude binding must not be read as Codex.
        with sqlite3.connect(self.home / '.local/state/safe-code-cloud/auth.db') as db:
            db.execute('INSERT INTO sessions VALUES(?,?,?,NULL)', (self.session, 'codex', native))
            db.commit()
            missing()  # Ambiguous local index.
            db.execute("DELETE FROM sessions WHERE provider='claude'")
        missing(dict(sessionId='other', provider='codex', providerSessionId=native), None)
        missing(dict(sessionId=self.session, provider='claude', providerSessionId=native), None)
        missing(error=server.CloudCliError('权限不足。', 403))
        self.direct(native, error=error)
        self.verify(1)

    def test_live_parent_claim_takes_precedence_over_conflicting_direct_reader(self):
        native, path = self.rollout(images=1)
        self.witness(native, path)
        turn = meter.codex_turn_usage(self.home, native, 'gpt-6.2-astra', self.dispatch, (108797,655), detailed=True)
        self.registry.record(self.b, self.model, False, turn.tokens, request=self.req, codex_turn=turn)
        self.settle()
        self.verify(1)

    def test_follow_skips_unchanged_incomplete_logs_then_detects_append(self):
        native, path = self.rollout(complete=False)
        self.witness(native, path)
        rows = self.registry.pending_codex_exec()
        observed = {}
        with mock.patch.object(meter, '_codex_counts', wraps=meter._codex_counts) as parse:
            for _ in range(3):
                meter.settle_codex_exec(self.registry, self.home, rows, observed)
            self.assertEqual(parse.call_count, 1)
            with path.open('a') as out:
                print(json.dumps(dict(type='event_msg', timestamp=self.timestamp,
                                      payload=dict(type='task_complete', turn_id='turn'))), file=out)
            meter.settle_codex_exec(self.registry, self.home, rows, observed)
            self.assertEqual(parse.call_count, 2)
        self.verify(0)

    def test_nested_text_delayed_completion_gateway_restart(self):
        native, path = self.rollout(complete=False)
        self.witness(native, path)
        self.settle()
        self.assertFalse(self.registry.usage(self.a))
        self.registry = KeyRegistry(self.home)
        with path.open('a') as out:
            print(json.dumps(dict(type='event_msg', timestamp=self.timestamp,
                                  payload=dict(type='task_complete', turn_id='turn'))), file=out)
        self.settle()
        self.verify(0)
        self.assertFalse(self.registry.pending_codex_exec())

    def test_nested_images_parallel_receipts_replay_and_key_isolation(self):
        native, path = self.rollout(images=1)
        self.witness(native, path)
        self.witness(native, path, self.b)
        rows = self.registry.pending_codex_exec()
        with ThreadPoolExecutor(6) as jobs:
            list(jobs.map(lambda _: meter.settle_codex_exec(self.registry, self.home, rows), range(12)))
        self.direct(native)
        self.registry = KeyRegistry(self.home)
        self.verify(1)

    def test_unwitnessed_other_sources_old_or_replaced_files_cannot_debit(self):
        self.rollout(images=1)
        self.witness(*self.rollout(source='vscode'))
        self.witness(*self.rollout(), dispatch=self.dispatch+5000)
        native, path = self.rollout()
        self.witness(native, path)
        old = path.rename(self.home/'old')
        path.write_bytes(old.read_bytes())
        self.settle()
        self.assertFalse(self.registry.usage(self.a))
        self.registry.revoke(self.a)
        self.registry.delete(self.a)
        self.assertFalse(self.registry.pending_codex_exec())

    def test_live_witness_is_a_descendant_writer_not_a_directory_or_time_match(self):
        native, path = self.rollout(images=1)
        self.rollout(images=1)
        sessions = self.home/'.claude/sessions'
        sessions.mkdir(parents=True)
        actor = sessions/'91.json'
        proc = self.home/'proc'
        for pid, name, parent, children in [(91,'claude',1,'92'), (92,'python',91,'93'), (93,'codex',92,'')]:
            folder = proc/str(pid)
            task = folder/'task'/str(pid)
            task.mkdir(parents=True)
            (task/'children').write_text(children)
            (folder/'comm').write_text(name)
            (folder/'stat').write_text(f'{pid} ({name}) S {parent} ' + '0 '*17 + '42')
        (folder/'fd').mkdir()
        (folder/'fd/7').symlink_to(path)
        (folder/'fdinfo').mkdir()
        flags = folder/'fdinfo/7'
        flags.write_text('flags:\t0100001\n')
        lookup = meter._exec_rollouts
        observer = meter.RealtimeUsage(self.registry, self.a, self.home)
        def poll():
            with mock.patch.object(meter, '_exec_rollouts', lambda h,n: lookup(h,n,proc)):
                observer.poll(self.session, self.dispatch)
        for session, start in ((str(uuid.uuid4()), '42'), (self.parent, '41')):
            actor.write_text(json.dumps(dict(sessionId=session, pid=91, procStart=start)))
            poll()
            self.assertFalse(self.registry.pending_codex_exec())
        actor.write_text(json.dumps(dict(sessionId=self.parent, pid=91, procStart='42')))
        flags.write_text('flags:\t0100000\n')
        poll()
        self.assertFalse(self.registry.pending_codex_exec())
        flags.write_text('flags:\t0100001\n')
        poll()
        self.assertEqual(self.registry.pending_codex_exec()[0]['native'], native)
        (folder/'fd/7').unlink()
        poll()
        self.verify(1)
        self.assertEqual(observer.take_settlement()[0], 0)  # Separate from Claude's summary.

    def test_unpriced_model_images_never_become_fictitious_tokens_or_fees(self):
        self.witness(*self.rollout(slug='gpt-test', images=1))
        self.settle()
        row, = self.registry.usage(self.a)
        self.assertEqual((row['unpriced_tokens'], row['cost_nanos'], row['generated_images']), (109452, 0, 1))

    def test_same_key_batch_does_not_reprice_or_merge_with_parent(self):
        self.registry.record(self.a, 'claude-fable-5-2', False, {'input_tokens':10})
        for index in range(55):
            self.witness(*self.rollout(images=int(index < 54)))
        self.settle()
        self.settle()
        rows = self.registry.usage(self.a)
        self.assertEqual(len(rows), 2)
        self.assertEqual((rows[0]['requests'], rows[0]['generated_images']), (55, 54))
        self.assertEqual(self.registry.balance(self.a)['used_nanos'], 55*139737600+80000)
        self.assertTrue(self.registry.balance_exhausted(self.a))
