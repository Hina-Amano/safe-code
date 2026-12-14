"""Local-only Safe Code API administration and request scheduling."""
from collections import Counter, defaultdict, deque
from contextlib import contextmanager
import json
from pathlib import Path
import re
import select
import secrets
import socket
import sqlite3
import ssl
import threading
import tempfile
import time

from desktop_gateway import GatewayError, canonical_gateway_model, codex_model
from gateway_directory import DirectoryError, premium_request
from pricing import TOKEN_FIELDS, estimate, usage_price


KEY_ID = re.compile(r'[a-f0-9]{64}')
LOG_RETENTION_SECONDS = 30 * 86400
RECENT_REQUEST_LIMIT = 100
ANALYTICS_RANGES = {'1h': (300, 12), '24h': (3600, 24), '7d': (86400, 7)}
LATENCY_LIMITS = (250, 500, 1000, 2500, 5000, 10000)


def premium_notice():
    # 2027-01-01 00:00 in Beijing, independent of the VPS time zone.
    if time.time() < 1798732800:
        return '高级功能，限时免费至 2026 年 12 月 31 日（含，北京时间）。后续如收费会提前公告。'
    return '高级功能，当前免费开放。后续如收费会提前公告。'


class KeyRegistry:
    def __init__(self, root, *, legacy_codex_key=None):
        self.root = root
        self.path = root / 'gateway.sqlite3'
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS premium_receipts (event TEXT PRIMARY KEY, feature TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS codex_binding (
                    slot INTEGER PRIMARY KEY CHECK(slot=1), key_id TEXT
                );
                CREATE TABLE IF NOT EXISTS keys (
                    id TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', rpm INTEGER NOT NULL DEFAULT 0,
                    created INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS usage (
                    key_id TEXT NOT NULL, model TEXT NOT NULL, requests INTEGER NOT NULL,
                    failures INTEGER NOT NULL, input INTEGER NOT NULL, output INTEGER NOT NULL,
                    cache_read INTEGER NOT NULL, cache_write INTEGER NOT NULL, last_used INTEGER NOT NULL,
                    PRIMARY KEY (key_id, model)
                );
                CREATE TABLE IF NOT EXISTS codex_billed_counts (
                    key_id TEXT NOT NULL, model TEXT NOT NULL, input INTEGER NOT NULL, output INTEGER NOT NULL,
                    cache_read INTEGER NOT NULL, cache_write INTEGER NOT NULL, PRIMARY KEY (key_id, model)
                );
                CREATE TABLE IF NOT EXISTS codex_exec_pending (
                    native TEXT PRIMARY KEY, key_id TEXT NOT NULL, parent TEXT NOT NULL,
                    dispatch_ms INTEGER NOT NULL, device INTEGER NOT NULL, inode INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS codex_turn_receipts (
                    native TEXT NOT NULL, turn TEXT NOT NULL, key_id TEXT NOT NULL, parent TEXT,
                    model TEXT NOT NULL, images INTEGER NOT NULL, PRIMARY KEY (native, turn)
                );
                CREATE INDEX IF NOT EXISTS codex_receipts_key ON codex_turn_receipts(key_id,model) WHERE images>0;
                CREATE TABLE IF NOT EXISTS request_log (
                    id INTEGER PRIMARY KEY, key_id TEXT NOT NULL, model TEXT NOT NULL,
                    at INTEGER NOT NULL, outcome TEXT NOT NULL, status INTEGER,
                    wait_ms INTEGER NOT NULL, duration_ms INTEGER, tokens INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS request_log_time ON request_log(at, id);
                CREATE INDEX IF NOT EXISTS request_log_key ON request_log(key_id, at, id);
                CREATE TABLE IF NOT EXISTS live_usage_receipts (
                    session TEXT NOT NULL, message TEXT NOT NULL, key_id TEXT NOT NULL,
                    model TEXT NOT NULL, counts TEXT NOT NULL, updated INTEGER NOT NULL,
                    PRIMARY KEY (session, message)
                );
                CREATE INDEX IF NOT EXISTS live_usage_receipts_key ON live_usage_receipts(key_id);
                CREATE INDEX IF NOT EXISTS live_usage_receipts_updated ON live_usage_receipts(updated);
                CREATE TABLE IF NOT EXISTS desktop_history_devices (
                    key_id TEXT NOT NULL, platform TEXT NOT NULL, machine TEXT NOT NULL, device TEXT NOT NULL,
                    PRIMARY KEY (key_id, platform, machine)
                );
            """)
            db.execute('BEGIN IMMEDIATE')
            # A cleared slot must stay cleared on restart, even with the old config.json in place.
            if isinstance(legacy_codex_key, str) and KEY_ID.fullmatch(legacy_codex_key):
                db.execute('INSERT OR IGNORE INTO codex_binding VALUES(1,?)', (legacy_codex_key,))
            columns = {row['name'] for row in db.execute('PRAGMA table_info(keys)')}
            for column, kind in (('budget_nanos', 'INTEGER'), ('expires_at', 'INTEGER'), ('allowed_models', 'TEXT'),
                                 ('project_bindings', 'TEXT'), ('developer_mode', 'INTEGER NOT NULL DEFAULT 0'),
                                 ('raw_messages', 'INTEGER NOT NULL DEFAULT 0')):
                if column not in columns:
                    db.execute(f'ALTER TABLE keys ADD COLUMN {column} {kind}')
            if 'cost_nanos' not in {row['name'] for row in db.execute('PRAGMA table_info(usage)')}:
                db.execute('ALTER TABLE usage ADD COLUMN cost_nanos INTEGER NOT NULL DEFAULT 0')
                db.execute('ALTER TABLE usage ADD COLUMN unpriced_tokens INTEGER NOT NULL DEFAULT 0')
                for key, model, *tokens in db.execute(
                        'SELECT key_id,model,input,output,cache_read,cache_write FROM usage').fetchall():
                    cost, unpriced = estimate(canonical_gateway_model(model), tokens, historical=True)
                    db.execute('UPDATE usage SET cost_nanos=?,unpriced_tokens=? WHERE key_id=? AND model=?',
                               (cost, unpriced, key, model))
                    if cost and codex_model(model):
                        self._mark_codex_billed(db, key, model)
            self._backfill_codex(db)
            db.executemany('INSERT OR IGNORE INTO keys(id,created) VALUES(?,?)',
                           [(p.name, int(p.stat().st_mtime)) for p in (root/'keys').iterdir()
                            if KEY_ID.fullmatch(p.name) and p.is_file()])

    @staticmethod
    def _mark_codex_billed(db, key, model):
        # An older gateway may add new unpriced counts after a rollback. Keep its
        # usage schema unchanged and remember exactly which buckets were settled.
        db.execute("""INSERT OR REPLACE INTO codex_billed_counts
                      SELECT key_id,model,input,output,cache_read,cache_write FROM usage
                      WHERE key_id=? AND model=? AND unpriced_tokens=0""", (key, model))

    def _backfill_codex(self, db):
        rows = db.execute("""
            SELECT u.key_id,u.model,u.unpriced_tokens,u.input-COALESCE(b.input,0),
                   u.output-COALESCE(b.output,0),u.cache_read-COALESCE(b.cache_read,0),
                   u.cache_write-COALESCE(b.cache_write,0)
            FROM usage u LEFT JOIN codex_billed_counts b USING(key_id,model)
            WHERE u.unpriced_tokens>0 AND (u.cost_nanos=0 OR b.key_id IS NOT NULL)
        """).fetchall()
        for key, model, pending, *delta in rows:
            if not (codex_model(model) or model.startswith('gpt-')) or min(delta) < 0 or sum(delta) != pending:
                continue
            cost, unpriced = estimate(canonical_gateway_model(model), delta, historical=True)
            if not unpriced:
                db.execute('UPDATE usage SET cost_nanos=cost_nanos+?,unpriced_tokens=0 WHERE key_id=? AND model=?',
                           (cost, key, model))
                self._mark_codex_billed(db, key, model)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=3)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    @contextmanager
    def premium_write(self, feature, requires_grant):
        """Check under the write lock, release it during HTTPS, then recheck before committing."""
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            needed = requires_grant(db)
            if needed:
                db.rollback()
                event = secrets.token_hex(16)
                premium_request(self.root, 'check', feature, event)
                db.execute('BEGIN IMMEDIATE')
                needed = requires_grant(db)
                if needed:
                    db.execute('INSERT INTO premium_receipts VALUES(?,?)', (event, feature))
            yield db, needed

    def flush_premium_receipts(self, stop):
        # Confirm committed writes only. A lost reply or a restart can safely retry the same event.
        while not stop.is_set():
            try:
                with self.connect() as db:
                    events = db.execute('SELECT event,feature FROM premium_receipts ORDER BY rowid LIMIT 64').fetchall()
                for event, feature in events:
                    if stop.is_set():
                        return
                    premium_request(self.root, 'confirm', feature, event)
                    with self.connect() as db:
                        db.execute('DELETE FROM premium_receipts WHERE event=?', (event,))
                if len(events) == 64:
                    continue
            except (DirectoryError, sqlite3.Error):
                pass
            stop.wait(30)

    def has_marker(self, key_id):
        return (self.root/'keys'/key_id).is_file()

    def active_policy(self, key_id):
        if not self.has_marker(key_id):
            return None
        with self.connect() as db:
            return db.execute('SELECT allowed_models FROM keys WHERE id=? AND revoked=0 '
                              'AND (expires_at IS NULL OR expires_at>?)', (key_id, time.time())).fetchone()

    def enabled(self, key_id):
        return self.active_policy(key_id) is not None

    def model_policy(self, key_id):
        policy = self.active_policy(key_id)
        if policy is None:
            raise GatewayError('API Key 已过期或已撤销。', 401)
        return None if policy['allowed_models'] is None else frozenset(json.loads(policy['allowed_models']))

    def register(self, key_id, note='', rpm=0, budget_nanos=None):
        with self.connect() as db:
            db.execute('INSERT OR IGNORE INTO keys(id,note,rpm,created,budget_nanos) VALUES(?,?,?,?,?)',
                       (key_id, note, rpm, int(time.time()), budget_nanos))

    def codex_owner(self):
        with self.connect() as db:
            row = db.execute('SELECT key_id FROM codex_binding WHERE slot=1').fetchone()
        return row['key_id'] if row else None

    def codex_allowed(self, key_id):
        policy = self.active_policy(key_id)
        return policy is not None and (policy['allowed_models'] is None or
            any(map(codex_model, json.loads(policy['allowed_models']))))

    @staticmethod
    def remove_legacy_binding(db, key_id):
        # Retain pre-120 metadata for rollback only. Never grant developer,
        # raw prompt or project permissions when allowing a GPT model.
        db.execute('UPDATE codex_binding SET key_id=NULL WHERE key_id=?', (key_id,))

    def issue_requires_grant(self, db):
        ids = db.execute('SELECT id FROM keys').fetchall()
        if len(ids) >= 500:
            raise ValueError('Key 记录已达到 500 条上限。')
        return any(self.has_marker(row['id']) for row in ids)

    def check_issue(self):
        # Check the same admission rules without inserting a Key or confirming a grant.
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            needed = self.issue_requires_grant(db)
            db.rollback()
        with tempfile.TemporaryFile(dir=self.root/'keys'):
            pass
        if needed:
            premium_request(self.root, 'check', 'extra_api_key', secrets.token_hex(16))

    def issue(self, key_id, note='', rpm=0, budget_nanos=None, *,
              expires_at=None, allowed_models=None, project_bindings=None, developer_mode=False, raw_messages=False):
        marker = self.root/'keys'/key_id
        created = False
        try:
            with self.premium_write('extra_api_key', self.issue_requires_grant) as (db, _):
                db.execute('INSERT INTO keys(id,note,rpm,created,budget_nanos,expires_at,allowed_models,project_bindings,'
                           'developer_mode,raw_messages) VALUES(?,?,?,?,?,?,?,?,?,?)',
                           (key_id, note, rpm, int(time.time()), budget_nanos, expires_at, allowed_models,
                            project_bindings, developer_mode, developer_mode and raw_messages))
                marker.touch(mode=0o600, exist_ok=False)
                created = True
        except BaseException:
            if created:
                marker.unlink(missing_ok=True)
            raise

    def settings(self, key_id):
        with self.connect() as db:
            row = db.execute('SELECT rpm FROM keys WHERE id=?', (key_id,)).fetchone()
        return row['rpm'] if row else 0

    def balance_exhausted(self, key_id):
        budgeted, exhausted = self.admission_balance(key_id)
        return budgeted and exhausted

    def admission_balance(self, key_id):
        with self.connect() as db:
            row = db.execute('''SELECT budget_nanos,
                    CASE WHEN budget_nanos IS NOT NULL THEN budget_nanos <=
                        (SELECT COALESCE(SUM(cost_nanos),0) FROM usage WHERE key_id=keys.id)
                    END AS exhausted FROM keys WHERE id=?''', (key_id,)).fetchone()
            if row is None or row['budget_nanos'] is None:
                return False, False
            return True, bool(row['exhausted'])

    def balance(self, key_id):
        with self.connect() as db:
            db.execute('BEGIN')
            row = db.execute('SELECT budget_nanos FROM keys WHERE id=?', (key_id,)).fetchone()
            if row is None:
                return None
            models = [dict(model) for model in db.execute(
                'SELECT model,input,output,cache_read,cache_write,cost_nanos,unpriced_tokens FROM usage '
                'WHERE key_id=? ORDER BY requests DESC,model', (key_id,))]
            self._include_images(db, key_id, models)
        budget = row['budget_nanos']
        used = sum(model['cost_nanos'] for model in models)
        return {'budget_nanos': budget, 'used_nanos': used,
                'remaining_nanos': None if budget is None else max(0, budget-used), 'models': models}

    def project_bindings(self, key_id):
        with self.connect() as db:
            row = db.execute('SELECT project_bindings FROM keys WHERE id=? AND revoked=0', (key_id,)).fetchone()
        return json.loads(row['project_bindings']) if row and row['project_bindings'] else []

    def desktop_history_device(self, key_id, platform, machine, device):
        # Keep the first verified pairing's state directory for existing sessions and imports.
        if not machine:
            return device
        with self.connect() as db:
            db.execute('INSERT OR IGNORE INTO desktop_history_devices VALUES (?, ?, ?, ?)',
                       (key_id, platform, machine, device))
            return db.execute('SELECT device FROM desktop_history_devices WHERE key_id=? AND platform=? AND machine=?',
                              (key_id, platform, machine)).fetchone()['device']

    def desktop_history_sources(self, platform, machine):
        with self.connect() as db:
            return [(row['key_id'], row['device']) for row in db.execute(
                'SELECT key_id,device FROM desktop_history_devices WHERE platform=? AND machine=? ORDER BY key_id',
                (platform, machine))]

    def key_note(self, key_id):
        with self.connect() as db:
            row = db.execute('SELECT note FROM keys WHERE id=? AND revoked=0', (key_id,)).fetchone()
        return row['note'] if row else ''

    def desktop_policy(self, key_id):
        with self.connect() as db:
            row = db.execute('SELECT developer_mode,raw_messages FROM keys WHERE id=? AND revoked=0 '
                             'AND (expires_at IS NULL OR expires_at>?)', (key_id, time.time())).fetchone()
        developer = bool(row and row['developer_mode'])
        return developer, developer and bool(row['raw_messages'])

    def update(self, key_id, note, rpm, *, budget_nanos=..., expires_at=..., allowed_models=...,
               project_bindings=..., developer_mode=..., raw_messages=...):
        with self.connect() as db:
            if not db.execute('UPDATE keys SET note=?, rpm=? WHERE id=?', (note,rpm,key_id)).rowcount:
                raise ValueError('找不到该 Key。')
            for column, value in (('budget_nanos', budget_nanos), ('expires_at', expires_at),
                                  ('allowed_models', allowed_models), ('project_bindings', project_bindings),
                                  ('developer_mode', developer_mode), ('raw_messages', raw_messages)):
                if value is not ...:
                    db.execute(f'UPDATE keys SET {column}=? WHERE id=?', (value, key_id))
            if developer_mode is not ... or raw_messages is not ...:
                if raw_messages is True and not db.execute(
                        'SELECT developer_mode FROM keys WHERE id=?', (key_id,)).fetchone()[0]:
                    raise ValueError('请先启用开发者模式。')
                db.execute('UPDATE keys SET raw_messages=0 WHERE id=? AND developer_mode=0', (key_id,))
            if developer_mode is False:
                self.remove_legacy_binding(db, key_id)

    def revoke(self, key_id):
        with self.connect() as db:
            if not db.execute('UPDATE keys SET revoked=1 WHERE id=?', (key_id,)).rowcount:
                raise ValueError('找不到该 Key。')
            self.remove_legacy_binding(db, key_id)
            (self.root/'keys'/key_id).unlink(missing_ok=True)

    def delete(self, key_id):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if self.has_marker(key_id):
                raise ValueError('请先撤销密钥，再彻底删除。')
            self.remove_legacy_binding(db, key_id)
            db.execute('DELETE FROM request_log WHERE key_id=?', (key_id,))
            db.execute('DELETE FROM usage WHERE key_id=?', (key_id,))
            db.execute('DELETE FROM codex_billed_counts WHERE key_id=?', (key_id,))
            db.execute('DELETE FROM codex_turn_receipts WHERE key_id=?', (key_id,))
            db.execute('DELETE FROM codex_exec_pending WHERE key_id=?', (key_id,))
            db.execute('DELETE FROM live_usage_receipts WHERE key_id=?', (key_id,))
            db.execute('DELETE FROM keys WHERE id=?', (key_id,))

    @staticmethod
    def _include_images(db, key_id, models):
        # Keep the existing usage table readable by older gateways after a rollback.
        counts = dict(db.execute('SELECT model,SUM(images) FROM codex_turn_receipts '
                                 'WHERE key_id=? AND images>0 GROUP BY model', (key_id,)))
        for row in models:
            if row['model'] in counts:
                row['generated_images'] = counts[row['model']]

    def bind_codex_exec(self, key_id, parent, dispatch_ms, native, device, inode):
        with self.connect() as db:
            db.execute('''INSERT OR IGNORE INTO codex_exec_pending
                SELECT ?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM keys WHERE id=?)
                AND NOT EXISTS (SELECT 1 FROM codex_turn_receipts WHERE native=?)''',
                       (native, key_id, parent, dispatch_ms, device, inode, key_id, native))

    def pending_codex_exec(self, key_id=None):
        with self.connect() as db:
            if key_id is None:
                return db.execute('SELECT * FROM codex_exec_pending').fetchall()
            return db.execute('SELECT * FROM codex_exec_pending WHERE key_id=?', (key_id,)).fetchall()

    def record(self, key_id, model, failed, tokens, *, request=None, metered_tokens=0, codex_calls=None,
               codex_turn=None, pending=None):
        model = canonical_gateway_model(model)
        counts = [tokens.get(k, 0) for k in TOKEN_FIELDS]
        if codex_turn:
            codex_calls = codex_turn.calls
        if codex_calls and codex_model(model) and list(map(sum, zip(*codex_calls))) == counts:
            # A single Desktop turn can contain several differently sized model requests.
            cost, unpriced = map(sum, zip(*(estimate(model, call) for call in codex_calls)))
        else:
            cost, unpriced = usage_price(model, tokens)
        now = int(time.time())
        with self.connect() as db:
            if codex_turn:
                # Claim the turn and update every ledger in one transaction, even when a
                # delayed child, the foreground poll and a direct reader finish together.
                db.execute('BEGIN IMMEDIATE')
                if pending is not None:
                    deleted = db.execute('''DELETE FROM codex_exec_pending WHERE native=? AND key_id=?
                        AND parent=? AND device=? AND inode=? AND dispatch_ms=?''',
                        (codex_turn.native, key_id, pending['parent'], pending['device'],
                         pending['inode'], pending['dispatch_ms']))
                    if not deleted.rowcount:
                        return
                elif db.execute('SELECT 1 FROM codex_exec_pending WHERE native=?',
                                (codex_turn.native,)).fetchone():
                    # The witnessed parent owns settlement, including when a second
                    # reader reaches the same rollout before the child monitor does.
                    return
                inserted = db.execute('''INSERT OR IGNORE INTO codex_turn_receipts
                    SELECT ?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM keys WHERE id=?)''',
                    (codex_turn.native, codex_turn.turn_id, key_id, pending['parent'] if pending else None,
                     model, codex_turn.images, key_id))
                if not inserted.rowcount:
                    return
            self._upsert_usage(db, key_id, model, 1, int(failed), counts, now, cost, unpriced)
            if cost and (codex_model(model) or model.startswith('gpt-')):
                self._mark_codex_billed(db, key_id, model)
            if request is not None:
                self._insert_request(db, key_id, now, request, sum(counts) + metered_tokens)

    @staticmethod
    def _upsert_usage(db, key_id, model, requests, failures, counts, now, cost, unpriced):
        db.execute("""
                INSERT INTO usage(key_id,model,requests,failures,input,output,cache_read,cache_write,last_used,cost_nanos,unpriced_tokens)
                SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM keys WHERE id=?)
                ON CONFLICT(key_id,model) DO UPDATE SET
                    requests=requests+excluded.requests,failures=failures+excluded.failures,
                    input=input+excluded.input,output=output+excluded.output,
                    cache_read=cache_read+excluded.cache_read,cache_write=cache_write+excluded.cache_write,
                    last_used=MAX(last_used,excluded.last_used),
                    cost_nanos=cost_nanos+excluded.cost_nanos,
                    unpriced_tokens=unpriced_tokens+excluded.unpriced_tokens
            """, (key_id, model, requests, failures, *counts, now, cost, unpriced, key_id))

    def record_live_usage(self, key_id, session, samples):
        now = int(time.time())
        added_tokens = 0
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if not db.execute('SELECT 1 FROM keys WHERE id=?', (key_id,)).fetchone():
                return 0
            for (message, model), sample in samples.items():
                row = db.execute('SELECT key_id,model,counts FROM live_usage_receipts WHERE session=? AND message=?',
                                 (session, message)).fetchone()
                if row and (row['key_id'], row['model']) != (key_id, model):
                    continue
                previous = json.loads(row['counts']) if row else {}
                counts = {key: max(previous.get(key, 0), value) for key, value in sample.items()}
                delta = [counts[key] - previous.get(key, 0) for key in TOKEN_FIELDS]
                if counts == previous:
                    continue
                cost, unpriced = usage_price(model, counts)
                prior_cost, prior_unpriced = usage_price(model, previous)
                self._upsert_usage(db, key_id, model, 0, 0, delta, now, cost-prior_cost, unpriced-prior_unpriced)
                db.execute('''INSERT INTO live_usage_receipts VALUES (?,?,?,?,?,?)
                    ON CONFLICT(session,message) DO UPDATE SET counts=excluded.counts,updated=excluded.updated''',
                           (session, message, key_id, model, json.dumps(counts, sort_keys=True), now))
                added_tokens += sum(delta)
        return added_tokens

    @staticmethod
    def _insert_request(db, key_id, now, request, tokens):
        db.execute('''
            INSERT INTO request_log(key_id,model,at,outcome,status,wait_ms,duration_ms,tokens)
            SELECT ?,?,?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM keys WHERE id=?)
        ''', (key_id, request['model'], now, request['outcome'], request['status'],
              request['wait_ms'], request['duration_ms'], tokens, key_id))

    def record_unadmitted(self, key_id, request):
        with self.connect() as db:
            self._insert_request(db, key_id, int(time.time()), request, 0)

    def prune_requests(self):
        with self.connect() as db:
            cutoff = int(time.time()) - LOG_RETENTION_SECONDS
            db.execute('DELETE FROM request_log WHERE at < ?', (cutoff,))
            db.execute('DELETE FROM live_usage_receipts WHERE updated < ?', (cutoff,))
            db.execute('DELETE FROM codex_exec_pending WHERE dispatch_ms < ?', (cutoff*1000,))

    def list(self, *, include_project_bindings=False):
        with self.connect() as db:
            rows = db.execute('''
                SELECT k.id,k.note,k.rpm,k.created,k.budget_nanos,k.expires_at,k.allowed_models,k.project_bindings,k.revoked,
                       k.developer_mode,k.raw_messages,
                       COALESCE(SUM(u.cost_nanos),0) AS cost_nanos,
                       COALESCE(SUM(u.unpriced_tokens),0) AS unpriced_tokens,
                       COALESCE(SUM(u.requests),0) AS requests,COALESCE(SUM(u.failures),0) AS failures,
                       COALESCE(SUM(u.input+u.output+u.cache_read+u.cache_write),0) AS tokens,
                       MAX(u.last_used) AS last_used
                FROM keys k LEFT JOIN usage u ON u.key_id=k.id GROUP BY k.id
                ORDER BY k.created DESC,k.id
            ''').fetchall()
        now = time.time()
        keys = []
        for row in rows:
            key = dict(row)
            enabled = not key.pop('revoked') and self.has_marker(key['id'])
            key['enabled'] = enabled
            key['expired'] = enabled and key['expires_at'] is not None and key['expires_at'] <= now
            key['developer_mode'] = bool(key['developer_mode'])
            key['raw_messages'] = key['developer_mode'] and bool(key['raw_messages'])
            if key['allowed_models'] is not None:
                key['allowed_models'] = json.loads(key['allowed_models'])
            stored_bindings = key.pop('project_bindings')
            if include_project_bindings and stored_bindings:
                key['project_bindings'] = [
                    {'project_id': item['project_id'], 'directory': item['directory'], 'name': item['name']}
                    for item in json.loads(stored_bindings)
                ]
            keys.append(key)
        return keys

    def usage(self, key_id):
        with self.connect() as db:
            db.execute('BEGIN')
            models = [dict(row) for row in db.execute(
                'SELECT model,requests,failures,input,output,cache_read,cache_write,last_used,cost_nanos,unpriced_tokens FROM usage '
                'WHERE key_id=? ORDER BY requests DESC,model', (key_id,))]
            self._include_images(db, key_id, models)
            return models

    def recent_requests(self, key_id=None):
        query = 'SELECT key_id, model, at, outcome, status, wait_ms, duration_ms, tokens FROM request_log WHERE tokens > 0'
        parameters = (RECENT_REQUEST_LIMIT,)
        if key_id is not None:
            query += ' AND key_id=?'
            parameters = (key_id, RECENT_REQUEST_LIMIT)
        with self.connect() as db:
            rows = db.execute(query + ' ORDER BY at DESC, id DESC LIMIT ?', parameters)
            return [dict(row) for row in rows]

    def overview(self):
        now = int(time.time())
        with self.connect() as db:
            models = [dict(row) for row in db.execute('''
                SELECT model,SUM(requests) AS requests,SUM(failures) AS failures,
                       SUM(input+output+cache_read+cache_write) AS tokens,
                       SUM(cost_nanos) AS cost_nanos,SUM(unpriced_tokens) AS unpriced_tokens
                FROM usage GROUP BY model ORDER BY tokens DESC,requests DESC,model
            ''')]
            recent = dict(db.execute('''
                SELECT COUNT(*) AS requests,COALESCE(SUM(tokens),0) AS tokens,
                       COUNT(CASE WHEN outcome='failed' THEN 1 END) AS failures,
                       COUNT(CASE WHEN outcome='limited' THEN 1 END) AS limited,
                       AVG(duration_ms) AS average_ms
                FROM request_log WHERE at >= ?
            ''', (now - 86400,)).fetchone())
            pace = dict(db.execute('''
                SELECT COUNT(duration_ms) AS rpm,COALESCE(SUM(tokens),0) AS tpm
                FROM request_log WHERE at >= ?
            ''', (now - 60,)).fetchone())
            trend = [dict(row) for row in db.execute('''
                SELECT date(at,'unixepoch') AS day,COUNT(*) AS requests,SUM(tokens) AS tokens
                FROM request_log WHERE at >= ? AND duration_ms IS NOT NULL GROUP BY day ORDER BY day
            ''', ((now // 86400 - 6) * 86400,))]
        return {'models': models, 'stats': {**recent, **pace}, 'trend': trend, 'sampled_at': now}

    def analytics(self, period):
        step, count = ANALYTICS_RANGES[period]
        now = int(time.time())
        start = now - step * count
        with self.connect() as db:
            db.execute('BEGIN')
            timeline = [dict(row) for row in db.execute('''
                SELECT MIN((at-?)/?,?) AS bucket, COUNT(*) AS requests, SUM(tokens) AS tokens,
                       COUNT(CASE WHEN outcome='failed' THEN 1 END) AS failed,
                       COUNT(CASE WHEN outcome='limited' THEN 1 END) AS limited,
                       COUNT(CASE WHEN outcome='canceled' THEN 1 END) AS canceled
                FROM request_log WHERE at BETWEEN ? AND ? GROUP BY bucket ORDER BY bucket
            ''', (start, step, count - 1, start, now))]
            outcomes = [dict(row) for row in db.execute('''
                SELECT outcome, status, COUNT(*) AS requests FROM request_log
                WHERE at BETWEEN ? AND ? GROUP BY outcome, status ORDER BY requests DESC, outcome, status
            ''', (start, now))]
            latency = {}
            for metric in ('duration_ms', 'wait_ms'):
                boundaries = ' '.join(f'WHEN {metric} < ? THEN {index}' for index in range(len(LATENCY_LIMITS)))
                rows = db.execute(f'''
                    SELECT CASE {boundaries} ELSE {len(LATENCY_LIMITS)} END AS bucket,
                           COUNT(*) AS requests, SUM({metric}) AS total_ms
                    FROM request_log WHERE at BETWEEN ? AND ? AND {metric} IS NOT NULL GROUP BY bucket
                ''', (*LATENCY_LIMITS, start, now)).fetchall()
                samples = sum(row['requests'] for row in rows)
                p95 = None
                if samples:
                    p95 = db.execute(f'''
                        SELECT {metric} FROM request_log
                        WHERE at BETWEEN ? AND ? AND {metric} IS NOT NULL ORDER BY {metric}
                        LIMIT 1 OFFSET ?
                    ''', (start, now, (samples * 95 + 99) // 100 - 1)).fetchone()[0]
                histogram = [0] * (len(LATENCY_LIMITS) + 1)
                for row in rows:
                    histogram[row['bucket']] = row['requests']
                latency[metric] = {
                    'histogram': histogram, 'samples': samples,
                    'average_ms': sum(row['total_ms'] for row in rows) / samples if samples else None,
                    'p95_ms': p95,
                }
        return {'period': period, 'start': start, 'step': step, 'count': count, 'timeline': timeline,
                'outcomes': outcomes, 'latency': latency, 'latency_limits': LATENCY_LIMITS}


class Capacity:
    """Non-blocking resource guard whose limit follows the gateway configuration."""
    def __init__(self, limit):
        self.limit = limit
        self.in_use = 0
        self.lock = threading.Lock()

    def acquire(self, *, blocking=False):
        if blocking:
            raise ValueError('网关并发管理不支持阻塞等待。')
        with self.lock:
            limit = self.limit()
            if limit and self.in_use >= limit:
                return False
            self.in_use += 1
            return True

    def release(self):
        with self.lock:
            if not self.in_use:
                raise ValueError('网关尝试释放尚未分配的并发名额。')
            self.in_use -= 1


class RequestQueue:
    """Shared Messages capacity, FIFO waiters, per-key and global queue bounds."""
    key_idle_seconds = 60

    def __init__(self, registry, max_wait=None, max_queue=12, per_key=2, concurrency=1, key_mode=False):
        self.registry = registry
        self.max_wait, self.max_queue, self.per_key = max_wait, max_queue, per_key
        self.changed = threading.Condition()
        self.waiters = deque()
        self.active = {}
        self.concurrency = concurrency
        self.recent = defaultdict(deque)
        self.key_mode = key_mode
        self.key_owner = None
        self.key_release = None

    def snapshot(self):
        with self.changed:
            return dict(Counter(self.active.values())), dict(Counter(key for _,key in self.waiters)), self.concurrency

    def resize(self, concurrency):
        with self.changed:
            self.concurrency = concurrency
            self.changed.notify_all()

    def wake(self):
        with self.changed:
            self.changed.notify_all()

    def set_key_mode(self, enabled):
        with self.changed:
            if self.key_mode == enabled:
                return
            self.key_mode = enabled
            owners = set(self.active.values())
            self.key_owner = next(iter(owners)) if enabled and len(owners) == 1 else None
            self.key_release = None
            self.changed.notify_all()

    def expire_key_owner(self, now):
        if self.key_release is not None and now >= self.key_release:
            self.key_owner = self.key_release = None

    def key_status(self):
        with self.changed:
            now = time.monotonic()
            self.expire_key_owner(now)
            return {
                'enabled': self.key_mode, 'key_id': self.key_owner, 'idle_seconds': self.key_idle_seconds,
                'release_in': max(0, int(self.key_release-now+0.999)) if self.key_release is not None else None,
            }

    def eligible(self, ticket, now, budgeted):
        if self.concurrency and len(self.active) >= self.concurrency:
            return False
        if budgeted and ticket[1] in self.active.values():
            return False
        active_keys = set(self.active.values())
        def available(waiter):
            key = waiter[1]
            return key not in active_keys or not self.registry.admission_balance(key)[0]
        if not self.key_mode:
            return next((waiter for waiter in self.waiters if available(waiter)), None) == ticket
        self.expire_key_owner(now)
        if self.key_owner is None:
            # When enabled during concurrent traffic, let the existing batch drain.
            return not self.active and self.waiters[0] == ticket
        key = ticket[1]
        return key == self.key_owner and next(queued for queued in self.waiters if queued[1] == key) == ticket

    @contextmanager
    def slot(self, key, disconnected=lambda:False, *, on_wait=None):
        ticket = (object(), key)
        with self.changed:
            threshold = time.monotonic()-60
            self.recent = defaultdict(deque, ((k,t) for k,t in self.recent.items() if t and t[-1]>threshold))
            budgeted, _ = self.registry.admission_balance(key)
            if (self.concurrency or self.key_mode or budgeted) and (len(self.waiters) >= self.max_queue or
                                     sum(k == key for _, k in self.waiters) >= self.per_key):
                raise GatewayError('网关队列已满，请稍后重试。', 429)
            self.waiters.append(ticket)
            queued = time.monotonic()
        try:
            while True:
                with self.changed:
                    now = time.monotonic()
                    deadline = queued + self.max_wait if self.max_wait is not None else None
                    if not self.registry.enabled(key):
                        raise GatewayError('API Key 已过期或已撤销。', 401)
                    if disconnected():
                        raise ConnectionAbortedError()
                    if deadline is not None and now >= deadline:
                        raise GatewayError('等待网关队列超时，请稍后重试。', 429)
                    budgeted, exhausted = self.registry.admission_balance(key)
                    if exhausted:
                        raise GatewayError('API Key 余额已用完。', 402)
                    if self.eligible(ticket, now, budgeted):
                        recent = self.recent[key]
                        while recent and recent[0]<=now-60:
                            recent.popleft()
                        rpm = self.registry.settings(key)
                        if rpm and len(recent)>=rpm:
                            raise GatewayError('此 API Key 每分钟请求次数已达上限，请稍后重试。', 429)
                        recent.append(now)
                        if len(recent)>600:
                            recent.popleft()
                        if self.key_mode:
                            self.key_owner = key
                            self.key_release = None
                        self.active[ticket] = key
                        break
                    self.changed.wait(min(0.5, deadline-now) if deadline is not None else 0.5)
                if on_wait is not None:
                    on_wait()
        finally:
            with self.changed:
                self.waiters.remove(ticket)
                self.changed.notify_all()
        try:
            yield
        finally:
            with self.changed:
                del self.active[ticket]
                if self.key_mode and not self.active:
                    self.key_owner = key
                    self.key_release = time.monotonic() + self.key_idle_seconds
                self.changed.notify_all()


def peer_disconnected(connection):
    # Messages has no pipelined request. TLS reads cannot use MSG_PEEK.
    if not select.select([connection], [], [], 0)[0]:
        return False
    try:
        connection.setblocking(False)
        return not connection.recv(1)
    except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
        return False
    except OSError:
        return True
    finally:
        connection.settimeout(30)


def read_admin_line(stream):
    line = stream.readline(8193)
    if not line.endswith(b'\n') or len(line)>8192:
        raise ValueError('管理请求格式无效。')
    value = json.loads(line)
    if not isinstance(value,dict):
        raise ValueError('管理请求格式无效。')
    return value


def send_admin(root, request, *, socket_name='admin.sock', timeout=25):
    if len(request)>8192:
        raise ValueError('管理请求过长。')
    try:
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(timeout)
            connection.connect(str(Path(root)/socket_name))
            connection.sendall(request.rstrip(b'\n')+b'\n')
            with connection.makefile('rb') as stream:
                response=stream.readline(6*1024*1024)
    except OSError as error:
        raise ValueError('无法连接 Safe Code API 管理服务。请确认该 VPS 已更新并启动 Safe Code API。') from error
    if not response.endswith(b'\n'):
        raise ValueError('Safe Code API 管理服务未返回完整结果。')
    return json.loads(response)
