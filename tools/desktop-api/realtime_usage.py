"""Observe usage reported by a locally hosted CloudCLI session."""

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading

from desktop_gateway import CODEX_PREFIX, CODEX_SLUG
from pricing import TOKEN_FIELDS

USAGE_FIELDS = (*TOKEN_FIELDS, 'one_hour_cache_writes')


def indexed_session(home, session, provider):
    """Resolve only the dispatched CloudCLI session, never a project or a nearby timestamp."""
    auth = home / '.local/state/safe-code-cloud/auth.db'
    with closing(sqlite3.connect(auth.as_uri() + '?mode=ro', uri=True, timeout=1)) as db:
        rows = db.execute('''SELECT session_id,provider,provider_session_id,jsonl_path
                             FROM sessions WHERE session_id=? LIMIT 2''', (session,)).fetchall()
    if len(rows) == 1 and rows[0][:2] == (session, provider) and rows[0][2]:
        return rows[0][2:]
    return None


def unmetered_usage(summary, covered):
    remainder = {field: max(0, summary.get(field, 0) - covered.get(field, 0)) for field in USAGE_FIELDS}
    remainder['one_hour_cache_writes'] = min(remainder['one_hour_cache_writes'], remainder['cache_creation_input_tokens'])
    return remainder


UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
ROLLOUT = re.compile(r'rollout-.+-(' + UUID.pattern + r')\.jsonl')
LARGE_DATA = re.compile(rb'[a-zA-Z0-9+/=]{4096,}')


@dataclass
class CodexTurn:
    native: str
    turn_id: str
    model: str
    totals: tuple
    calls: list
    images: int
    duration_ms: int

    @property
    def tokens(self):
        return dict(zip(TOKEN_FIELDS, map(sum, zip(*self.calls))))


def _rollout_rows(stream):
    # Keep the event envelope, including call_id and every image marker, without
    # buffering entire base64 images or cutting off the start of a long turn.
    chunk = 128 * 1024
    while line := stream.readline(chunk):
        if not line.endswith(b'\n'):
            compact = bytearray()
            while line:
                if len(compact) <= 4 * chunk:
                    compact.extend(LARGE_DATA.sub(b'...', line))
                if line.endswith(b'\n'):
                    break
                line = stream.readline(chunk)
            if not line:
                return
            if len(compact) > 4 * chunk:
                # A huge ordinary message/tool body carries no token counters.
                if b'"token_count"' in compact[:512] or b'"turn_context"' in compact[:512]:
                    raise ValueError('原生计量记录过大')
                continue
            line = compact
        if any(tag in line[:512] for tag in (b'"task_started"', b'"turn_context"', b'"token_count"',
                                             b'"task_complete"', b'"session_meta"', b'"function_call"',
                                             b'"function_call_output"', b'"image_generation_call"')):
            yield json.loads(line)


def _image_result(payload, pending, generated):
    kind = payload.get('type')
    call = payload.get('call_id') or payload.get('id')
    if not isinstance(call, str) or not 0 < len(call) <= 200 or call in generated:
        return
    if kind == 'function_call':
        name = payload.get('name')
        if (name in ('image_gen__imagegen', 'tools.image_gen__imagegen', 'mcp__image_gen__imagegen')
                or (name == 'imagegen' and payload.get('namespace') in ('image_gen', 'mcp__image_gen'))):
            pending.add(call)
    elif kind == 'function_call_output' and call in pending and not payload.get('is_error'):
        output = payload.get('output')
        if isinstance(output, list):
            images = sum(1 for part in output if isinstance(part, dict) and part.get('type') == 'input_image'
                         and isinstance(part.get('image_url'), str) and part['image_url'])
            if images:
                generated[call] = images
    elif kind == 'image_generation_call' and payload.get('status') == 'completed' and payload.get('result'):
        generated[call] = 1


def codex_turn_usage(home, native, model, dispatch_ms, reported, *, detailed=False, exec_file=None, observed=None):
    """Direct calls have CloudCLI totals. Independent exec calls require a witnessed file identity."""
    if not isinstance(native, str) or not UUID.fullmatch(native) or dispatch_ms is None:
        return None
    try:
        root = home.resolve() / '.codex/sessions'
        prior = observed.get(native) if observed is not None else None
        paths = [prior[0]] if prior else list(root.glob('*/*/*/rollout-*-' + native + '.jsonl'))
        if len(paths) != 1 or paths[0].resolve() != paths[0]:
            return None
        with os.fdopen(os.open(paths[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                return None
            if exec_file and exec_file != (info.st_dev, info.st_ino):
                return None
            # Long-running or interrupted children may remain pending across many polls.
            stamp = (paths[0], info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
            if prior == stamp:
                return None
            turn = _codex_counts(_rollout_rows(stream), native, model, dispatch_ms, reported, bool(exec_file))
            if turn:
                return turn if detailed else (turn.totals, turn.calls)
            if observed is not None:
                observed[native] = stamp
    except (OSError, AttributeError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
        return None


def _codex_counts(rows, native, model, dispatch_ms, reported, independent):
    turn = context = totals = previous = None
    calls = []
    pending, generated = set(), {}
    verified = not independent
    for row in rows:
        payload = row['payload']
        kind = payload.get('type')
        if row['type'] == 'response_item':
            if turn:
                _image_result(payload, pending, generated)
            continue
        if row['type'] not in ('event_msg', 'turn_context', 'session_meta'):
            continue
        when = datetime.fromisoformat(row['timestamp'].replace('Z', '+00:00')).timestamp() * 1000
        if row['type'] == 'session_meta':
            if payload.get('id') != native:
                return None
            if independent:
                # Accept only a new, independent exec, never a resumed/forked history.
                verified = (when >= dispatch_ms and payload.get('source') == 'exec'
                            and payload.get('originator') == 'codex_exec' and not payload.get('forked_from_id'))
            continue
        if when < dispatch_ms:
            if row['type'] == 'event_msg' and kind == 'token_count' and payload.get('info'):
                prev = payload['info']['total_token_usage']
                previous = prev['input_tokens'], prev['output_tokens']
            continue
        if row['type'] == 'turn_context':
            if turn and payload.get('turn_id') == turn:
                if context and payload.get('model') != context:
                    return None
                context = payload.get('model')
            continue
        if kind == 'task_started':
            if turn or not verified or not isinstance(payload.get('turn_id'), str) or not 0 < len(payload['turn_id']) <= 160:
                return None
            turn = payload['turn_id']
            started = when
        elif turn and kind == 'token_count' and payload.get('info'):
            data = payload['info']
            total = data['total_token_usage']
            current = total['input_tokens'], total['output_tokens']
            if current == (totals or previous):  # Rate-limit notifications can repeat the last sample.
                continue
            last = data['last_token_usage']
            raw, output = last['input_tokens'], last['output_tokens']
            read, write = last['cached_input_tokens'], last.get('cache_write_input_tokens', 0)
            if (any(type(n) is not int or not 0 <= n <= 100_000_000 for n in (raw, output, read, write))
                    or any(type(n) is not int or n < 0 for n in current)
                    or read + write > raw or raw > current[0] or output > current[1]
                    or (totals and (totals[0]+raw, totals[1]+output) != current)):
                return None
            # Reasoning tokens are already included in output_tokens.
            calls.append((raw-read-write, output, read, write))
            totals = current
        elif turn and kind == 'task_complete' and payload.get('turn_id') == turn:
            if not calls or not isinstance(context, str) or not CODEX_SLUG.fullmatch(context):
                return None
            if independent:
                # Without CloudCLI, prove the complete cumulative amount from this turn alone.
                if (sum(i+r+w for i, _, r, w in calls), sum(o for _, o, _, _ in calls)) != totals:
                    return None
            elif context != model or (any(reported) and totals != reported):
                return None
            return CodexTurn(native, turn, context, totals, calls, sum(generated.values()), max(0, round(when-started)))
    return None


def _process(proc):
    # starttime (field 22) prevents a recycled PID from inheriting a session.
    fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
    return fields[1], fields[19]


def _claude_process(home, native, proc_root):
    matches = []
    for path in (home / '.claude/sessions').glob('[0-9]*.json'):
        try:
            if not path.stem.isdecimal() or path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
                continue
            row = json.loads(path.read_bytes())
            if row.get('sessionId') != native or str(row.get('pid')) != path.stem:
                continue
            proc = proc_root / path.stem
            if ((proc / 'comm').read_text().strip() == 'claude'
                    and _process(proc)[1] == str(row.get('procStart')) and proc.stat().st_uid == os.geteuid()):
                matches.append(proc)
        except (OSError, ValueError, AttributeError, IndexError, RecursionError):
            continue
    return matches[0] if len(matches) == 1 else None


def _descendants(proc_root, parent):
    # Bash may launch a script that starts many independent codex exec processes.
    # Follow only this Claude process tree. Do not read command lines, prompts or environments.
    todo, visited = [parent], set()
    while todo and len(visited) < 512:
        proc = todo.pop()
        if proc in visited:
            continue
        visited.add(proc)
        for path in (proc / 'task').glob('*/children'):
            try:
                children = path.read_text().split()
            except OSError:
                continue
            for pid in children:
                child = proc_root / pid
                try:
                    if (not pid.isdecimal() or child.stat().st_uid != os.geteuid()
                            or _process(child)[0] != proc.name):
                        continue
                    if (child / 'comm').read_text().strip() == 'codex':
                        yield child
                    else:
                        todo.append(child)
                except (OSError, IndexError, ValueError):
                    continue


def _exec_rollouts(home, native, proc_root=Path('/proc')):
    parent = _claude_process(home, native, proc_root)
    if parent is None:
        return
    root = home.resolve() / '.codex/sessions'
    for proc in _descendants(proc_root, parent):
        for fd in (proc / 'fd').glob('[0-9]*'):
            try:
                path = Path(os.readlink(fd))
                match = ROLLOUT.fullmatch(path.name)
                if not match or path.parents[3] != root or path.resolve() != path:
                    continue
                flags = (proc / 'fdinfo' / fd.name).read_text().split('flags:', 1)[1].split()[0]
                if not int(flags, 8) & os.O_ACCMODE:
                    continue
                stat_fd = fd.stat()
                if (stat.S_ISREG(stat_fd.st_mode) and stat_fd.st_uid == os.geteuid()
                        and os.path.samestat(stat_fd, path.stat())):
                    yield match[1], stat_fd.st_dev, stat_fd.st_ino
            except (OSError, IndexError, ValueError):
                continue


def settle_codex_exec(registry, home, rows, observed=None):
    for row in rows:
        turn = codex_turn_usage(home, row['native'], None, row['dispatch_ms'], None,
                                detailed=True, exec_file=(row['device'], row['inode']), observed=observed)
        if turn:
            model = CODEX_PREFIX + turn.model
            request = dict(model=model, outcome='success', status=200, wait_ms=0, duration_ms=turn.duration_ms)
            registry.record(row['key_id'], model, False, turn.tokens, request=request,
                            codex_turn=turn, pending=row)


def follow_codex_exec(registry, home, stop):
    # Completion can arrive after Desktop detaches or after the gateway restarts.
    # Only revisit files witnessed during an authenticated, live Claude dispatch.
    observed = {}
    while not stop.wait(5):
        try:
            rows = registry.pending_codex_exec()
            for native in observed.keys() - {row['native'] for row in rows}:
                del observed[native]
            settle_codex_exec(registry, home, rows, observed)
        except (OSError, sqlite3.Error):
            logging.getLogger(__name__).warning('Codex 子任务用量暂未结算，稍后自动核对。')


class RealtimeUsage:
    def __init__(self, registry, key_id, home):
        self.registry = registry
        self.key_id = key_id
        self.home = home
        self.exec_files = set()
        self.projects = (home / '.claude/projects').resolve()
        self.lock = threading.Lock()
        self.native = None
        self.transcript = None
        self.offsets = {}
        self.unlogged = 0
        self.samples = {}

    def bind(self, session):
        row = indexed_session(self.home, session, 'claude')
        if not row:
            return
        native, raw_path = row
        if not re.fullmatch(r'[0-9a-fA-F-]{36}', native):
            return
        self.native = native
        # CloudCLI knows the provider UUID as soon as the run starts. Its history
        # index can take several seconds to save the corresponding JSONL path.
        matches = ({Path(raw_path).resolve()} if raw_path else
                   {path.resolve() for path in self.projects.glob('*/' + native + '.jsonl') if path.is_file()})
        matches = {path for path in matches if self.projects in path.parents and path.name == native + '.jsonl'}
        if len(matches) == 1:
            self.native, self.transcript = native, matches.pop()

    def poll(self, session, dispatch_ms):
        with self.lock:
            if self.transcript is None:
                self.bind(session)
            if self.native and (self.home / '.codex').is_dir():
                active = set(_exec_rollouts(self.home, self.native))
                for native, device, inode in active - self.exec_files:
                    self.registry.bind_codex_exec(self.key_id, self.native, dispatch_ms, native, device, inode)
                finished = {item[0] for item in self.exec_files - active}
                if finished:
                    rows = self.registry.pending_codex_exec(self.key_id)
                    settle_codex_exec(self.registry, self.home, [r for r in rows if r['native'] in finished])
                self.exec_files = active
            if self.transcript is not None:
                files = [self.transcript, *(self.transcript.parent / self.native / 'subagents').glob('agent-*.jsonl')]
                samples = {}
                offsets = {}
                for file in files:
                    if file.is_symlink() or self.transcript.parent not in file.resolve().parents:
                        continue
                    try:
                        source = file.open('rb')
                    except FileNotFoundError:
                        continue
                    with source:
                        info = os.fstat(source.fileno())
                        inode, offset = self.offsets.get(file, (info.st_ino, 0))
                        if info.st_ino == inode and offset <= info.st_size:
                            source.seek(offset)
                        position = source.tell()
                        for _ in range(4096):
                            line = source.readline()
                            if not line.endswith(b'\n'):
                                break
                            position = source.tell()
                            self.collect(line, dispatch_ms, samples)
                        offsets[file] = (info.st_ino, position)
                if samples:
                    self.unlogged += self.registry.record_live_usage(self.key_id, self.native, samples)
                    for receipt, counts in samples.items():
                        previous = self.samples.setdefault(receipt, dict.fromkeys(USAGE_FIELDS, 0))
                        for field, count in counts.items():
                            previous[field] = max(previous[field], count)
                self.offsets.update(offsets)
            return self.registry.balance_exhausted(self.key_id)

    def collect(self, line, dispatch_ms, samples):
        try:
            row = json.loads(line)
            if (not isinstance(row, dict) or row.get('type') != 'assistant'
                    or row.get('sessionId') != self.native or row.get('isApiErrorMessage')):
                return
            if datetime.fromisoformat(row['timestamp']).timestamp() * 1000 < dispatch_ms:
                return
            message = row['message']
            identifier, model, usage = message['id'], message['model'], message['usage']
            if (not isinstance(identifier, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,160}', identifier)
                    or not isinstance(model, str) or not re.fullmatch(r'claude-[a-z0-9.-]{1,80}(?:\[1m\])?', model)
                    or not isinstance(usage, dict)):
                return
            counts = {k: usage.get(k, 0) for k in TOKEN_FIELDS}
            if any(type(value) is not int or not 0 <= value <= 100_000_000 for value in counts.values()):
                return
            if not any(counts.values()):
                return
            cache = usage.get('cache_creation')
            one_hour = cache.get('ephemeral_1h_input_tokens', 0) if isinstance(cache, dict) else 0
            counts['one_hour_cache_writes'] = (min(one_hour, counts['cache_creation_input_tokens'])
                                                if type(one_hour) is int and one_hour >= 0 else 0)
            previous = samples.setdefault((identifier, model), {})
            for field, value in counts.items():
                previous[field] = max(value, previous.get(field, 0))
        except (AttributeError, KeyError, TypeError, ValueError, UnicodeError, OverflowError):
            return

    def billed_pending(self):
        with self.lock:
            return self.unlogged

    def covered_usage(self):
        # The caller holds the lock so the sample and the debited balance agree.
        return {field: sum(counts[field] for counts in self.samples.values()) for field in USAGE_FIELDS}

    def take_settlement(self):
        with self.lock:
            covered = self.covered_usage()
            tokens, self.unlogged = self.unlogged, 0
            return tokens, covered
