"""Standalone TLS Messages API for the SafeCode desktop bridge, independent of SSH leases."""
import argparse
import base64
from contextlib import nullcontext
import errno
import fcntl
import hashlib
import hmac
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import select
import socket
import socketserver
import sqlite3
import signal
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
from http.server import ThreadingHTTPServer
from urllib.parse import urlsplit

from claude_usage import codex_subscription, PLUGIN_SOURCE, PluginUsageUnavailable, plugin_subscription
from desktop_gateway import codex_account_models, agent_metadata, CLOUDCLI_SESSION_ID, CLOUDCLI_MODEL_ID, CLOUDCLI_REQUIRED, COUNT_TOKENS_PATH, MAX_MESSAGES_REQUEST, MESSAGES_PATH, CloudCliBackend, CloudCliError, GatewayError, Handler, Manager, diagnostic, gateway_error_text, load_cloudcli_config, binding_directory
from desktop_gateway import (CloudCliKeyRejected, CloudCliWebAuthorizationError, DESKTOP_STOP_PATH, codex_model, canonical_gateway_model,
                             DESKTOP_PERMISSION_MODES, desktop_side_question, IMPORTED_SESSION_NAMESPACE, IMPORTED_SESSIONS_FILE, cloudcli_requires_loopback, verify_cloudcli_agent)
from device_bridge import (DeviceAlreadyBound, DeviceError, DeviceOffline, Devices, OwnerHosts, SSH_DEVICE,
                           paired_device, listed_devices, pairing_lock, read_json, device_service_problem)
from management import ANALYTICS_RANGES, KEY_ID, TOKEN_FIELDS, Capacity, KeyRegistry, RequestQueue, peer_disconnected, premium_notice, read_admin_line, send_admin
from gateway_directory import (DIRECTORY, ISSUE_ADMIN_TIMEOUT, REMOTE_FIELDS, DirectoryError, GatewayDirectory,
                               installed_directory, is_remote_issue)
from pricing import usage_price
from prompt_review import PromptBlocked, PromptReviewer
from realtime_usage import codex_turn_usage, follow_codex_exec, indexed_session, RealtimeUsage, USAGE_FIELDS, unmetered_usage

PUBLIC_ENABLED = 'public-enabled'
PUBLIC_ORIGIN = 'public-origin'
PUBLIC_CONCURRENCY = 'public-concurrency'
GATEWAY_REVISION = 137
REPLY_SUBSCRIPTION_WAIT = 1.5
DESKTOP_HISTORY = '/v1/desktop-history'
DESKTOP_FOLLOWUPS = '/v1/desktop-followups'
PUBLIC_KEY_QUEUE = 'public-key-queue'
PUBLIC_DISABLED_MESSAGE = '请先在 Safe Code 中启用公网网关。'
DEVICE_OFFLINE_MESSAGE = '本机连接暂不可用。请在 Safe Code 恢复设备连接后继续。'
# A shared promotional code, checked only at the gateway.
# Shared with DesktopKeyAccess. These bundled keys deter casual inspection only.
TICKET_ENCRYPTION_KEY = 'f04223626f9a64f32aa618705067a6a04a5d852f8e5b551c944d0b9cd2d7f54d'
TICKET_AUTH_KEY = bytes.fromhex('bf8145e375d11db0fdd2fb0d9734fdda504c5a480fc2eae4a567c1948aa86155')


class PublicManager(Manager):
    # Recovery uses only history supplied to this authenticated, per-key gateway.
    restore_desktop_history = True
    default_cloudcli_auto = True

    def __init__(self, folder, config, *, require_cloudcli=True, review_prompt=None):
        super().__init__(folder, config, require_cloudcli=require_cloudcli, review_prompt=review_prompt)
        self.lock = threading.RLock()
        self.accounting = threading.local()

    def read_codex_usage(self, session, model, dispatch_ms, reported):
        if not CLOUDCLI_SESSION_ID.fullmatch(session) or not (Path.home()/'.codex/sessions').is_dir():
            return None
        native = None
        try:
            if self.cloudcli.agent_capabilities().get('sessionStatus') is True:
                row = agent_metadata(self.cloudcli.config, 'sessions/'+session)
                if row.get('sessionId') != session or row.get('provider') != 'codex':
                    return None
                native = row.get('providerSessionId')
        except CloudCliError as error:
            if error.status != 503 or error.route_reason != 'source_state_unknown':
                return None
        if not native:
            # A successful dispatch can have an unavailable Agent status response.
            # The local provider index is the same one used for live Claude accounting.
            try:
                binding = indexed_session(Path.home(), session, 'codex')
            except (OSError, sqlite3.Error):
                return None
            if not binding:
                return None
            native, _ = binding
        snapshot = codex_turn_usage(Path.home(), native,
                                    model.removeprefix('safecode-codex-'), dispatch_ms, reported, detailed=True)
        if snapshot:
            self.accounting.codex_turn = snapshot
            return snapshot.totals, snapshot.tokens
        return None

    def capture(self, turn_id):
        touched = getattr(self.accounting,'before',None)
        if touched is not None and turn_id not in touched:
            touched[turn_id] = self.turn_usage(turn_id)

    def turn_usage(self, turn_id):
        result = self.completed_usage.get(turn_id)
        if result is not None:
            return result.copy()
        parts = [self.usage[key] for key in self.turn_messages.get(turn_id, ())]
        return {key:sum(part.get(key,0) for part in parts) for key in (*TOKEN_FIELDS, 'one_hour_cache_writes')}

    @staticmethod
    def one_hour_writes(usage):
        cache = usage.get('cache_creation')
        count = cache.get('ephemeral_1h_input_tokens') if isinstance(cache, dict) else None
        return count if type(count) is int and count >= 0 else None

    def count_usage(self, message, turn_id='unbound'):
        with self.lock:
            if isinstance(message.get('model'), str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,80}(?:\[1m\])?', message['model']):
                self.accounting.model = message['model']
            self.capture(turn_id)
            super().count_usage(message,turn_id)
            identity = message.get('id')
            count = self.one_hour_writes(message.get('usage', {}))
            if identity and count is not None:
                previous = self.usage[identity]
                previous['one_hour_cache_writes'] = max(previous.get('one_hour_cache_writes', 0), count)

    def record_result(self, turn_id, usage):
        if not isinstance(usage, dict) or not usage:
            return
        with self.lock:
            self.capture(turn_id)
            super().record_result(turn_id,usage)
            count = self.one_hour_writes(usage)
            if count is None:
                count = sum(self.usage[key].get('one_hour_cache_writes', 0)
                            for key in self.turn_messages.get(turn_id, ()))
            self.completed_usage[turn_id]['one_hour_cache_writes'] = count

    def take_usage(self):
        with self.lock:
            totals = dict.fromkeys((*TOKEN_FIELDS, 'one_hour_cache_writes'), 0)
            pending_turns = {chat.turn_id for chat in self.conversations if chat.pending}
            for turn_id, before in self.accounting.before.items():
                after = self.turn_usage(turn_id)
                for field in totals:
                    totals[field] += after.get(field, 0) - before.get(field, 0)
                if turn_id not in pending_turns:
                    self.clear_turn_usage(turn_id)
            self.accounting.before.clear()
            return totals

    def clear_turn_usage(self, turn_id):
        self.completed_usage.pop(turn_id, None)
        for identity in self.turn_messages.pop(turn_id, ()):
            self.usage.pop(identity, None)

    def finish_conversation_request(self, conversation):
        if hasattr(self.accounting, 'before'):
            self.accounting.finished = self.take_usage()
            if not conversation.pending:
                self.clear_turn_usage(conversation.turn_id)

    def take_metered_usage(self, summary):
        # CloudCLI's final aggregate can arrive before every native record is indexed.
        # Only the uncovered portion falls back to that aggregate.
        if not self.accounting.live_usage:
            return summary, 0
        covered = dict.fromkeys(USAGE_FIELDS, 0)
        metered_tokens = 0
        for meter in self.accounting.live_usage:
            added, observed = meter.take_settlement()
            metered_tokens += added
            for field, count in observed.items():
                covered[field] += count
        return unmetered_usage(summary, covered), metered_tokens


class AdminServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, address, manage):
        self.local_lock = threading.Lock()
        self.manage = manage
        super().__init__(address, AdminHandler)

    def dispatch(self, request):
        # Waiting for another gateway must not block that gateway's own
        # incoming operation when the two gateways manage each other.
        if is_remote_issue(request):
            return self.manage(request)
        with self.local_lock:
            return self.manage(request)


class AdminHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(6)
        try:
            result={'value':self.server.dispatch(read_admin_line(self.rfile))}
        except (ValueError, KeyError, TypeError) as error:
            result={'error':gateway_error_text(str(error))}
        except (OSError, sqlite3.Error):
            result={'error':'Safe Code API 无法读取或保存本机管理数据。'}
        self.wfile.write(json.dumps(result,ensure_ascii=False).encode()+b'\n')



def relay_frp(client, upstream, still_authorized):
    # FRP starts sending only after CONNECT. Check revocation even on an idle stream.
    last_activity = time.monotonic()
    next_check = last_activity + 2
    while True:
        now = time.monotonic()
        if now >= next_check:
            if not still_authorized():
                return
            next_check = now + 2
        if now - last_activity >= 90:
            return
        ready = [client] if client.pending() else []
        readable, _, _ = select.select([client, upstream], [], [], 0 if ready else max(0,next_check-now))
        for source in set(ready + readable):
            data = source.recv(65536)
            if not data:
                return
            destination = upstream if source is client else client
            destination.sendall(data)
            last_activity = time.monotonic()


class PublicHandler(Handler):
    timeout = 12

    def setup(self):
        self.request.settimeout(self.timeout)
        super().setup()

    @property
    def manager(self):
        return self.server.account(self.digest, self.platform, self.device)

    def credential_digest(self):
        value = self.headers.get('Authorization', '')
        token = value[7:] if value.startswith('Bearer ') else self.headers.get('x-api-key', '')
        if not re.fullmatch(r'[A-Za-z0-9_-]{43}', token):
            return None
        return hashlib.sha256(token.encode()).hexdigest()

    def authorized(self):
        digest = self.credential_digest()
        if digest is None:
            return False
        if not self.server.registry.enabled(digest):
            return False
        platform = self.headers.get('X-SafeCode-Platform', 'windows')
        if platform not in ('windows', 'macos'):
            return False
        self.digest, self.platform = digest, platform
        return True

    def safecode_client(self):
        return self.headers.get('X-SafeCode-Client') == 'safecode-desktop'

    def do_GET(self):
        self.device = None
        if self.path == DESKTOP_HISTORY or self.path.startswith(DESKTOP_HISTORY+'/'):
            return self.desktop_history()
        if self.path == DESKTOP_FOLLOWUPS or self.path.startswith(DESKTOP_FOLLOWUPS+'/'):
            return self.desktop_followups()
        if self.path == '/v1/key/balance':
            if not self.server.public_enabled:
                return self.public_disabled()
            if not self.authorized():
                return self.device_error(401, '请提供有效的 SafeCode Key。')
            if not self.safecode_client():
                return self.device_error(403, '请通过 Safe Code 客户端访问。', 'safecode_client_required')
            balance = self.server.registry.balance(self.digest)
            if balance is None:
                return self.device_error(401, '请提供有效的 SafeCode Key。')
            try:
                policy = self.server.registry.model_policy(self.digest)
            except GatewayError:
                return self.device_error(401, '请提供有效的 SafeCode Key。')
            refresh = self.headers.get('X-SafeCode-Refresh-Subscription') == '1'
            if policy and all(map(codex_model, policy)):
                balance['subscription'] = (self.server.refresh_codex_subscription(minimum_interval=15)
                                           if refresh else self.server.codex_subscription)
            else:
                balance['subscription'] = self.server.refresh_subscription(minimum_interval=15) if refresh else self.server.subscription
            return self.reply(200, balance)
        if self.path.partition('?')[0] == '/v1/cloudcli/models':
            self.path = self.path.replace('/v1/cloudcli/', '/v1/', 1)
        if self.path.partition('?')[0] != '/v1/models':
            return self.device_error(404, '找不到请求的接口。', 'unknown_endpoint')
        if not self.server.public_enabled:
            return self.public_disabled()
        if not self.authorized():
            return self.device_error(401, '请提供有效的 SafeCode Key。')
        if not self.safecode_client():
            return self.device_error(403, '请通过 Safe Code 客户端访问。', 'safecode_client_required')
        if self.server.config['cloudcli'] is None:
            return self.backend_required()
        try:
            allowed = self.server.registry.model_policy(self.digest)
            manager = self.manager
            if self.path.partition('?')[2] == 'catalog=web':
                if self.headers.get('X-SafeCode-Key-Check') == '1':
                    verify_cloudcli_agent(manager.cloudcli.config)
                catalog = manager.cloudcli.catalog(allowed, web_desktop=True)
                return self.reply(200, {**catalog, 'cloudcliWebAccountConfigured':
                                        bool(manager.cloudcli.config.get('desktopQuestions'))})
            return self.reply(200, manager.catalog() if allowed is None else manager.cloudcli.catalog(allowed))
        except CloudCliKeyRejected as error:
            return self.device_error(error.status, str(error), 'cloudcli_backend_key_rejected')
        except CloudCliWebAuthorizationError as error:
            return self.device_error(error.status, str(error), error.code)
        except GatewayError as error:
            return self.device_error(error.status, str(error))
        except (OSError, ValueError, TypeError, AttributeError, sqlite3.Error):
            return self.device_error(503, '暂时无法读取 CloudCLI 模型列表。', 'cloudcli_model_catalog_unavailable')

    def desktop_history(self):
        if not self.server.public_enabled:
            return self.public_disabled()
        if not self.authorized():
            return self.device_error(401, '请提供有效的 SafeCode Key。')
        try:
            developer, _ = self.server.registry.desktop_policy(self.digest)
            if not developer:
                if self.path == DESKTOP_HISTORY:
                    return self.reply(200, {'developer': False})
                return self.device_error(403, '此 Key 未启用开发者模式。')
            device = self.headers.get('X-SafeCode-Device')
            proof = self.headers.get('X-SafeCode-Device-Proof')
            binding = self.server.owner_hosts if SSH_DEVICE.fullmatch(device or '') else self.server.devices
            if not binding or not device or not proof:
                return self.device_error(403, '同步历史需要已配对的本机设备。')
            self.device = binding.chat_binding(self.digest, self.platform, device, proof)
            cloud = self.manager.cloudcli
            if not cloud:
                return self.device_error(503, CLOUDCLI_REQUIRED, 'cloudcli_not_configured')
            if not cloud.config.get('desktopQuestions'):
                return self.device_error(503, 'CloudCLI 网页授权不可用。', 'cloudcli_web_auth_unavailable')
            prefetch = self.headers.get('X-SafeCode-History-Prefetch') == '1'
            def running_ids():
                return sorted({row['sessionId'] for row in cloud.running_sessions()
                               if isinstance(row, dict) and isinstance(row.get('sessionId'), str)})
            if self.path == DESKTOP_HISTORY:
                if self.headers.get('X-SafeCode-History-Mirror') == '1':
                    allow_partial = self.headers.get('X-SafeCode-History-Partial') == '1'
                    result = {'developer': True, **cloud.desktop_history_index(mirror=True, allow_partial=allow_partial)}
                    if prefetch:
                        result['deferredSessions'] = running_ids()
                else:
                    result = {'developer': True, 'projects': cloud.desktop_history_index()}
            else:
                path = re.fullmatch(r'/v1/desktop-history/([a-f0-9-]{36})/([a-f0-9-]{36})', self.path)
                if path is None:
                    return self.device_error(404, '找不到该网页会话。')
                if prefetch and path[2] in running_ids():
                    return self.device_error(409, '会话正在工作，完成后再读取历史。')
                result = cloud.desktop_history_export(*path.groups())
            if not self.server.registry.desktop_policy(self.digest)[0]:
                return self.device_error(403, '此 Key 未启用开发者模式。')
            if self.path != DESKTOP_HISTORY:
                # A full transcript can take longer to deliver than a small API reply.
                self.connection.settimeout(60)
            return self.reply(200, result)
        except DeviceOffline:
            return self.device_error(503, '请先恢复本机设备回连。', 'device_offline')
        except DeviceError:
            return self.device_error(403, '同步历史需要已配对的本机设备。')
        except CloudCliWebAuthorizationError as error:
            return self.device_error(error.status, 'CloudCLI 网页授权不可用，请联系网关管理员检查 CloudCLI 网页登录设置。', error.code)
        except CloudCliError as error:
            return self.device_error(error.status, str(error), 'cloudcli_history_read_failed')
        except (OSError, sqlite3.Error):
            return self.device_error(503, '暂时无法同步网页历史。', 'cloudcli_history_read_failed')

    def desktop_followups(self):
        if not self.server.public_enabled:
            return self.public_disabled()
        if not self.authorized():
            return self.device_error(401, '请提供有效的 SafeCode Key。')
        try:
            device = self.headers.get('X-SafeCode-Device')
            proof = self.headers.get('X-SafeCode-Device-Proof')
            binding = self.server.owner_hosts if SSH_DEVICE.fullmatch(device or '') else self.server.devices
            if not binding or not device or not proof:
                return self.device_error(403, '回填后续回复需要已配对的本机设备。')
            self.device = binding.chat_binding(self.digest, self.platform, device, proof)
            cloud = self.manager.cloudcli
            if not cloud:
                return self.device_error(503, CLOUDCLI_REQUIRED, 'cloudcli_not_configured')
            if not cloud.config.get('desktopQuestions'):
                return self.device_error(503, 'CloudCLI 网页授权不可用。', 'cloudcli_web_auth_unavailable')
            developer = self.server.registry.desktop_policy(self.digest)[0]
            if self.path == DESKTOP_FOLLOWUPS:
                result = {'scopes': cloud.desktop_followup_scopes(developer)}
            else:
                scope = self.path.removeprefix(DESKTOP_FOLLOWUPS+'/')
                if not re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', scope):
                    return self.device_error(404, '找不到该桌面会话。')
                result = cloud.desktop_followup_export(scope, developer)
            if not self.server.registry.enabled(self.digest) or developer and not self.server.registry.desktop_policy(self.digest)[0]:
                return self.device_error(403, '此 Key 的回填权限已变更。')
            return self.reply(200, result)
        except DeviceOffline:
            return self.device_error(503, '请先恢复本机设备回连。', 'device_offline')
        except DeviceError:
            return self.device_error(403, '回填后续回复需要已配对的本机设备。')
        except CloudCliWebAuthorizationError as error:
            return self.device_error(error.status, 'CloudCLI 网页授权不可用，请联系网关管理员检查 CloudCLI 网页登录设置。', error.code)
        except CloudCliError as error:
            return self.device_error(error.status, str(error))
        except (OSError, sqlite3.Error):
            return self.device_error(503, '暂时无法读取后续回复。')

    def do_CONNECT(self):
        self.close_connection = True
        if self.path != '/v1/device-frp':
            return self.device_error(404, '找不到请求的接口。')
        if not self.server.public_enabled or not self.authorized() or not self.server.devices:
            return self.device_error(403, '设备授权服务暂不可用。')
        try:
            row = self.server.devices.enrolled(
                self.digest, self.platform, self.headers.get('X-SafeCode-Device'),
                self.headers.get('X-SafeCode-Device-Proof'))
            if row['expires'] <= time.time():
                raise DeviceError('设备连接已过期，请重新连接。')
        except (DeviceError, sqlite3.Error):
            return self.device_error(403, '设备授权服务暂不可用。')
        # The target is fixed by the gateway operator. This is not an HTTP proxy.
        try:
            upstream = socket.create_connection(('127.0.0.1', self.server.frp_port), timeout=4)
        except OSError:
            return self.device_error(503, 'SafeCode 的 FRP 服务暂不可用。')
        with upstream:
            try:
                self.send_response(200)
                self.end_headers()
                upstream.settimeout(10)
                self.connection.settimeout(10)
                relay_frp(self.connection, upstream,lambda: self.device_lease_active(row))
            except OSError:
                pass

    def device_lease_active(self, row):
        try:
            current = self.server.devices.enrolled(self.digest,self.platform,row['id'],
                                                    self.headers.get('X-SafeCode-Device-Proof'))
            return (self.server.public_enabled and current['expires'] > time.time()
                    and self.server.registry.enabled(self.digest))
        except (DeviceError,OSError,sqlite3.Error):
            return False

    def diagnostic_result(self, status, error_type):
        report = super().diagnostic_result(status, error_type)
        if not report or not self.digest:
            return report
        stage = report['stage']
        steer_reason = getattr(self, 'route_conflict', None)
        if steer_reason in ('cloudcli_steer_unsupported', 'cloudcli_steer_unconfirmed', 'cloudcli_steer_connection',
                            'question_ack_timeout'):
            reason = steer_reason
        elif status == 503:
            reason = self.device_failure or report['errorType']
        elif status == 409 and stage == 'session_route':
            reasons = ('question_closing', 'session_unmatched', 'previous_unconfirmed',
                       'source_session_running', 'source_state_unknown', 'side_reply_pending',
                       'question_source_advanced', 'question_reply_unavailable')
            reason = self.route_conflict if self.route_conflict in reasons else 'session_conflict'
        elif status == 409 and stage in ('gateway_validation', 'gateway_queue'):
            reasons = ('permission_mode_missing', 'permission_mode_in_flight', 'permission_mode_mismatch')
            if self.route_conflict in reasons:
                reason = self.route_conflict
            elif stage == 'gateway_validation':
                reason = 'validation_conflict'
            else:
                return report
        else:
            return report
        endpoint = 'count_tokens' if self.path.partition('?')[0] == COUNT_TOKENS_PATH else 'messages'
        logging.getLogger(__name__).warning(
            'SafeCode Desktop %d request=%s endpoint=%s stage=%s reason=%s elapsed_ms=%d',
            status, report['id'], endpoint, stage, reason, report['gatewayMs'])
        return report

    def do_POST(self):
        self.digest = None
        self.device_failure = None
        self.route_conflict = None
        self.device = None
        # Older gateways reject these paths before dispatch instead of running a manual turn in Auto.
        path, separator, query = self.path.partition('?')
        mode = path.removeprefix('/v1/cloudcli/messages/')
        self.desktop_permission = mode if path.startswith('/v1/cloudcli/messages/') and (mode in DESKTOP_PERMISSION_MODES or mode in ('native','cowork')) else None
        if self.desktop_permission is not None:
            self.path = MESSAGES_PATH + separator + query
        elif path in ('/v1/cloudcli/messages', '/v1/cloudcli/messages/count_tokens'):
            self.path = self.path.replace('/v1/cloudcli/', '/v1/', 1)
        if self.path.partition('?')[0] not in (MESSAGES_PATH, COUNT_TOKENS_PATH):
            return self.handle_public()
        with self.request_diagnostic('unknown'):
            self.handle_public()

    def handle_public(self):
        path = self.path.partition('?')[0]
        if path not in (MESSAGES_PATH, COUNT_TOKENS_PATH, DESKTOP_STOP_PATH, '/v1/device-control'):
            return self.device_error(404, '找不到请求的接口。', 'unknown_endpoint')
        if not self.server.public_enabled:
            return self.public_disabled()
        if path == '/v1/device-control':
            return self.device_control()
        device = self.headers.get('X-SafeCode-Device')
        proof = self.headers.get('X-SafeCode-Device-Proof')
        if not self.authorized():
            return self.reject_device_message(401, 'SafeCode API Key 无效或已停用。', 'key_rejected')
        if self.server.config['cloudcli'] is None:
            return self.reject_device_message(503, CLOUDCLI_REQUIRED)
        if self.headers.get('X-SafeCode-Diagnostics') == '1':
            active, waiting, slots = self.server.queue.snapshot()
            diagnostic(backend='cloudcli' if self.server.config['cloudcli'] else 'claude_code',
                       active=min(1000000, sum(active.values())), waiting=min(1000000, sum(waiting.values())),
                       slots=min(1000000, slots))
        if not self.safecode_client() or not device or not proof:
            return self.reject_device_message(403, '请在 Safe Code 完成本机设备配对后发起请求。', 'device_pairing_required')
        diagnostic(stage='device_check')
        binding = self.server.owner_hosts if SSH_DEVICE.fullmatch(device or '') else self.server.devices
        if binding is None:
            return self.reject_device_message(503, '网关的本机连接服务尚未就绪，请联系管理员。',
                                              'device_service_unavailable')
        try:
            self.device = binding.chat_binding(self.digest, self.platform, device, proof)
        except DeviceOffline:
            return self.reject_device_message(503, DEVICE_OFFLINE_MESSAGE, 'device_offline')
        except DeviceAlreadyBound as error:
            return self.reject_device_message(409, str(error), 'device_already_bound')
        except DeviceError:
            return self.reject_device_message(403, '本机设备授权无效。请在 Safe Code 重新验证设备。',
                                              'device_pairing_rejected')
        except (OSError, sqlite3.Error):
            return self.reject_device_message(503, '暂时无法检查本机设备状态，请稍后重试。',
                                              'device_state_unavailable')
        if path == DESKTOP_STOP_PATH:
            self.close_connection = True
            return self.desktop_stop(self.server.account(self.digest, self.platform, self.device, create=False))
        super().handle_messages()

    def verify_admitted_device(self):
        if not self.device:
            raise GatewayError('请在 Safe Code 完成本机设备配对后发起请求。', 403)
        device = self.device['id']
        proof = self.headers.get('X-SafeCode-Device-Proof')
        try:
            if SSH_DEVICE.fullmatch(device):
                if paired_device(self.server.root, self.digest) != device:
                    raise DeviceAlreadyBound('设备绑定已变更')
                self.server.owner_hosts.authenticate(self.digest, self.platform, device, proof)
            else:
                row = self.server.devices.enrolled(self.digest, self.platform, device, proof)
                if row['expires'] <= time.time():
                    raise DeviceOffline('设备连接已超时')
        except DeviceOffline:
            # A rejected device recheck occurs before this request dispatches.
            self.device_failure = 'device_offline'
            diagnostic(stage='device_check')
            raise GatewayError(DEVICE_OFFLINE_MESSAGE, 503) from None
        except DeviceError:
            raise GatewayError('设备授权已失效，请在 Safe Code 重新验证设备。', 403) from None

    def message_error(self, stream, code, error_type, message, *, error_code=None):
        if error_code is None:
            error_code = 'balance_exhausted' if code == 402 else self.device_failure if code == 503 else None
        super().message_error(stream, code, error_type, message, error_code=error_code)

    def reject_device_message(self, status, message, code=None):
        if status == 503 and code in ('device_offline', 'device_service_unavailable', 'device_state_unavailable'):
            self.device_failure = code
        # Read a bounded request before closing TLS so the rejection body reaches the relay.
        try:
            remaining = int(self.headers.get('Content-Length', '0'))
            if not self.headers.get('Transfer-Encoding') and 0 < remaining <= MAX_MESSAGES_REQUEST:
                while remaining:
                    chunk = self.rfile.read(min(remaining, 65536))
                    if not chunk:
                        break
                    remaining -= len(chunk)
        except (ValueError, OSError):
            pass
        return self.device_error(status, message, code)

    def device_error(self, status, message, code=None):
        kind = {400: 'invalid_request_error', 401: 'authentication_error', 403: 'permission_error'}.get(status, 'api_error')
        # Older Desktop builds use these two strings as protocol sentinels.
        legacy = {'device_not_allowed': 'Device control is unavailable for this Key', 'unknown_endpoint': 'Unknown endpoint'}
        text = gateway_error_text(message, status)
        if self.safecode_client() and not self.headers.get('Accept-Language') and code in legacy:
            text = legacy[code]
        error = {'type': kind, 'message': text}
        if code:
            error['code'] = code
        return self.reply(status, {'type': 'error', 'error': error})

    def device_control(self):
        if not self.safecode_client():
            return self.reject_device_message(403, '请通过 Safe Code 客户端配对设备。', 'safecode_client_required')
        authorized = self.authorized()
        if not authorized and self.credential_digest() is None:
            return self.device_error(401, '请提供有效的 SafeCode Key。')
        try:
            request = read_json(self)
            if not authorized:
                digest = self.credential_digest()
                if request.get('action') == 'revoke' and digest and not self.server.registry.has_marker(digest):
                    # No active credential exists. Acknowledge only local teardown, including retries after deletion.
                    return self.reply(200, {'revoked': True})
                return self.device_error(401, '请提供有效的 SafeCode Key。')
            action = request.get('action')
            device = request.get('deviceId')
            if action == 'revoke' and isinstance(device, str) and SSH_DEVICE.fullmatch(device):
                self.server.owner_hosts.revoke(self.digest, self.platform, device, request.get('deviceProof'))
                return self.reply(200, {'revoked':True})
            devices = self.server.devices
            if devices is None:
                return self.device_error(403, '尚未配置专用设备服务。', 'device_not_configured')
            if not devices.permitted(self.digest):
                return self.device_error(403, '此 Key 无法使用设备控制。', 'device_not_allowed')
            if action in ('capability','prepare'):
                problem = device_service_problem(self.server.config)
                if problem:
                    return self.device_error(503, '专用设备服务暂不可用。', problem)
            if action == 'capability':
                return self.reply(200, {'supported': True, 'transport': 'frp', 'httpsTunnel': True, 'port': self.server.frp_port,
                                        'deviceRequired': True})
            if action == 'prepare':
                if request.get('accepted') is not True:
                    raise DeviceError('请先在本机同意远程控制。')
                return self.reply(200, devices.prepare(self.digest, self.platform, request.get('hostname')))
            row = devices.enrolled(self.digest, self.platform, request.get('deviceId'), request.get('deviceProof'),
                                   require_current=action != 'revoke', missing_ok=action == 'revoke')
            if action == 'revoke':
                if row is not None:
                    devices.revoke(row)
                return self.reply(200, {'revoked': True})
            if action == 'verify':
                try:
                    command = devices.configure(row, request.get('username'), request.get('hostKey'))
                except DeviceError:
                    return self.device_error(400, '无法验证网关到本机的 SSH 回连。',
                                             'device_ssh_verification_failed')
                return self.reply(200, {'command':command})
            if action == 'renew':
                devices.renew(row)
                return self.reply(200, {'ready': bool(row['ready'])})
            raise DeviceError('无法识别设备操作。')
        except DeviceAlreadyBound as error:
            return self.device_error(409, str(error), 'device_already_bound')
        except (DeviceError, ValueError, TypeError):
            return self.device_error(400, '无法执行该设备请求。')
        except (OSError, sqlite3.Error):
            return self.device_error(503, '设备控制服务暂不可用。')

    def public_disabled(self):
        self.close_connection = True
        return self.reply(403, {'error': {'type': 'permission_error', 'message': PUBLIC_DISABLED_MESSAGE, 'code': 'public_gateway_disabled'}})

    def backend_required(self):
        return self.device_error(503, CLOUDCLI_REQUIRED, 'cloudcli_not_configured')

    def check_model(self, model):
        model = canonical_gateway_model(model)
        allowed = self.server.registry.model_policy(self.digest)
        if codex_model(model) and not self.server.codex_allowed(self.digest):
            raise CloudCliError('此 API Key 的模型权限不包含 GPT，请联系网关管理员。', 403)
        if allowed is not None and model not in allowed:
            raise CloudCliError('此 API Key 没有使用该模型的权限。', 403)

    def blocked_message(self, requested, message):
        return {'id': 'msg_'+uuid.uuid4().hex, 'type': 'message', 'role': 'assistant',
                'model': requested if isinstance(requested, str) and requested else 'unknown',
                'content': [{'type': 'text', 'text': message}],
                'stop_reason': 'end_turn', 'stop_sequence': None,
                'usage': {'input_tokens': 0, 'output_tokens': 0}}

    def execute_message(self, data, **options):
        if not isinstance(data,dict):
            raise GatewayError('消息请求格式无效。',400)
        if getattr(self, 'desktop_permission', None) is not None:
            if not options.get('session_header'):
                raise GatewayError('切换权限模式时需要提供桌面会话 ID。', 400)
            options['permission_mode'] = self.desktop_permission
        requested = canonical_gateway_model(data.get('model'))
        model = requested if isinstance(requested, str) and CLOUDCLI_MODEL_ID.fullmatch(requested) else 'unknown'
        enqueued = time.monotonic()
        started = None
        record = {'model': model, 'outcome': 'success', 'status': 200, 'wait_ms': 0, 'duration_ms': None}
        diagnostic(stage='gateway_queue')
        try:
            stream = options.get('stream')
            if codex_model(model):
                self.check_model(model)
                if getattr(self, 'desktop_permission', None) == 'cowork':
                    raise CloudCliError('请在 Claude Desktop 的 Code 中新建对话并选择 GPT 模型。', 400)
            if self.server.registry.balance_exhausted(self.digest):
                raise CloudCliError('余额不足。', 402, route_reason='balance_exhausted')
            manager = self.server.account(self.digest, self.platform, self.device, create=False)
            if manager is not None and manager.cloudcli is not None and desktop_side_question(data) is None:
                def authorize_resume(resolved_model):
                    self.verify_admitted_device()
                    self.check_model(resolved_model)
                    if self.server.registry.balance_exhausted(self.digest):
                        raise CloudCliError('余额不足。', 402, route_reason='balance_exhausted')
                resumed = manager.cloudcli.resume_active(data, authorize=authorize_resume, **options)
                if resumed is not None:
                    return resumed
                steered = manager.cloudcli.steer_active(manager, data, authorize=authorize_resume, **options)
                if steered is not None:
                    return steered
                manager.cloudcli.request_previous_stop(data, options.get('session_header'))
            with self.server.queue.slot(self.digest, lambda: peer_disconnected(self.connection),
                                        on_wait=stream.queue_ping if stream is not None else None):
                self.verify_admitted_device()
                started = time.monotonic()
                diagnostic(stage='gateway_validation', waitMs=round((started-enqueued)*1000))
                manager = self.manager
                manager.accounting.before = {}
                manager.accounting.model = model
                manager.accounting.finished = None
                manager.accounting.live_usage = []
                manager.accounting.codex_turn = None
                try:
                    try:
                        encoded = self.headers.get('X-SafeCode-Desktop-User','')
                        user = base64.b64decode(encoded[:512], validate=True).decode() if encoded else ''
                    except (ValueError, UnicodeError):
                        user = ''
                    device = self.device or {}
                    user = user or device.get('username') or device.get('hostname') or self.platform
                    origin = self.server.public_origin
                    gateway = urlsplit(origin).hostname if origin else socket.gethostname()
                    labels = (user, gateway) if (encoded or options.get('session_header') or data.get('metadata')) else None
                    portable = (self.headers.get('X-SafeCode-Portable-History') == '1'
                                and bool(device.get('workspace_machine')))
                    return manager.run({**data, '_safeCodeLabels':labels, '_safeCodePortableHistory':portable},
                                       **options, check_model=self.check_model)
                except PromptBlocked:
                    record.update(outcome='blocked', status=200)
                    raise
                except GatewayError as error:
                    record.update(outcome='limited' if error.status == 402 else 'failed', status=error.status)
                    raise
                except ConnectionAbortedError:
                    record.update(outcome='canceled', status=None)
                    raise
                except Exception:
                    record.update(outcome='failed', status=None)
                    raise
                finally:
                    usage = manager.accounting.finished
                    if usage is None:
                        usage = manager.take_usage()
                    usage, metered_tokens = manager.take_metered_usage(usage)
                    del manager.accounting.live_usage
                    del manager.accounting.before
                    record['wait_ms'] = round((started - enqueued) * 1000)
                    record['duration_ms'] = round((time.monotonic() - started) * 1000)
                    record['model'] = getattr(manager.accounting, 'model', model)
                    self.server.registry.record(self.digest, record['model'],
                                                record['outcome'] not in ('success', 'limited'), usage, request=record,
                                                metered_tokens=metered_tokens, codex_turn=manager.accounting.codex_turn)
        except PromptBlocked as error:
            record.update(outcome='blocked', status=200)
            return self.blocked_message(requested, str(error))
        except GatewayError as error:
            if started is None:
                record.update(status=error.status, outcome='limited' if error.status in (402, 429) else 'canceled')
                if error.status == 402 and not isinstance(error, CloudCliError):
                    raise CloudCliError('余额不足。', 402, route_reason='balance_exhausted') from error
            raise
        except ConnectionAbortedError:
            record.update(outcome='canceled', status=None)
            raise
        except Exception:
            record.update(outcome='failed', status=None)
            raise
        finally:
            if started is None and record['outcome'] != 'success':
                record['wait_ms'] = round((time.monotonic() - enqueued) * 1000)
                try:
                    self.server.registry.record_unadmitted(self.digest, record)
                except sqlite3.Error:
                    self.log_error('Safe Code API could not record request outcome')


class PublicServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, root, config):
        cloudcli = load_cloudcli_config()
        if cloudcli and not ipaddress.ip_address(config['bind']).is_loopback and cloudcli_requires_loopback(cloudcli):
            raise ValueError('直连 CloudCLI 网关不支持共享工作站，并且必须保留已配置的桌面工具审批。')
        self.root, self.config = root, {**config, 'cloudcli': cloudcli}
        self.review_prompt = PromptReviewer(root, cloudcli)
        self.frp_port = config.get('deviceFrpPort')
        if self.frp_port is not None and (type(self.frp_port) is not int or not 1024 <= self.frp_port <= 65535):
            raise ValueError('专用 FRP 控制端口无效。')
        self.devices = Devices(root) if cloudcli and self.frp_port else None
        self.owner_hosts = OwnerHosts(root)
        self.accounts = {}
        self.lock = threading.Lock()
        self.usage_lock = threading.Lock()
        self.reply_subscription_done = None
        self.last_subscription_check = float('-inf')
        self.subscription = {'state': 'unavailable', 'windows': {}}
        self.subscription_path = root/'subscription-snapshot.json'
        try:
            self.subscription = self.subscription_snapshot(json.loads(self.subscription_path.read_text()))
        except (OSError, ValueError):
            pass
        self.codex_usage_lock = threading.Lock()
        self.last_codex_check = float('-inf')
        self.codex_subscription = {}
        self.codex_subscription_path = root/'codex-subscription-snapshot.json'
        try:
            self.codex_subscription = self.subscription_snapshot(json.loads(self.codex_subscription_path.read_text()))
        except (OSError, ValueError):
            pass
        self.registry = KeyRegistry(root, legacy_codex_key=self.config.get('codexAdminKeyId'))
        self.catalog_backend = None
        self.codex_sync_worker = None
        self.next_codex_sync = 0
        self.codex_sync_stop = threading.Event()
        self.registry.prune_requests()
        self.next_log_cleanup = time.monotonic() + 3600
        try:
            concurrency = int((root/PUBLIC_CONCURRENCY).read_text())
        except (FileNotFoundError, ValueError):
            concurrency = 0
        self.queue = RequestQueue(self.registry, concurrency=max(0, concurrency),
                                  key_mode=(root/PUBLIC_KEY_QUEUE).is_file())
        # CLI turns can retain their processes between HTTP requests while awaiting tools.
        self.turns = Capacity(lambda: self.queue.concurrency + 2 if self.queue.concurrency else 0)
        self.webfetch_turns = Capacity(lambda: self.queue.concurrency)
        self.workers = Capacity(lambda: max(24, self.queue.concurrency + self.queue.max_queue + 8))
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(root/'cert.pem', root/'key.pem')
        super().__init__((config['bind'], config['port']), PublicHandler)
        self.directory = GatewayDirectory(root, self.manage, lambda: self.public_enabled)
        if cloudcli:
            threading.Thread(target=follow_codex_exec, args=(self.registry, Path.home(), self.codex_sync_stop),
                             daemon=True, name='codex-exec-usage').start()

    def server_close(self):
        if hasattr(self, 'codex_sync_stop'):
            self.codex_sync_stop.set()
        if hasattr(self, 'directory'):
            self.directory.stop.set()
        super().server_close()

    def process_request(self, request, address):
        if not self.workers.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.workers.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(10)
            with self.tls.wrap_socket(request, server_side=True) as connection:
                self.finish_request(connection, address)
        except (OSError, TimeoutError):
            pass
        finally:
            request.close()
            self.workers.release()

    def service_actions(self):
        # A closed Desktop can leave a CLI waiting for a tool result indefinitely.
        now = time.monotonic()
        if (self.config.get('cloudcli') and now >= self.next_codex_sync
                and not self.codex_sync_stop.is_set()
                and (not self.codex_sync_worker or not self.codex_sync_worker.is_alive())):
            self.next_codex_sync = now + 900
            if self.public_enabled and self.config['cloudcli'].get('desktopQuestions'):
                self.codex_sync_worker = threading.Thread(target=self.sync_codex, daemon=True)
                self.codex_sync_worker.start()
        if now >= self.next_log_cleanup:
            self.next_log_cleanup = now + 3600
            try:
                self.registry.prune_requests()
            except sqlite3.Error:
                pass
        if now < getattr(self, 'next_cleanup', 0):
            return
        self.next_cleanup = now + 30
        with self.lock:
            managers = list(self.accounts.values())
        abandoned = []
        for manager in managers:
            with manager.lock:
                for chat in list(manager.conversations):
                    if not chat.handling and now - chat.last_used > 600:
                        manager.conversations.remove(chat)
                        manager.clear_turn_usage(chat.turn_id)
                        abandoned.append(chat)
        for chat in abandoned:
            chat.close()

    def sync_codex(self):
        # The CloudCLI account supplies the catalog. Each request separately
        # checks the current Key policy, including on resumed and Ultra routes.
        def permitted(_model):
            return (not self.codex_sync_stop.is_set() and self.public_enabled
                    and bool((self.config.get('cloudcli') or {}).get('desktopQuestions')))
        try:
            if permitted(None):
                self.cloudcli_management_backend().sync_codex_catalog(permitted)
        except (GatewayError, OSError, sqlite3.Error, subprocess.SubprocessError, ValueError, TypeError,
                AttributeError, KeyError, RecursionError):
            # No response bodies, upstream credentials or command lines in the journal.
            logging.warning('Codex 模型目录同步失败，已保留原配置。请检查 CLI 登录和 CloudCLI 连接，稍后将自动重试。')

    def codex_allowed(self, digest):
        return (isinstance(digest, str) and KEY_ID.fullmatch(digest) is not None
                and self.registry.codex_allowed(digest))

    def account(self, digest, platform, device=None, *, create=True):
        identity = digest+'-'+platform+('-'+device['id'] if device else '')
        with self.lock:
            if identity not in self.accounts:
                if not create:
                    return None
                folder = self.root/'sessions'/identity
                if device:
                    folder = self.account_folder(digest, platform, device['id'], device.get('workspace_machine'))
                folder.mkdir(mode=0o700, parents=True, exist_ok=True)
                m = PublicManager(folder, {**self.config, 'instance':digest[:32], 'clientPlatform':platform,
                                           'pairedDevice':device}, review_prompt=self.review_prompt)
                m.answer_translator = self.review_prompt.answer_translator
                m.question_translator = self.review_prompt.question_translator
                m.account_footer = lambda model, usage, meter: self.account_footer(digest, model, usage, meter)
                if m.cloudcli:
                    m.cloudcli.parallel = True

                    def attach_usage(meter):
                        meters = getattr(m.accounting, 'live_usage', None)
                        if meters is not None and meter not in meters:
                            meters.append(meter)

                    def open_usage():
                        if not hasattr(m.accounting, 'live_usage'):
                            return None
                        meter = RealtimeUsage(self.registry, digest, Path.home())
                        attach_usage(meter)
                        return meter

                    m.cloudcli.open_live_usage = open_usage
                    m.cloudcli.attach_live_usage = attach_usage
                    m.cloudcli.requires_budget_abort = lambda: self.registry.admission_balance(digest)[0]
                    m.cloudcli.project_bindings = lambda: self.registry.project_bindings(digest)
                    m.cloudcli.desktop_policy = lambda: self.registry.desktop_policy(digest)
                    # Managers survive edits. Check the current model policy for discovery and every dispatch.
                    m.cloudcli.codex_access = lambda: self.codex_allowed(digest)
                    if device and device.get('workspace_machine'):
                        m.cloudcli.desktop_key = digest
                        m.cloudcli.desktop_key_note = lambda: self.registry.key_note(digest)
                        m.cloudcli.portable_sources = lambda: [
                            (key, self.root/'sessions'/f'{key}-{platform}-{anchor}'/'cloudcli-history.sqlite3')
                            for key, anchor in self.registry.desktop_history_sources(platform, device['workspace_machine'])
                            if key != digest]
                m.live_slots = self.turns
                m.webfetch_slots = self.webfetch_turns
                self.accounts[identity] = m
            return self.accounts[identity]

    def account_folder(self, key_id, platform, device, machine):
        anchor = self.registry.desktop_history_device(key_id, platform, machine, device)
        return self.root/'sessions'/f'{key_id}-{platform}-{anchor}'

    @staticmethod
    def subscription_snapshot(sample):
        if (not isinstance(sample, dict) or sample.get('source') != PLUGIN_SOURCE
                or type(sample.get('sampled_at')) is not int or not isinstance(sample.get('windows'), dict)):
            raise ValueError('无效的额度快照。')
        windows = {}
        for key in ('five_hour', 'seven_day'):
            window = sample['windows'].get(key)
            if not isinstance(window, dict):
                continue
            used = window.get('used')
            if type(used) not in (int, float) or not 0 <= used <= 100:
                continue
            windows[key] = {'used': used}
            if type(window.get('resets_at')) is int:
                windows[key]['resets_at'] = window['resets_at']
        if not windows:
            raise ValueError('额度快照缺少有效窗口。')
        return {'state': 'available', 'source': PLUGIN_SOURCE, 'windows': windows, 'sampled_at': sample['sampled_at']}

    def remember_subscription(self, sample):
        value = self.subscription_snapshot(sample)
        previous = self.subscription
        if value['sampled_at'] < previous.get('sampled_at', 0):
            return previous
        if any(previous.get(key) != value.get(key) for key in ('source', 'windows', 'sampled_at')) or not self.subscription_path.is_file():
            try:
                atomic_write(self.subscription_path, json.dumps(value))
            except OSError:
                logging.getLogger(__name__).warning('Claude Usage 额度快照暂时无法写入磁盘。')
        self.subscription = value
        return value

    def cloudcli_management_backend(self):
        with self.lock:
            if self.catalog_backend is None:
                folder = self.root/'model-catalog'
                folder.mkdir(mode=0o700, exist_ok=True)
                self.catalog_backend = CloudCliBackend(folder, self.config['cloudcli'])
            return self.catalog_backend

    def refresh_subscription(self, *, minimum_interval=0):
        if not self.usage_lock.acquire(blocking=False):
            return {**self.subscription, 'state': 'loading'}
        try:
            now = time.monotonic()
            if minimum_interval and now - self.last_subscription_check < minimum_interval:
                return self.subscription
            self.last_subscription_check = now
            try:
                if not (self.config['cloudcli'] or {}).get('desktopQuestions'):
                    raise PluginUsageUnavailable('claude_usage_web_authorization',
                                                 '请在网关设置中授权 CloudCLI 网页账户，再查询 Claude 用量。')
                sample = plugin_subscription(self.cloudcli_management_backend().web_request)
            except PluginUsageUnavailable as error:
                previous = self.subscription if self.subscription.get('source') == PLUGIN_SOURCE and error.keep_previous else {}
                self.subscription = {**previous, 'state': 'stale' if previous.get('windows') else 'unavailable',
                                     'windows': previous.get('windows', {}), 'reason': str(error), 'code': error.code}
            else:
                saved = self.remember_subscription(sample)
                if sample['state'] == 'stale':
                    self.subscription = {**saved, 'state': 'stale', 'reason': sample['reason']}
            return self.subscription
        finally:
            self.usage_lock.release()

    def read_codex_subscription(self):
        return codex_subscription(self.cloudcli_management_backend().web_request)

    def refresh_codex_subscription(self, *, minimum_interval=0):
        if not self.codex_usage_lock.acquire(blocking=False):
            return {**self.codex_subscription, 'state': 'loading'}
        try:
            now = time.monotonic()
            if now - self.last_codex_check < minimum_interval:
                return self.codex_subscription
            self.last_codex_check = now
            try:
                sample = self.subscription_snapshot(self.read_codex_subscription())
            except PluginUsageUnavailable as error:
                previous = self.codex_subscription if error.keep_previous else {}
                self.codex_subscription = {**previous, 'state': 'stale' if previous.get('windows') else 'unavailable',
                                           'windows': previous.get('windows', {}), 'reason': str(error), 'code': error.code}
            else:
                self.codex_subscription = sample
                try:
                    atomic_write(self.codex_subscription_path, json.dumps(sample))
                except OSError:
                    logging.getLogger(__name__).warning('Codex 用量快照保存失败，请检查存储空间。')
            return self.codex_subscription
        finally:
            self.codex_usage_lock.release()

    def subscription_report(self):
        # Keep the original Claude fields for clients that predate multiple providers.
        return {**self.subscription, 'codex': self.codex_subscription} if self.codex_subscription else self.subscription

    def refresh_plan_limits(self, *, minimum_interval=0):
        if not (self.config.get('cloudcli') or {}).get('desktopQuestions') or not codex_account_models():
            self.codex_subscription = {}
            return self.refresh_subscription(minimum_interval=minimum_interval)
        # Independent subscriptions. A missing or slow plugin cannot overwrite the other one.
        worker = threading.Thread(target=self.refresh_codex_subscription,
                                  kwargs={'minimum_interval': minimum_interval}, daemon=True)
        worker.start()
        claude = self.refresh_subscription(minimum_interval=minimum_interval)
        worker.join(timeout=14)
        return {**claude, 'codex': self.codex_subscription or {'state': 'loading', 'windows': {}}}

    def refresh_reply_subscription(self, done):
        try:
            self.refresh_subscription()
        except (OSError, ValueError, sqlite3.Error):
            logging.getLogger(__name__).warning('对话完成后的 Claude 用量查询未能保存。')
        finally:
            done.set()

    def subscription_after_reply(self):
        if not (self.config['cloudcli'] or {}).get('desktopQuestions'):
            return self.subscription
        with self.lock:
            done = self.reply_subscription_done
            if done is None or done.is_set():
                done = self.reply_subscription_done = threading.Event()
                worker = threading.Thread(target=self.refresh_reply_subscription, args=(done,), daemon=True)
                try:
                    worker.start()
                except RuntimeError:
                    done.set()
        done.wait(REPLY_SUBSCRIPTION_WAIT)
        return self.subscription

    def account_footer(self, digest, model, usage, meter=None):
        if codex_model(model):
            done = threading.Thread(target=self.refresh_codex_subscription, kwargs={'minimum_interval': 15}, daemon=True)
            done.start()
            done.join(timeout=REPLY_SUBSCRIPTION_WAIT)
            sample = self.codex_subscription
        else:
            sample = self.subscription_after_reply()
        # The response is saved for replay before the handler posts the charge.
        # Subtract only the part of this turn that the live meter has not billed.
        amount = '暂不可用'
        try:
            with meter.lock if meter is not None else nullcontext():
                balance = self.registry.balance(digest)
                if balance is not None:
                    remaining = balance['remaining_nanos']
                    if remaining is None:
                        amount = '不限额'
                    else:
                        unpaid = unmetered_usage(usage, meter.covered_usage()) if meter is not None else usage
                        cost, _ = usage_price(model, unpaid)
                        nanos = max(0, remaining - cost)
                        amount = '< $0.0001' if 0 < nanos < 100_000 else f'${nanos / 1_000_000_000:.4f}'
        except sqlite3.Error:
            pass

        windows = sample.get('windows', {})
        values = []
        for key, label in (('five_hour', '5 h'), ('seven_day', '7 d')):
            if codex_model(model) and key not in windows:
                continue
            window = windows.get(key, {})
            used = window.get('used')
            reset = window.get('resets_at')
            if type(used) in (int, float) and 0 <= used <= 100 and (not reset or reset > time.time()):
                values.append(f'{label} {int(100 - used + 0.5)}%')
            else:
                values.append(f'{label} 暂无记录')
        quota = ' · '.join(values) if windows else '暂无记录'
        return (f'Key 余额 {amount}', f'账户额度 · {quota}')

    def manage_bound_gateway(self, request, operation):
        target = request.get('gateway_target')
        directory = operation in DIRECTORY
        if directory and 'gateway_target' in request:
            raise ValueError('绑定管理必须在本机网关操作。')
        if not directory and (operation not in REMOTE_FIELDS or not isinstance(target, str)
                              or not re.fullmatch(r'[a-f0-9]{32}', target)):
            raise ValueError('不支持此远程网关操作。')
        connector = 'multi-gateway.sock'
        try:
            if (self.root/connector).is_socket():
                response = send_admin(self.root, json.dumps(request, ensure_ascii=False).encode(), socket_name=connector,
                                      timeout=ISSUE_ADMIN_TIMEOUT if is_remote_issue(request) else 25)
            else:
                response = installed_directory(self.root, request)
                if response is None:
                    response = self.directory.request(request)
        except DirectoryError as error:
            response = {'error': gateway_error_text(str(error), error.status), 'status': error.status}
        except (ImportError, subprocess.TimeoutExpired, OSError, ValueError) as error:
            response = {'error': '多网关服务暂不可用，请检查网关更新和授权连接。', 'status': 503}
        if directory:
            return response
        if 'error' in response:
            raise ValueError(response['error'])
        return response['value']

    def set_imported_sessions(self, key_id, request):
        submitted = request.get('sessions')
        if not isinstance(submitted, list) or len(submitted) > 32:
            raise ValueError('每次最多登记 32 条导入的网页会话。')
        if not self.registry.enabled(key_id):
            raise ValueError('找不到已启用的 Key。')
        bindings = {entry['project_id']: entry['path'] for entry in self.registry.project_bindings(key_id)}
        if submitted:
            self.manage({'action': 'project_catalog'})
        imports = {}
        for item in submitted:
            try:
                project = str(uuid.UUID(item['project']))
                session = str(uuid.UUID(item['session']))
                scope = str(uuid.uuid5(IMPORTED_SESSION_NAMESPACE, f'{project}/{session}'))
                if item['desktop_session'] != f'local_{scope}' or scope in imports or project not in bindings:
                    raise ValueError()
            except (AttributeError, KeyError, TypeError, ValueError):
                raise ValueError('请提供已绑定项目的有效桌面导入清单。') from None
            try:
                self.catalog_backend.verify_imported_session(project, bindings[project], session)
            except CloudCliError as error:
                raise ValueError(str(error)) from None
            imports[scope] = {'project': project, 'session': session}
        with pairing_lock(self.root, key_id):
            device = paired_device(self.root, key_id)
            if not device or device != request.get('deviceId') or not re.fullmatch(r'[a-zA-Z0-9_-]{1,128}', device):
                raise ValueError('请刷新后选择已配对的 Mac。')
            machine = None
            if SSH_DEVICE.fullmatch(device):
                try:
                    _, _, _, login = self.owner_hosts.identity(device)
                    machine = self.owner_hosts.workspace_machine(device, 'macos', login)
                except DeviceError:
                    raise ValueError('请重新连接已配对的 Mac 后再同步。') from None
            elif self.devices is not None:
                machine = self.devices.workspace_machine(key_id, 'macos', device)
            account = self.account_folder(key_id, 'macos', device, machine)
            account.mkdir(mode=0o700, parents=True, exist_ok=True)
            atomic_write(account/IMPORTED_SESSIONS_FILE, json.dumps(imports))
        return {'count': len(imports)}

    def has_directory_identity(self):
        if (self.root/'gateway-directory'/'registered').is_file() or (self.root/'multi-gateway.sock').is_socket():
            return True
        try:
            return Path('/var/lib/safe-code-mg-connector/identity.json').is_file()
        except PermissionError:
            return False

    def require_issue_service(self):
        if self.config['cloudcli'] is None:
            raise ValueError(CLOUDCLI_REQUIRED)
        if self.devices is None or device_service_problem(self.config):
            raise ValueError('设备服务尚未就绪，请先在网关设置中运行故障修复。')

    def prepare_binding(self, proof, *, creating):
        if not isinstance(proof, dict):
            raise ValueError('请先更新 Safe Code 客户端和网关，再重新生成绑定码。')
        origin = validate_origin(proof.get('origin'))
        if creating:
            self.require_issue_service()
            self.registry.check_issue()
            # Exercise the real ticket encoder without registering a credential.
            encode_ticket(origin, certificate_pin(self.root), '')
        with self.lock:
            if proof.get('pin') != certificate_pin(self.root) or proof.get('port') != self.server_address[1]:
                raise ValueError('网关证书或端口已变化，请重新连接网关后重试。')
            saved = self.public_origin
            if not saved:
                url = urlsplit(origin)
                try:
                    address = ipaddress.ip_address(url.hostname)
                except ValueError:
                    raise ValueError('未识别到网关公网地址，请检查服务器公网连接后重试。') from None
                if (not address.is_global or address.is_multicast or '%' in url.hostname
                        or getattr(address, 'ipv4_mapped', None) or (url.port or 443) != self.server_address[1]):
                    raise ValueError('未能确认网关公网地址，请检查公网连接后重试。')
                atomic_write(self.root/PUBLIC_ORIGIN, origin)
            if self.public_origin.rstrip('/') != origin:
                raise ValueError('公网地址已变化，请重新连接网关后重试。')
            return {'origin': origin}

    def manage(self, request):
        operation = request.get('action')
        if operation == 'public_status':
            status = {'enabled': self.public_enabled, 'backend': 'cloudcli' if self.config['cloudcli'] else 'unconfigured',
                      'gatewayRevision': GATEWAY_REVISION,
                      'cloudcliWebAccountConfigured': bool((self.config['cloudcli'] or {}).get('desktopQuestions'))}
            if status['enabled'] and self.has_directory_identity():
                status['bindingRegistered'] = True
                if not self.public_origin:
                    status['bindingOriginMissing'] = True
            if status['enabled'] and request.get('runtime') is True:
                active, waiters, concurrency = self.queue.snapshot()
                status.update(active=sum(active.values()), waiting=sum(waiters.values()),
                              concurrency=concurrency, concurrency_text=str(concurrency), queue_limit=self.queue.max_queue,
                              subscription=self.subscription_report())
            return status
        if operation == 'enable_public':
            if request.get('accepted') is not True:
                raise ValueError(PUBLIC_DISABLED_MESSAGE)
            if self.config['cloudcli'] is None:
                raise ValueError(CLOUDCLI_REQUIRED)
            (self.root/PUBLIC_ENABLED).touch(mode=0o600, exist_ok=True)
            return self.manage({'action': 'public_status'})
        if not self.public_enabled:
            raise ValueError(PUBLIC_DISABLED_MESSAGE)
        if operation in ('multi.create', 'binding_save') and 'gateway_target' not in request:
            request = request.copy()
            creating = operation == 'multi.create'
            try:
                result = self.prepare_binding(request.pop('binding', None), creating=creating)
            except (OSError, sqlite3.Error) as error:
                raise ValueError('网关签发检查未通过，请检查存储和服务状态后重试。未消耗激活次数。') from error
            except ValueError as error:
                raise ValueError(f'网关签发检查未通过。{error} 未消耗激活次数。') from error
            if not creating:
                return result
        if operation in DIRECTORY or 'gateway_target' in request:
            return self.manage_bound_gateway(request, operation)
        if operation == 'codex_login_complete':
            if not (self.config.get('cloudcli') or {}).get('desktopQuestions'):
                return {'scheduled': False}
            self.next_codex_sync = 0
            return {'scheduled': True}
        if operation == 'set_key_queue':
            enabled = request.get('enabled')
            if type(enabled) is not bool:
                raise ValueError('请选择是否开启 API 排队。')
            with self.lock:
                if enabled:
                    atomic_write(self.root/PUBLIC_KEY_QUEUE, '1\n')
                else:
                    (self.root/PUBLIC_KEY_QUEUE).unlink(missing_ok=True)
                self.queue.set_key_mode(enabled)
                return self.queue.key_status()
        if operation == 'set_prompt_review':
            with self.lock:
                return self.review_prompt.update(request, atomic_write)
        if operation in ('model_catalog', 'project_catalog'):
            if self.config['cloudcli'] is None:
                raise ValueError(CLOUDCLI_REQUIRED)
            backend = self.cloudcli_management_backend()
            if operation == 'project_catalog':
                if not self.config['cloudcli'].get('desktopQuestions'):
                    raise ValueError('请先在网关中接入 CloudCLI 网页账户。')
                try:
                    return {'projects': backend.managed_projects()}
                except CloudCliError as error:
                    raise ValueError(str(error)) from None
            try:
                result = {'models': backend.managed_models()}
            except CloudCliError as error:
                raise ValueError(str(error)) from None
            # This is the editor catalog for both new and existing Keys.
            # Never expose credential, provider or project data through it.
            if self.config['cloudcli'].get('desktopQuestions'):
                try:
                    choices = backend.codex_choices(access=lambda: True)
                except CloudCliError:
                    choices = {}
                result['models'][:0] = [{'id': row['id'], 'name': row['display_name']}
                                        for row in choices.values()]
            return result
        if operation == 'list' and request.get('analytics') == 'plan_limits':
            # One management round trip for stock checks. No Key or request history.
            return {'gateway_revision': GATEWAY_REVISION,
                    'subscription': self.refresh_plan_limits(minimum_interval=60),
                    'model_catalog': self.manage({'action': 'model_catalog'})}
        if operation == 'refresh_subscription':
            return self.refresh_plan_limits()
        if operation == 'set_concurrency':
            concurrency = request.get('concurrency')
            try:
                if isinstance(concurrency, str) and re.fullmatch(r'0|[1-9][0-9]*', concurrency):
                    concurrency = int(concurrency)
                if type(concurrency) is not int or concurrency < 0:
                    raise ValueError()
            except ValueError:
                raise ValueError('处理槽位必须是非负整数，0 表示不限。') from None
            with self.lock:
                atomic_write(self.root/PUBLIC_CONCURRENCY, str(concurrency))
                self.queue.resize(concurrency)
            return {'concurrency': concurrency, 'concurrency_text': str(concurrency)}
        if operation == 'set_origin':
            origin = validate_origin(request.get('origin'))
            with self.lock:
                atomic_write(self.root/PUBLIC_ORIGIN, origin)
            return self.manage({'action': 'settings'})
        if operation == 'settings':
            bind, port = self.server_address[:2]
            address = ipaddress.ip_address(bind)
            public_ip = self.config.get('publicIp')
            if not public_ip and address.is_global and not address.is_multicast:
                public_ip = bind
            active, waiting, _ = self.queue.snapshot()
            return {'bind': bind, 'port': port, 'publicIp': public_ip, 'origin': self.public_origin,
                    'busy': bool(active or waiting)}
        if operation=='list':
            active, waiters, concurrency = self.queue.snapshot()
            keys = self.registry.list(include_project_bindings=request.get('include_project_bindings') is True)
            bindings = listed_devices(self.root, (key['id'] for key in keys))
            for key in keys:
                key['active_count'] = active.get(key['id'], 0)
                key['active'] = bool(key['active_count'])
                key['waiting'] = waiters.get(key['id'],0)
                key['bound_device'] = bindings.get(key['id'])
            result = {'keys':keys,'origin':self.public_origin,
                      'activation_required':False,
                      'extra_key_notice':premium_notice() if any(key['enabled'] for key in keys) else None,
                      'can_delete_revoked_keys': True, 'key_policy_supported': True,
                      'project_bindings_supported': bool((self.config['cloudcli'] or {}).get('desktopQuestions')),
                      'desktop_policy_supported': bool((self.config['cloudcli'] or {}).get('desktopQuestions')),
                      'codex_policy_supported': False,  # Hide the legacy exclusive grant on pre-120 editors.
                      'device_service_problem': device_service_problem(self.config),
                      'billing': {'cost_nanos': sum(key['cost_nanos'] for key in keys),
                                  'unpriced_tokens': sum(key['unpriced_tokens'] for key in keys)},
                      'active':bool(active),'active_count':sum(active.values()),'waiting':sum(waiters.values()),
                      'concurrency':concurrency,'concurrency_text':str(concurrency),'queue_limit':self.queue.max_queue,
                      'wait_limit':self.queue.max_wait,
                      'key_queue':self.queue.key_status(), 'prompt_review':self.review_prompt.status()}
            if request.get('details') is True:
                result.update(self.registry.overview(), recent=self.registry.recent_requests())
                result['subscription'] = self.subscription_report()
                period = request.get('analytics')
                if isinstance(period, str) and period in ANALYTICS_RANGES:
                    result['analytics'] = self.registry.analytics(period)
            return result
        if operation in ('issue','update'):
            note, rpm = request.get('note',''), request.get('rpm',0)
            if not isinstance(note,str) or len(note)>120 or type(rpm) is not int or not 0<=rpm<=600:
                raise ValueError('备注限 120 字，请求频率应为 0 到 600 次/分。')
            budget = request.get('budget_cents')
            if budget is not None and (type(budget) is not int or not 0 <= budget <= 100_000_000):
                raise ValueError('累计额度应为 0 到 1,000,000 美元，最多两位小数。')
            settings = {'budget_nanos': None if budget is None else budget * 10_000_000} if 'budget_cents' in request else {}
            if 'codex_access' in request:
                raise ValueError('GPT 已改为按模型授权，请刷新网关管理，在「模型管理」中设置此 Key 的权限。')
            for field in ('developer_mode', 'raw_messages'):
                if field in request:
                    if type(request[field]) is not bool:
                        raise ValueError('请选择有效的开发者模式设置。')
                    if request[field] and not (self.config['cloudcli'] or {}).get('desktopQuestions'):
                        raise ValueError('CloudCLI 网页接入尚未启用。')
                    settings[field] = request[field]
            if operation == 'issue' and settings.get('raw_messages') and not settings.get('developer_mode'):
                raise ValueError('请先启用开发者模式。')
            if 'expires_at' in request:
                expiry = request['expires_at']
                if expiry is not None and (type(expiry) is not int or not 1 <= expiry <= 253402300799):
                    raise ValueError('请选择有效的失效时间。')
                settings['expires_at'] = expiry
            if 'allowed_models' in request:
                models = request['allowed_models']
                if models is not None:
                    if (not isinstance(models, list) or not models or
                            any(not isinstance(model, str) or not CLOUDCLI_MODEL_ID.fullmatch(model) for model in models)):
                        raise ValueError('请至少选择一个允许使用的模型。')
                    models = json.dumps(list(dict.fromkeys(models)), separators=(',', ':'))
                settings['allowed_models'] = models
            if 'project_bindings' in request:
                submitted = request['project_bindings']
                if not isinstance(submitted, list) or len(submitted) > 16:
                    raise ValueError('每个 Key 最多绑定 16 个 CloudCLI 项目。')
                bindings = {}
                if submitted:
                    projects = {entry['project_id']: entry for entry in
                                self.manage({'action': 'project_catalog'})['projects']}
                    used_projects = set()
                    for item in submitted:
                        directory = binding_directory(item.get('directory')) if isinstance(item, dict) else None
                        if directory is None or not isinstance(item.get('project_id'), str):
                            raise ValueError('请选择 CloudCLI 项目并填写 Windows 或 Mac 的 Code 工作目录绝对路径。')
                        project_id = item['project_id']
                        if directory in bindings or project_id in used_projects or project_id not in projects:
                            raise ValueError('项目或本机目录重复，或者项目已归档，请重新选择。')
                        project = projects[project_id]
                        path = Path(project['path'])
                        if not path.is_dir() or path.resolve() != path:
                            raise ValueError('CloudCLI 项目目录不可用。')
                        bindings[directory] = {**project, 'directory': str(directory)}
                        used_projects.add(project_id)
                settings['project_bindings'] = json.dumps(list(bindings.values()), ensure_ascii=False) if bindings else None
            if operation=='issue':
                self.require_issue_service()
                origin = self.public_origin or request.get('origin')
                if not origin:
                    raise ValueError('无法识别 VPS 的公网 IP，请从 Safe Code 的 SSH 会话创建密钥。')
                ticket, key_id = make_key(self.root,origin)
                self.registry.issue(key_id, note.strip(), rpm, **settings)
                return {'id':key_id,'ticket':ticket}
        key_id = request.get('id','')
        if not isinstance(key_id,str) or not KEY_ID.fullmatch(key_id):
            raise ValueError('Key ID 无效。')
        if operation == 'set_imported_sessions':
            return self.set_imported_sessions(key_id, request)
        if operation=='usage':
            return {'models':self.registry.usage(key_id), 'recent':self.registry.recent_requests(key_id)}
        if operation=='update':
            self.registry.update(key_id,note.strip(),rpm,**settings)
        elif operation == 'unbind':
            expected = request.get('deviceId')
            if not isinstance(expected, str) or not expected:
                raise ValueError('请刷新列表后选择要解绑的设备。')
            with pairing_lock(self.root, key_id):
                current = paired_device(self.root, key_id)
                if current is not None and current != expected:
                    raise ValueError('设备绑定已变更，请刷新列表后重试。')
                if current is not None:
                    devices = self.devices
                    if devices is None and (self.root/'device-bridge.sqlite3').exists():
                        devices = Devices(self.root)
                    if devices is not None:
                        devices.clear_pairings(key_id)
                    for path in (self.root/'ssh-devices').glob(key_id+'-ssh-*'):
                        if SSH_DEVICE.fullmatch(path.name[len(key_id)+1:]):
                            path.unlink(missing_ok=True)
        elif operation=='revoke':
            with pairing_lock(self.root, key_id):
                self.registry.revoke(key_id)
                devices = self.devices
                if devices is None and (self.root/'device-bridge.sqlite3').exists():
                    devices = Devices(self.root)
                if devices is not None:
                    devices.clear_pairings(key_id)
        elif operation == 'delete':
            self.registry.delete(key_id)
        else:
            raise ValueError('未知 Safe Code API 管理操作。')
        self.queue.wake()
        return {'id':key_id}

    @property
    def public_enabled(self):
        return (self.root/PUBLIC_ENABLED).is_file()

    @property
    def public_origin(self):
        try:
            return (self.root/PUBLIC_ORIGIN).read_text()
        except FileNotFoundError:
            return self.config.get('publicOrigin', '')

def open_public_server(root, config):
    port = config['port']
    automatic = config.get('autoPort', 45143) == port and not ipaddress.ip_address(config['bind']).is_loopback
    automatic = automatic and not config.get('publicOrigin') and not (root/PUBLIC_ORIGIN).exists()
    candidates = [*range(port, min(port + 10, 65535) + 1), 0] if automatic else [port]
    for candidate in candidates:
        try:
            server = PublicServer(root, {**config, 'port': candidate})
        except OSError as error:
            if error.errno != errno.EADDRINUSE or candidate == candidates[-1]:
                raise
            continue
        actual_port = server.server_port
        if actual_port != port:
            try:
                atomic_write(root/'config.json', json.dumps({**config, 'port': actual_port, 'autoPort': actual_port}))
            except BaseException:
                server.server_close()
                raise
        return server


def configure_port(root, expected_port, port, *, check_available=True):
    if not 1024 <= port <= 65535:
        raise ValueError('监听端口必须是 1024 到 65535 之间的整数。')
    path = root/'config.json'
    config = json.loads(path.read_text())
    if config['port'] != expected_port:
        raise ValueError('监听端口已变更，请重新读取网关状态。')
    if check_available:
        try:
            with socket.socket() as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind((config['bind'], port))
        except OSError as error:
            raise ValueError('新端口无法监听，可能已被其他服务占用。') from error
    config['port'] = port
    atomic_write(path, json.dumps(config))


def atomic_write(path, content):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as temp:
        staged = Path(temp.name)
        try:
            temp.write(content)
            temp.flush()
            os.fsync(temp.fileno())
            staged.replace(path)
        finally:
            staged.unlink(missing_ok=True)


def validate_origin(origin):
    try:
        if not isinstance(origin, str) or len(origin) > 400 or not re.fullmatch(r'https://[^\s/\\?#@]+/?', origin):
            raise ValueError()
        url = urlsplit(origin)
        if not url.hostname or url.port == 0 or url.netloc.endswith(':'):
            raise ValueError()
    except ValueError:
        raise ValueError('请输入 HTTPS 公网地址及端口，地址中不能包含路径或凭据。')
    return origin.rstrip('/')


def certificate_pin(root):
    cert = ssl.PEM_cert_to_DER_cert((root/'cert.pem').read_text())
    return hashlib.sha256(cert).hexdigest()


def make_key(root, origin):
    origin = validate_origin(origin)
    key = secrets.token_urlsafe(32)
    return encode_ticket(origin, certificate_pin(root), key), hashlib.sha256(key.encode()).hexdigest()


def encode_ticket(origin, pin, key):
    payload = json.dumps({'url':origin, 'pin':pin, 'key':key},
                         separators=(',', ':')).encode()
    iv = secrets.token_bytes(16)
    try:
        cipher = subprocess.run(
            ['/usr/bin/openssl', 'enc', '-aes-256-cbc', '-K', TICKET_ENCRYPTION_KEY, '-iv', iv.hex()],
            input=payload, capture_output=True, check=True, timeout=5,
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError('无法加密接入 Key，请检查 VPS 的 OpenSSL。') from error
    body = iv + cipher
    tag = hmac.digest(TICKET_AUTH_KEY, b'sc2.' + body, 'sha256')
    return 'sc2.' + base64.urlsafe_b64encode(body + tag).decode().rstrip('=')


def issue(root, origin, output):
    if not (root/PUBLIC_ENABLED).is_file():
        raise ValueError(PUBLIC_DISABLED_MESSAGE)
    ticket,digest=make_key(root,origin)
    with output.open('x') as file:
        try:
            os.fchmod(file.fileno(),0o600)
            file.write(ticket+'\n')
            file.flush()
            KeyRegistry(root).issue(digest)
        except BaseException:
            output.unlink(missing_ok=True)
            raise
    print('Key ID:',digest)


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('--state',type=Path,required=True)
    cmds=parser.add_subparsers(dest='command',required=True)
    cmds.add_parser('serve')
    cmds.add_parser('admin')
    cmds.add_parser('bind-ssh-device')
    configure = cmds.add_parser('configure-port')
    configure.add_argument('expected_port', type=int)
    configure.add_argument('port', type=int)
    configure.add_argument('--rollback', action='store_true')
    create=cmds.add_parser('issue')
    create.add_argument('origin')
    create.add_argument('output',type=Path)
    create.add_argument('--prompt-activation', action='store_true', help=argparse.SUPPRESS)  # Older launchers.
    cmds.add_parser('revoke').add_argument('key_id')
    args=parser.parse_args()
    if args.command=='issue':
        try:
            issue(args.state,args.origin,args.output)
        except ValueError as error:
            parser.exit(1, gateway_error_text(str(error))+'\n')
    elif args.command=='revoke':
        if not re.fullmatch('[a-f0-9]{64}',args.key_id):parser.error('Key ID 无效。')
        KeyRegistry(args.state).revoke(args.key_id)
    elif args.command=='bind-ssh-device':
        import sys
        try:
            options = json.loads(sys.stdin.buffer.read(4096))
            binding = OwnerHosts(args.state).bind(options['keyId'], options['hostClientId'], options['hostname'])
            print(json.dumps({'value':binding}))
        except DeviceAlreadyBound as error:
            print(json.dumps({'error':gateway_error_text(str(error))},ensure_ascii=False))
        except (OSError, ValueError, KeyError, TypeError):
            print(json.dumps({'error':'无法将 Key 绑定到已验证的本机远程控制，请重新验证该设备。'}))
    elif args.command=='admin':
        import sys
        try:
            raw = sys.stdin.buffer.readline(8193)
            request = json.loads(raw)
            timeout = ISSUE_ADMIN_TIMEOUT + 2 if is_remote_issue(request) else 25
            response = send_admin(args.state, raw, timeout=timeout)
            print(json.dumps(response,ensure_ascii=False))
        except (ValueError,OSError) as error:
            print(json.dumps({'error':gateway_error_text(str(error))},ensure_ascii=False))
    elif args.command == 'configure-port':
        try:
            configure_port(args.state, args.expected_port, args.port, check_available=not args.rollback)
        except (ValueError, OSError) as error:
            parser.exit(1, gateway_error_text(str(error))+'\n')
    else:
        with (args.state/'gateway.lock').open('a') as guard:
            fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with open_public_server(args.state,json.loads((args.state/'config.json').read_text())) as server:
                admin_socket=args.state/'admin.sock'
                admin_socket.unlink(missing_ok=True)
                with AdminServer(str(admin_socket), server.manage) as admin:
                    admin_socket.chmod(0o600)
                    worker=threading.Thread(target=admin.serve_forever,daemon=True)
                    worker.start()
                    receipt_stop = threading.Event()
                    receipts = threading.Thread(target=server.registry.flush_premium_receipts, args=(receipt_stop,), daemon=True)
                    receipts.start()
                    signal.signal(signal.SIGTERM,lambda *_:threading.Thread(target=server.shutdown,daemon=True).start())
                    try:
                        server.serve_forever()
                    finally:
                        receipt_stop.set()
                        admin.shutdown()
                        admin_socket.unlink(missing_ok=True)
                        for manager in server.accounts.values():manager.close()
