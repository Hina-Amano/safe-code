#!/usr/bin/env python3
"""Claude Desktop Messages API → 现有 VPS 桥接守护进程 → 原版 Claude Code。

模型请求由远端 claude 进程发出。桥接服务不读取上游模型密钥。
状态、会话及正文只在工作用户范围内；HTTP 仅回环监听，需独立随机 token。
"""
import argparse
import base64
import binascii
import copy
from collections import Counter
from contextlib import contextmanager, closing, nullcontext, suppress
from itertools import groupby
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
import fcntl
import hashlib
import hmac
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import queue
import re
import select
import sqlite3
import signal
import shlex
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import urlsplit
from weakref import WeakValueDictionary

MAX_REQUEST = 8 * 1024 * 1024
MAX_MESSAGES_REQUEST = 64 * 1024 * 1024
MAX_CLOUDCLI_REPLY = 32 * 1024 * 1024
# CloudCLI's multipart parser rejects a file when it reaches the limit.
MAX_CLOUDCLI_ATTACHMENT = 10 * 1024 * 1024 - 1
CLOUDCLI_SSE_PING_INTERVAL = 15
API_ONLY_TURN_RUNNING = '上一轮仍在 CloudCLI 中执行。请等待完成后在本对话重试；如需立即停止，请在 CloudCLI 中停止上一轮。'
BACKGROUND_RUNNING_NOTICE = '后台任务仍在运行，后续进度会在本对话更新'
DESKTOP_STEER_UNCONFIRMED = 'CloudCLI 尚未确认是否收到这条引导。请先在原会话核对，再决定是否重发。'
CLOUDCLI_START_TIMEOUT = 120
CLOUDCLI_DECISION_ACK_TIMEOUT = 120
CLOUDCLI_SETUP_SECONDS = 30
CLOUDCLI_HISTORY_LIMIT = 4 * 1024 * 1024
MESSAGES_PATH = '/v1/messages'
COUNT_TOKENS_PATH = MESSAGES_PATH + '/count_tokens'
MODEL = re.compile(r'^(?:claude-[a-z0-9]+(?:-[a-z0-9]+)*|fable|opus|sonnet|haiku)(?:\[1m\])?$')
EFFORTS = {'low', 'medium', 'high', 'xhigh', 'max'}
EFFORT_ORDER = ('low', 'medium', 'high', 'xhigh', 'max')
CLOUDCLI_EFFORTS = EFFORTS | {'ultracode'}
CLOUDCLI_MODEL_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}(?:\[1m\])?')
CLAUDE_MODEL_FAMILIES = ('opus', 'sonnet', 'haiku', 'fable', 'mythos')
CLOUDCLI_MODEL_SELECTORS = ('default', 'best', 'opusplan')
DESKTOP_MODEL_ALIAS_PREFIX = 'safecode-cloudcli-'
DESKTOP_CONTEXT_MODEL_PREFIX = 'safecode-cloudcli-context-1m/'
DESKTOP_ULTRACODE_PREFIX = 'safecode-ultracode/'
CODEX_PREFIX = 'safecode-codex-'
CODEX_DESKTOP_PREFIX = 'safecode-claude-desktop/'
CODEX_ULTRA_PREFIX = 'safecode-codex-ultra/'
CODEX_DESKTOP_ULTRA_PREFIX = 'safecode-claude-desktop-ultra/'
CODEX_EFFORTS = EFFORT_ORDER + ('ultra',)
CODEX_SLUG = re.compile(r'gpt-[a-z0-9][a-z0-9.-]{0,79}')


def codex_model(model):
    return isinstance(model, str) and model.startswith((CODEX_PREFIX, CODEX_DESKTOP_PREFIX, CODEX_DESKTOP_ULTRA_PREFIX))


def canonical_gateway_model(model):
    # Desktop uses a client route. Keep permissions, accounting and dispatch on the actual model ID.
    if isinstance(model, str) and model.startswith(CODEX_DESKTOP_ULTRA_PREFIX):
        return CODEX_PREFIX+'gpt-'+model.removeprefix(CODEX_DESKTOP_ULTRA_PREFIX)
    if isinstance(model, str) and model.startswith(CODEX_ULTRA_PREFIX):
        return CODEX_PREFIX+model.removeprefix(CODEX_ULTRA_PREFIX)
    if isinstance(model, str) and model.startswith(CODEX_DESKTOP_PREFIX):
        return CODEX_PREFIX+'gpt-'+model.removeprefix(CODEX_DESKTOP_PREFIX)
    return model


def codex_catalog_rows():
    """Only read CLI catalog metadata. Authentication belongs to CloudCLI."""
    path = Path.home()/'.codex/models_cache.json'
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_size > 8*1024*1024:
                return {}
            rows = json.load(stream)['models']
        return {row['slug']: row for row in rows if isinstance(row, dict) and row.get('visibility') == 'list'
                and isinstance(row.get('slug'), str) and CODEX_SLUG.fullmatch(row['slug'])
                and isinstance(row.get('supported_reasoning_levels', []), list)}
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return {}


def codex_account_models():
    return {slug: [item.get('effort') for item in row.get('supported_reasoning_levels', [])
                   if isinstance(item, dict)] for slug, row in codex_catalog_rows().items()}


def cloudcli_model_family(model):
    base = model.removesuffix('[1m]')
    return next((family for family in CLAUDE_MODEL_FAMILIES
                 if base == family or base.startswith('claude-'+family+'-')), None)


def native_model_catalog(home=None, timeout=25, *, include_options=False):
    """Read the installed CLI's initialize response, without sending a model prompt.

    Do not export account/identity data from that response. Versions and effort
    capabilities come from the CLI rather than a fixed list in the desktop app.
    """
    # TODO: Remove this direct CLI probe once the gateway reads the catalog from CloudCLI.
    home = Path(home) if home is not None else Path.home()
    child = subprocess.Popen(
        [str(home/'.local/bin/claude'), '-p', '--input-format', 'stream-json',
         '--output-format', 'stream-json', '--verbose', '--permission-mode', 'dontAsk',
         '--tools', '', '--strict-mcp-config', '--no-session-persistence',
         '--settings', '{"disableAllHooks":true}'],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        cwd=str(home), start_new_session=True)
    try:
        child.stdin.write(json.dumps({'type': 'control_request', 'request_id': 'safe-code-models',
                                     'request': {'subtype': 'initialize'}}).encode()+b'\n')
        child.stdin.flush()
        deadline = time.monotonic()+timeout
        pending = b''
        total = 0
        while time.monotonic() < deadline:
            if not select.select([child.stdout], [], [], max(0, deadline-time.monotonic()))[0]:break
            chunk = os.read(child.stdout.fileno(), 65536)
            if not chunk:break
            total += len(chunk)
            if total > 4*1024*1024:raise GatewayError('原生模型列表超过大小限制。')
            pending += chunk
            while b'\n' in pending:
                line, pending = pending.split(b'\n', 1)
                if not line.strip():continue
                event = json.loads(line)
                response = event.get('response', {})
                if event.get('type') == 'control_response' and response.get('request_id') == 'safe-code-models':
                    rows = response.get('response', {}).get('models', [])
                    return model_catalog(rows, home, include_options=include_options)
        raise GatewayError('原生 Claude Code 未能完成模型查询。')
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
            try:child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL);child.wait()
        child.stdin.close();child.stdout.close()


def model_catalog(rows, home, *, include_options=False):
    models = {}
    aliases = {}
    for row in rows:
        if not isinstance(row, dict):continue
        identity = row.get('resolvedModel', '')
        if not isinstance(identity, str) or not identity.startswith('claude-') or not MODEL.fullmatch(identity):continue
        alias = row.get('value', '')
        if not isinstance(alias, str):continue
        if alias == 'default' and any(isinstance(r, dict) and r.get('resolvedModel') == identity
                                      and r.get('value') != 'default' for r in rows):continue
        long_context = identity.endswith('[1m]') or alias.endswith('[1m]')
        identity = identity.removesuffix('[1m]')
        aliases[alias.removesuffix('[1m]')] = identity
        if identity in models:
            models[identity]['supports_1m'] |= long_context
            continue
        family = next((f for f in ('opus', 'fable', 'sonnet', 'haiku', 'mythos') if identity.startswith('claude-'+f+'-')), None)
        levels = [e for e in EFFORT_ORDER if e in row.get('supportedEffortLevels', [])]
        models[identity] = {'id': identity, 'type': 'model', 'display_name': row.get('displayName', identity),
                            'description': row.get('description', ''), 'supported_effort_levels': levels,
                            'anthropic_family_tier': family, 'is_family_default': family is not None,
                            'supports_1m': long_context}
    # This cache contains additional model choices, not authentication data.
    # Only expose entries explicitly advertised by the installed CLI/account.
    try:extras = json.loads((Path(home)/'.claude.json').read_text()).get('additionalModelOptionsCache', []) or []
    except (OSError, ValueError):extras = []
    for row in extras:
        if not isinstance(row, dict):continue
        identity = row.get('value', '')
        if not isinstance(identity, str) or not MODEL.fullmatch(identity):continue
        base = identity.removesuffix('[1m]')
        base = aliases.get(base, base)
        if base in models and identity.endswith('[1m]'):
            models[base]['supports_1m'] = True
        elif identity.startswith('claude-') and identity not in models:
            models[identity] = {'id': identity, 'type': 'model', 'display_name': row.get('label', identity),
                                'description': row.get('description', ''), 'supported_effort_levels': [],
                                'anthropic_family_tier': None, 'is_family_default': False, 'supports_1m': identity.endswith('[1m]')}
    if not models and not include_options:raise GatewayError('原生 Claude Code 没有返回可选模型。')
    result = {'data': list(models.values()), 'has_more': False,
              'first_id': next(iter(models), None), 'last_id': next(reversed(models), None)}
    if include_options:
        options = {}
        for row in (*extras, *rows):
            if not isinstance(row, dict):continue
            model = row.get('value')
            if not isinstance(model, str) or not CLOUDCLI_MODEL_ID.fullmatch(model):continue
            option = {'label': row.get('displayName', row.get('label')), 'description': row.get('description')}
            levels = row.get('supportedEffortLevels')
            if isinstance(levels, list):
                option['effort'] = {'values': [{'value': level} for level in levels if isinstance(level, str)]}
            resolved = row.get('resolvedModel')
            if isinstance(resolved, str) and resolved.startswith('claude-') and MODEL.fullmatch(resolved):
                option['behaves_as'] = resolved.removesuffix('[1m]')
            options[model] = option
        result['options'] = options
    return result


REQUEST_DIAGNOSTIC = ContextVar('request_diagnostic', default=None)
DIAGNOSTIC_HEADER = 'X-SafeCode-Gateway-Diagnostic'
DESKTOP_STOP_PATH = '/v1/cloudcli/desktop-stop'
DESKTOP_TURN_HEADER = 'X-SafeCode-Desktop-Turn'
REJECTION_TYPES = frozenset((
    'invalid_request_error', 'authentication_error', 'billing_error', 'permission_error',
    'not_found_error', 'request_too_large', 'rate_limit_error', 'api_error', 'overloaded_error',
))
PROVIDER_ID = re.compile(r'req_[a-zA-Z0-9]{8,80}')


def diagnostic(**values):
    trace = REQUEST_DIAGNOSTIC.get()
    if trace is not None:
        trace.update(values)


def anthropic_error(event, detail=None):
    """Extract only Anthropic's fixed error fields from a CLI API-error event."""
    event_error = event.get('error')
    nodes = [item for item in (event, event_error, detail) if isinstance(item, dict)]
    status = next((item['api_error_status'] for item in nodes
                   if type(item.get('api_error_status')) is int and 400 <= item['api_error_status'] <= 599), None)
    evidence = 'cli_event' if status is not None else None
    prefix = re.match(r'^(?:API Error:|API error)\s*([45]\d\d)\b', detail) if isinstance(detail, str) else None
    if prefix:
        if status is None:
            evidence = 'cli_error_text'
        status = int(prefix[1])
        remainder = detail[prefix.end():].lstrip(' -:')
        if remainder.startswith('{') and len(remainder) <= 16384:
            try:
                parsed = json.loads(remainder)
                if isinstance(parsed, dict):
                    nodes.append(parsed)
            except ValueError:
                pass
    for item in tuple(nodes):
        if isinstance(item.get('error'), dict):
            nodes.append(item['error'])
    kind = next((item['type'] for item in nodes if isinstance(item.get('type'), str) and item['type'] in REJECTION_TYPES), None)
    request = next((item['request_id'] for item in nodes if isinstance(item.get('request_id'), str)
                    and PROVIDER_ID.fullmatch(item['request_id'])), None)
    if status is not None or kind is not None or request is not None:
        fields = {'anthropicEvidence': evidence, 'anthropicStatus': status,
                  'anthropicError': kind, 'anthropicRequestId': request}
        diagnostic(stage='anthropic_response', **{key: value for key, value in fields.items() if value is not None})
    return status


def gateway_error_text(message, status=None):
    if isinstance(message, str) and re.search(r'[\u3400-\u9fff]', message) and not re.search(
            r'Traceback|\w+(?:Error|Exception):|(?:[A-Za-z]+ ){2,}[a-z]{2,}\b', message):
        return message
    code = f'（HTTP {status}）' if status is not None else ''
    return f'网关未能完成请求{code}，请检查网关状态或通过「更新与反馈」提交问题。'


class GatewayError(Exception):
    def __init__(self, message, status=502):
        super().__init__(message)
        self.status = status


class CloudCliKeyRejected(GatewayError):
    pass


CLOUDCLI_CONFIG = Path('.config/safe-code/cloudcli-gateway.json')
DEFAULT_CLOUDCLI_PROJECT = Path('.local/share/safe-code/cloudcli-workspace')
DEFAULT_CLOUDCLI_MODELS = ('claude-sonnet-5-5', 'claude-opus-5-5', 'claude-haiku-5-5')
CLOUDCLI_REQUIRED = '请先在当前 VPS 配置 CloudCLI 后端。Safe Code 的 Claude Desktop 接入需要 CloudCLI。'
CLOUDCLI_MCP_SCRIPT = '/opt/safe-code/desktop-api/host_control_mcp.py'
CLOUDCLI_SESSION_ID = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}')
IMPORTED_SESSION_NAMESPACE = uuid.UUID('d964ec67-6066-452b-8ae5-b8c59ad94a10')
IMPORTED_SESSIONS_FILE = 'imported-cloudcli-sessions.json'
CLOUDCLI_ERROR_STATUS = {400, 401, 402, 403, 404, 409, 413, 422, 429, 500, 502, 503, 504, 529}
CLOUDCLI_USAGE_FIELDS = {
    'input_tokens': 'inputTokens',
    'output_tokens': 'outputTokens',
    'cache_creation_input_tokens': 'cacheCreationTokens',
    'cache_read_input_tokens': 'cacheReadTokens',
}
CLOUDCLI_MEDIA = {'image/png': '.png', 'image/jpeg': '.jpg', 'image/gif': '.gif', 'image/webp': '.webp',
                  'application/pdf': '.pdf', 'text/plain': '.txt', 'text/markdown': '.md',
                  'text/csv': '.csv', 'text/tab-separated-values': '.tsv', 'application/json': '.json'}
DESKTOP_PREVIEW_MEDIA = {extension: media for media, extension in CLOUDCLI_MEDIA.items()
                         if media.startswith('text/') or media == 'application/json'}
DESKTOP_DOCUMENT_MEDIA = re.compile(r'(?:application|text)/[a-z0-9][a-z0-9.+_-]{0,126}')
SYSTEM_REMINDER = re.compile(r'<system-reminder>.*?</system-reminder>', re.S)
DESKTOP_READ_INPUT = re.compile(
    r'<system-reminder>\r?\nCalled the Read tool with the following input: (.+)\r?\n</system-reminder>', re.S)
DESKTOP_READ_RESULT = re.compile(
    r'<system-reminder>\r?\nResult of calling the Read tool:\r?\n(.*?)\r?\n</system-reminder>', re.S)
DESKTOP_MESSAGE_PREAMBLE = re.compile(
    r'\A<system-reminder>\s*Attribution for git commits and pull requests you create\b'
    r'.*?</system-reminder>[ \t]*(?:\r?\n){1,2}', re.S)
DESKTOP_LOCAL_COMMAND = re.compile(
    r'<(local-command-caveat|local-command-stdout|command-name|command-message|command-args)>.*?</\1>', re.S)
DESKTOP_MODEL_COMMAND = re.compile(
    r'<command-name>[ \t]*/model[ \t]*</command-name>\s*'
    r'<command-message>[ \t]*model[ \t]*</command-message>\s*'
    r'<command-args>[^<]{0,256}</command-args>')
DESKTOP_MODEL_NOTICE = re.compile(
    r"<local-command-caveat>The command below was run directly in Claude Code, not sent to you as a request, "
    r"and its output goes straight to the user\. It's recorded here as context for later messages\.</local-command-caveat>"
    r"|<local-command-stdout>Set model to [^<\r\n]{1,256}</local-command-stdout>")
DESKTOP_COMPACT_PREFIX = ('This session is being continued from a previous conversation that ran out of context. '
                          'The summary below covers the earlier portion of the conversation.')
PLAN_MODE_REMINDER = re.compile(r'<system-reminder>\s*Plan mode is active\. The user indicated that they do not want you to execute yet\b')


def load_cloudcli_config(home=None):
    """Read the work account's opt-in configuration, without probing either provider."""
    path = (Path.home() if home is None else Path(home))/CLOUDCLI_CONFIG
    try:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError()
            raw = stream.read(16385)
        if len(raw) > 16384:
            raise ValueError()
        return cloudcli_config(json.loads(raw))
    except (OSError, ValueError, TypeError, OverflowError):
        raise GatewayError('CloudCLI 配置无效或权限过宽，请检查工作账号的配置。', 503) from None


def require_cloudcli_config():
    try:
        config = load_cloudcli_config()
    except GatewayError:
        raise GatewayError('VPS 上的 CloudCLI 配置无效，请检查工作账户的网关配置。', 503) from None
    if config is None:
        raise GatewayError(CLOUDCLI_REQUIRED, 503)
    return config


def agent_metadata(config, route):
    """Read only the local Agent surface. The browser JWT is not an Agent credential."""
    try:
        with closing(HTTPConnection('127.0.0.1', config['port'], timeout=3)) as conn:
            conn.request('GET', '/api/agent/'+route, headers={'x-api-key': config['apiKey'],
                                                              'Accept': 'application/json'})
            with conn.getresponse() as response:
                if response.status in (401, 403):
                    raise CloudCliKeyRejected('CloudCLI 拒绝了网关使用的 API Key，请检查 CloudCLI 的密钥设置。', 503)
                if route == 'capabilities' and (response.status in (404, 405)
                        or response.status == 200 and response.getheader('Content-Type', '').startswith('text/html')):
                    return {}  # A pre-1.37.11 server can return its SPA for unknown GET routes.
                if response.status == 404:
                    raise CloudCliError('CloudCLI 未找到原会话，请先核对网页中的会话记录。', 409,
                                        route_reason='source_state_unknown')
                if response.status == 200:
                    value = json.loads(response.read(16384))
                    if isinstance(value, dict) and (route != 'capabilities'
                            or isinstance(value.get('permissionModes'), dict)):
                        return value
    except (OSError, HTTPException, ValueError, RecursionError):
        pass
    raise CloudCliError('读取 CloudCLI 功能或会话状态失败，请检查服务连接后重试。', 503,
                        route_reason='source_state_unknown')


def verify_cloudcli_agent(config):
    """Prefer an authenticated read. Only legacy servers need the empty-body probe."""
    if agent_metadata(config, 'capabilities'):
        return
    try:
        with closing(HTTPConnection('127.0.0.1', config['port'], timeout=5)) as conn:
            conn.request('POST', '/api/agent', b'{}', {'Content-Type': 'application/json', 'x-api-key': config['apiKey']})
            with conn.getresponse() as response:
                if response.status in (401, 403):
                    raise CloudCliKeyRejected('CloudCLI 拒绝了网关使用的 API Key，请检查 CloudCLI 的密钥设置。', 503)
                if response.status == 400 and json.loads(response.read(4096)).get('error') == 'Either githubUrl or projectPath is required':
                    return
    except (OSError, HTTPException, ValueError, AttributeError):
        pass
    raise GatewayError('无法验证 VPS 上的 CloudCLI Agent API，请检查 CloudCLI 是否已安装并运行。', 503)


def cloudcli_web_origin(origin):
    if origin is None:
        return None
    if not isinstance(origin, str) or not re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/?', origin):
        raise ValueError('CloudCLI 网页地址应使用 HTTPS，仅填写域名和可选端口。')
    try:
        if urlsplit(origin).port != 0:
            return origin.rstrip('/')
    except ValueError:
        pass
    raise ValueError('CloudCLI 网页地址的端口无效。')


def cloudcli_extended_context(value, models):
    if (not isinstance(value, list) or len(value) > len(models)
            or any(not isinstance(model, str) or model not in models for model in value)
            or len(set(value)) != len(value)):
        raise ValueError('每个 1M 上下文模型都必须列在 CloudCLI 允许使用的模型中。')
    return value


def cloudcli_config(value):
    if not isinstance(value, dict):
        raise ValueError()
    port = value.get('port', 3001)
    api_key = value.get('apiKey')
    project = value.get('projectPath')
    models = value.get('models')
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError()
    if not isinstance(api_key, str) or not re.fullmatch(r'[!-~]{16,512}', api_key):
        raise ValueError()
    if not isinstance(project, str) or not Path(project).is_absolute() or not Path(project).is_dir():
        raise ValueError()
    if not isinstance(models, list) or not 1 <= len(models) <= 32 or any(
        not isinstance(model, str) or not CLOUDCLI_MODEL_ID.fullmatch(model) or model.endswith('[1m]') for model in models
    ) or len(set(models)) != len(models):
        raise ValueError()
    host = value.get('hostControl')
    if host is not None:
        if not isinstance(host, dict):
            raise ValueError()
        client = host.get('clientId')
        workspace = host.get('workspace')
        name = host.get('deviceName', '')
        if not isinstance(client, str) or not re.fullmatch(r'[0-9a-f]{20}', client):
            raise ValueError()
        if not valid_mac_workspace(workspace):
            raise ValueError()
        if not isinstance(name, str) or len(name) > 100 or any(ord(c) < 32 for c in name + workspace):
            raise ValueError()
        roots = host.get('projectWorkspaces')
        allow_ssh_shell = host.get('allowSshShell', False)
        if type(allow_ssh_shell) is not bool:
            raise ValueError()
        host = {'clientId': client, 'workspace': workspace, 'deviceName': name}
        if roots is not None:
            if (not isinstance(roots, list) or not 1 <= len(roots) <= 16
                or not all(valid_mac_workspace(root) for root in roots) or len(set(roots)) != len(roots)):
                raise ValueError()
            host['projectWorkspaces'] = roots
        if allow_ssh_shell:
            host['allowSshShell'] = True
    questions = value.get('desktopQuestions')
    if questions is not None:
        if not isinstance(questions, dict):
            raise ValueError()
        if 'tokenFile' in questions:
            if set(questions) != {'tokenFile'} or not isinstance(questions['tokenFile'], str):
                raise ValueError()
            token_file = PurePosixPath(questions['tokenFile'])
            if PurePosixPath('/run') not in token_file.parents or '..' in token_file.parts:
                raise ValueError()
            questions = {'tokenFile': str(token_file)}
        else:
            if not all(isinstance(questions.get(field), str) and 0 < len(questions[field]) <= 512
                       for field in ('username', 'password')):
                raise ValueError()
            questions = {field: questions[field] for field in ('username', 'password')}
    tool_approvals = value.get('desktopToolApprovals', False)
    if type(tool_approvals) is not bool or (tool_approvals and questions is None):
        raise ValueError('桌面工具审批需要已验证身份的 CloudCLI 连接。')
    extended_context = cloudcli_extended_context(value.get('extendedContextModels', []), models)
    return {'port': port, 'apiKey': api_key, 'projectPath': str(Path(project).resolve()), 'models': models,
            'hostControl': host, 'webOrigin': cloudcli_web_origin(value.get('webOrigin')), 'desktopQuestions': questions,
            'extendedContextModels': extended_context, 'desktopToolApprovals': tool_approvals}


def cloudcli_requires_loopback(config):
    questions = config.get('desktopQuestions') or {}
    return bool(config.get('hostControl') or questions and
                ('tokenFile' in questions or not config.get('desktopToolApprovals')))


def valid_mac_workspace(value):
    return (isinstance(value, str) and value.startswith('/') and len(value.encode()) <= 4096
            and all(part not in ('', '.', '..') for part in value[1:].split('/'))
            and not re.search(r'[\x00-\x1f\x7f-\x9f\u2028\u2029]', value))


class StreamMessage:
    """保留 CLI 流中的真实部分响应，以正确处理 max_tokens 截断。"""
    def __init__(self):
        self.content={};self.json_parts={};self.stop=None
        self.started = False
    def feed(self,event):
        kind=event.get('type');index=event.get('index')
        if kind=='message_start':
            self.content={};self.json_parts={};self.stop=None
            self.started = True
        elif kind=='content_block_start':self.content[index]=copy.deepcopy(event['content_block'])
        elif kind=='content_block_delta' and index in self.content:
            block=self.content[index];delta=event.get('delta',{})
            if delta.get('type')=='text_delta':block['text']=block.get('text','')+delta.get('text','')
            elif delta.get('type')=='thinking_delta':block['thinking']=block.get('thinking','')+delta.get('thinking','')
            elif delta.get('type')=='signature_delta':block['signature']=block.get('signature','')+delta.get('signature','')
            elif delta.get('type')=='input_json_delta':self.json_parts[index]=self.json_parts.get(index,'')+delta.get('partial_json','')
        elif kind=='message_delta':self.stop=event.get('delta',{}).get('stop_reason')
    def partial(self):
        result=[]
        for index,block in sorted(self.content.items()):
            if block.get('type')=='thinking' and not block.get('signature'):continue
            if index in self.json_parts:
                try:block={**block,'input':json.loads(self.json_parts[index])}
                except ValueError:continue
            result.append(block)
        return result


def blocks(value):
    if isinstance(value, str):
        return [{'type': 'text', 'text': value}] if value else []
    if not isinstance(value, list):
        raise GatewayError('消息内容格式无效。', 400)
    return copy.deepcopy(value)


def normalized(messages):
    """忽略缓存提示及文本分块差异，不丢失角色、工具 ID、工具参数和图片。"""
    out = []
    for message in messages:
        content = []
        for item in blocks(message.get('content', [])):
            item.pop('cache_control', None)
            if item.get('type') == 'text' and content and content[-1].get('type') == 'text':
                content[-1]['text'] += item.get('text', '')
            else:
                content.append(item)
        out.append({'role': message.get('role'), 'content': content})
    return out


def signature(messages):
    digest = hashlib.sha256()
    for piece in json.JSONEncoder(sort_keys=True, ensure_ascii=False).iterencode(normalized(messages)):
        digest.update(piece.encode())
    return digest.hexdigest()


def desktop_retry_fingerprint(data, context_1m):
    # Stream and per-process metadata can change on retry. The conversation,
    # model, attachments, effort and tool definitions still have to match.
    fields = [context_1m, signature(data.get('messages', [])),
              *(data.get(name) for name in ('model', 'output_config', 'tool_choice', 'tools', 'max_tokens'))]
    return hashlib.sha256(json.dumps(fields, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def validate_request(data):
    if not isinstance(data, dict) or not MODEL.fullmatch(str(data.get('model', ''))):
        raise GatewayError('请指定原生 Claude 模型 ID。', 400)
    messages = data.get('messages')
    if isinstance(messages,list) and any(isinstance(m,dict) and m.get('role')=='system' for m in messages):
        system=blocks(data.get('system',''))
        for message in messages:
            if message.get('role')=='system':system.extend(blocks(message.get('content','')))
        data={**data,'system':system,'messages':[m for m in messages if m.get('role')!='system']}
        messages=data['messages']
    if not isinstance(messages, list) or not messages or messages[-1].get('role') != 'user':
        raise GatewayError('最后一条消息必须来自用户。', 400)
    for message in messages:
        if message.get('role') not in ('user', 'assistant'):
            raise GatewayError('消息角色不受支持。', 400)
        blocks(message.get('content', []))
    tools = data.get('tools', [])
    if not isinstance(tools, list) or len(tools) > 128:
        raise GatewayError('工具数量超过上限。', 400)
    names = set()
    for tool in tools:
        if tool.get('type') not in (None, 'custom'):
            raise GatewayError('当前 CLI 桥接不支持供应商端的服务工具。', 400)
        name = tool.get('name', '')
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', name) or name in names or not isinstance(tool.get('input_schema'), dict):
            raise GatewayError('仅支持客户端定义且名称唯一的工具。', 400)
        names.add(name)
    effort = data.get('output_config', {}).get('effort')
    if effort is not None and effort not in EFFORTS:
        raise GatewayError('不支持所选的推理强度。', 400)
    choice = data.get('tool_choice', {}).get('type', 'auto')
    if choice not in ('auto', 'none'):
        raise GatewayError('当前 CLI 桥接不支持强制指定工具。', 400)
    # CLI 没有等价的采样/停止序列控制，拒绝而非悄悄改变其语义。
    if data.get('stop_sequences') or data.get('temperature') not in (None, 1) or data.get('top_k') is not None or data.get('top_p') is not None:
        raise GatewayError('当前 CLI 桥接不支持自定义采样参数或停止序列。', 400)
    maximum = data.get('max_tokens')
    if not isinstance(maximum, int) or isinstance(maximum, bool) or not 1 <= maximum <= 128000:
        raise GatewayError('max_tokens 必须介于 1 和 128000 之间。', 400)
    return data


def desktop_title(messages):
    for message in messages:
        if message.get('role') != 'user':
            continue
        for block in blocks(message['content']):
            if block.get('type') != 'text':
                continue
            text = re.sub(r'<system-reminder>.*?</system-reminder>', '', block['text'], flags=re.S)
            title = ' '.join(''.join(c if c.isprintable() else ' ' for c in text).split())
            if title:
                return title if len(title) <= 64 else title[:63]+'…'
    return '附件对话'


def desktop_project():
    return Path.home()/'.local/share/safe-code/chats/Claude Desktop'


DESKTOP_WORKSPACE = (
    "SafeCode Desktop tool environment: The native CLI's Linux cwd is private chat storage. "
    "All forwarded filesystem and shell tools run on the client in the selected Desktop workspace. "
    "For a request about the current workspace, obtain the client cwd from the Desktop shell before "
    "the first filesystem action (on macOS use pwd, on Windows Git Bash use pwd -W, on PowerShell use Get-Location). "
    "Use the returned native absolute path for Read, Write and Edit. Never create or translate the "
    "server chat-storage path on the client. If the client cwd cannot be established, ask for it."
)


DESKTOP_FILE_TOOLS = {'Read', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'Grep', 'Glob'}
DESKTOP_PATH_FIELDS = ('file_path', 'notebook_path', 'path')


def desktop_tool_input(call, platform='windows'):
    # On Windows, Git Bash pwd prints /c/... while the file APIs take C:/...
    args = call.get('args', {}).copy()
    if platform == 'windows' and call['name'].rsplit('__', 1)[-1] in DESKTOP_FILE_TOOLS:
        for field in DESKTOP_PATH_FIELDS:
            value = args.get(field)
            if isinstance(value, str) and re.match(r'^/[a-zA-Z]/', value):
                args[field] = value[1].upper()+':'+value[2:]
    return args


def targets_chat_storage(call):
    """Check filesystem destinations, never the content the client is being asked to write."""
    name = call['name'].rsplit('__', 1)[-1]
    args = call.get('args', {})
    reserved = desktop_project().as_posix()
    if name == 'Bash':
        try:
            words = shlex.split(args.get('command', ''))
        except ValueError:
            return False
        if not words or words[0] not in ('cd', 'ls', 'mkdir', 'touch', 'rmdir', 'rm', 'cat', 'stat'):
            return False
        paths = words[1:]
    elif name in DESKTOP_FILE_TOOLS:
        paths = (args.get(field) for field in DESKTOP_PATH_FIELDS)
    else:
        return False
    for value in paths:
        if isinstance(value, str):
            normalized_path = os.path.normpath(value.replace(chr(92), '/'))
            if normalized_path == reserved or normalized_path.startswith(reserved+'/'):
                return True
    return False


# The existing bridge probes its configured binary with --help before starting a turn.
# Only Desktop installs this launcher; its daemon and MCP socket retain independent workspaces.
DESKTOP_LAUNCHER = """#!/bin/sh
cli="$HOME/.local/bin/claude"
if [ "$1" = "--help" ]; then
    help=$("$cli" "$@") || exit $?
    case "$help" in
        *"--name <"*) touch "$CODEX_CLAUDE_WIN_HOME/supports-name" ;;
        *) rm -f "$CODEX_CLAUDE_WIN_HOME/supports-name" ;;
    esac
    case "$help" in
        *"--system-prompt-snapshot"*) touch "$CODEX_CLAUDE_WIN_HOME/supports-prompt-refresh" ;;
        *) rm -f "$CODEX_CLAUDE_WIN_HOME/supports-prompt-refresh" ;;
    esac
    printf '%s\\n' "$help"
    exit 0
fi
if [ "$1" = "-p" ]; then
    cd "$SAFECODE_DESKTOP_PROJECT" || exit 1
    if [ -f "$CODEX_CLAUDE_WIN_HOME/supports-prompt-refresh" ]; then
        set -- "$@" --system-prompt-snapshot off
    fi
    if [ "$SAFECODE_DESKTOP_TRANSIENT" = "1" ]; then
        set -- "$@" --no-session-persistence
    elif [ -n "$SAFECODE_DESKTOP_TITLE" ] && [ -f "$CODEX_CLAUDE_WIN_HOME/supports-name" ]; then
        set -- "$@" "--name=$SAFECODE_DESKTOP_TITLE"
    fi
fi
unset SAFECODE_DESKTOP_PROJECT SAFECODE_DESKTOP_TRANSIENT SAFECODE_DESKTOP_TITLE
exec "$cli" "$@"
"""


def windows_workspace(value):
    if not isinstance(value, str) or not re.match(r'^[A-Za-z]:[/\\]', value):
        return None
    if len(value) > 4096 or re.search(r'[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]', value):
        return None
    path = PureWindowsPath(value)
    if any(part.endswith(('.', ' ')) or re.search(r'[<>:"|?*]', part)
           or PureWindowsPath(part).is_reserved() for part in path.parts[1:]):
        return None
    return path if '..' not in path.parts else None


def binding_directory(value):
    if isinstance(value, str) and not re.search(r'[\ud800-\udfff]', value) and valid_mac_workspace(value):
        return PurePosixPath(value)
    return windows_workspace(value)


def desktop_working_directory(data):
    """Extract the native Environment hint for matching an authorized project."""
    system = data.get('system') if isinstance(data, dict) else None
    if isinstance(system, str):
        prompt = system
    elif isinstance(system, list) and all(isinstance(block, dict) and block.get('type') == 'text'
                                          and isinstance(block.get('text'), str) for block in system):
        prompt = '\n'.join(block['text'] for block in system)
    else:
        return None

    sections = list(re.finditer(r'^# Environment[ \t]*\r?\n'
                                r'You have been invoked in the following environment:[ \t]*\r?\n'
                                r'((?:[ \t]*- [^\r\n]*(?:\r?\n|$))*)', prompt, re.M))
    if len(sections) != 1:
        return None

    fields = re.findall(r'^[ \t]*- Primary working directory\b([^\r\n]*)', sections[0][1], re.M)
    if len(fields) != 1 or not fields[0].startswith(': '):
        return None
    value = fields[0][2:]
    if len(value) > 4096 or re.search(r'[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]', value):
        return None
    if re.match(r'^[A-Za-z]:[/\\]', value):
        return windows_workspace(value)
    if value.startswith('/') and not value.startswith('//') and '\\' not in value:
        path = PurePosixPath(value)
    else:
        return None
    return path if path.is_absolute() and path.name and '..' not in path.parts else None


def conversation_scope(data, header=None):
    # Only an explicit per-session UUID can narrow a history match.
    # A device/account-level metadata.user_id is shared across independent chats.
    metadata = data.get('metadata')
    value = metadata.get('user_id') if isinstance(metadata, dict) else None
    if isinstance(value, str) and value.startswith('{'):
        try:
            value = json.loads(value)
        except ValueError:
            value = None
    candidate = value.get('session_id') if isinstance(value, dict) else None
    try:
        body_id = str(uuid.UUID(candidate)) if isinstance(candidate, str) else None
        header_id = str(uuid.UUID(header)) if header else None
    except ValueError:
        raise GatewayError('桌面会话 ID 无效。', 400)
    if body_id and header_id and body_id != header_id:
        raise GatewayError('请求中包含互相冲突的桌面会话 ID。', 400)
    return body_id or header_id or ''


DESKTOP_PERMISSION_MODES = ('default', 'acceptEdits', 'plan', 'auto', 'dontAsk')


def desktop_permission_mode(data, selected=None):
    """Use a session selection or a versioned native signal, never client tool rules."""
    fallback = 'default' if selected == 'cowork' else None
    if selected in ('native', 'cowork'):
        selected = None
    safeguards = data.get('safeguards')
    contexts = [item.get('classifier_context') for item in safeguards
                if isinstance(item, dict) and item.get('type') == 'dangerous_tool_use'] if isinstance(safeguards, list) else []
    if len(contexts) == 1 and isinstance(contexts[0], dict):
        context = contexts[0]
        if type(context.get('v')) is int and context['v'] == 1:
            wire = context.get('permission_mode')
            if wire == 'manual':
                wire = 'default'
            if wire is not None and wire not in DESKTOP_PERMISSION_MODES:
                raise CloudCliError('当前网关不支持所选权限模式，请在会话中切换模式。', 400)
            if selected is not None and wire is not None and selected != wire:
                raise CloudCliError('本次请求与桌面会话的权限模式不一致，请确认当前模式后重试。', 409,
                                    route_reason='permission_mode_mismatch')
            return selected or wire or fallback
    return selected or fallback


SIDE_QUESTION_PREFIX = '<system-reminder>This is a side question from the user.'


def desktop_side_question(data):
    # Desktop can merge the original prompt, the SDK's control marker and the new
    # question into one user message, with a separate system message at the end.
    messages = data.get('messages') if isinstance(data, dict) else None
    if not isinstance(messages, list):
        return None
    last = next((m for m in reversed(messages) if isinstance(m, dict) and m.get('role') != 'system'), None)
    if not last or last.get('role') != 'user' or not isinstance(last.get('content'), list):
        return None
    parts = last['content']
    for index, part in enumerate(parts):
        if not isinstance(part, dict) or part.get('type') != 'text':
            continue
        marker = part.get('text')
        if not isinstance(marker, str) or not marker.startswith(SIDE_QUESTION_PREFIX):
            continue
        if (not marker.rstrip().endswith('</system-reminder>') or 'You have NO tools available' not in marker
                or index + 2 != len(parts) or not isinstance(parts[-1], dict) or parts[-1].get('type') != 'text'):
            raise CloudCliError('无法识别这次桌面侧问的格式，请在侧问窗口重新发送。', 400)
        question = parts[-1].get('text')
        if not isinstance(question, str) or not question.strip() or len(question) > 100000:
            raise CloudCliError('侧问内容为空或超出长度限制。', 400)
        return index, question.strip()
    return None


def desktop_model_probe(data, messages, content):
    maximum = data.get('max_tokens')
    if (type(maximum) is not int or maximum != 1 or len(messages) != 1 or data.get('tools')
            or len(content) != 1 or content[0].get('text') not in ('.', 'Hi', 'Hello')):
        return False
    system = data.get('system')
    if not system:
        return True
    # Native model validation may include only the CLI identity and attribution.
    if not isinstance(system, list) or not 1 <= len(system) <= 2:
        return False
    if not all(isinstance(block, dict) and block.get('type') == 'text'
               and isinstance(block.get('text'), str) for block in system):
        return False
    identity = "You are Claude Code, Anthropic's official CLI for Claude."
    return (system[-1]['text'] == identity
            and (len(system) == 1 or system[0]['text'].startswith('x-anthropic-billing-header: ')))


def desktop_suggestion(messages):
    # Desktop sends the suggested-reply request on the chat's own session ID,
    # after a real assistant reply. Only the final user turn identifies the helper.
    if len(messages) < 3 or messages[-2]['role'] != 'assistant':
        return False
    content = blocks(messages[-1]['content'])
    if not content or any(block.get('type') != 'text' for block in content):
        return False
    text = ''.join(block['text'] for block in content).strip()
    return (text.startswith('[SUGGESTION MODE: Suggest what the user might naturally type next into Claude Code.]')
            and text.endswith('Reply with ONLY the suggestion, no quotes or explanation.'))


DESKTOP_TITLE_PREFIX = re.compile(
    r'\A(?:You are (?:coming up with|generating)|Come up with|Generate) a (?:succinct|concise|short) title'
    r'(?P<branch> and (?:a )?(?:git )?branch name)? for (?:an? |this |the )'
    r'(?:agent chat|coding|Claude Code|chat) session\b', re.I,
)
DESKTOP_TITLE_DESCRIPTION = re.compile(r'(?:Here is the session description|Session description):\s*<description>', re.I)
DESKTOP_TITLE_INSTRUCTION = re.compile(
    r'(?:Please )?(?:generate|return) a title(?P<branch> and (?:a )?(?:git )?branch name)? for this (?:session|conversation)\b',
    re.I,
)


def cloudcli_title_response(task, data):
    """Answer Desktop's tagged metadata request without starting a CloudCLI chat."""
    if task.startswith('<session>\n'):
        description, close, instruction = task[len('<session>\n'):].rpartition('\n</session>\n\n')
        if close and instruction.startswith('Write the title in '):
            systems = [data.get('system'), *(m['content'] for m in data['messages'] if m['role'] == 'system')]
            for system in systems:
                if isinstance(system, list):
                    system = '\n'.join(b['text'] for b in system if isinstance(b, dict) and
                                       b.get('type') == 'text' and isinstance(b.get('text'), str))
                if (isinstance(system, str) and 'You are naming a coding session so the user can pick it out' in system
                        and 'Return JSON with a single "title" field.' in system):
                    return json.dumps({'title': desktop_title([{'role': 'user', 'content': description}])}, ensure_ascii=False)
    prefix = DESKTOP_TITLE_PREFIX.match(task)
    if prefix is None or (start := DESKTOP_TITLE_DESCRIPTION.search(task, prefix.end())) is None:
        return None
    description, close, suffix = task[start.end():].rpartition('</description>')
    instruction = DESKTOP_TITLE_INSTRUCTION.match(suffix.strip())
    if not close or instruction is None:
        raise CloudCliError('无法识别桌面会话标题请求。', 400)
    description = description.replace('<', '').replace('>', '')
    label = desktop_title([{'role': 'user', 'content': ' '.join(description.split()[:5])}])
    response = f'<title>{label}</title>'
    if prefix['branch'] or instruction['branch']:
        words = re.findall(r'[a-z0-9]+', label.lower())[:3]
        suffix = hashlib.sha256(description.encode()).hexdigest()[:8]
        slug = '-'.join(words)[:40].rstrip('-') or 'session'
        response += f'\n<branch>claude/{slug}-{suffix}</branch>'
    return response


def auxiliary_request(data, scope):
    if scope or data.get('tools') or len(data['messages']) != 1:
        return False
    content = blocks(data['messages'][0]['content'])
    if len(content) != 1 or content[0].get('type') != 'text':
        return False
    text = content[0]['text']
    if data['max_tokens'] == 1 and text in ('Hi', 'Hello') and not data.get('system'):
        return True
    # Claude Desktop sends a separate, sessionless request in this exact envelope.
    title = DESKTOP_TITLE_PREFIX.match(text)
    return bool(title and title['branch'] and DESKTOP_TITLE_DESCRIPTION.search(text, title.end())
                and '</description>' in text)


def webfetch_summary_request(data):
    if data.get('tools') or len(data['messages']) != 1:
        return False
    content = blocks(data['messages'][0]['content'])
    if len(content) != 1 or content[0].get('type') != 'text':
        return False
    text = content[0].get('text')
    if not isinstance(text, str):
        return False
    text = text.strip()
    return (text.startswith('Web page content:\n---\n')
            and '\n---\n\n' in text
            and '\nProvide a concise response based only on the content above. In your response:\n' in text
            and text.endswith(' - Never produce or reproduce exact song lyrics.'))


def without_desktop_model_commands(messages):
    """Remove the Desktop /model transcript records while preserving the task and tools."""
    clean = []
    changed = False
    for role, items in groupby(messages, key=lambda message: message['role']):
        group = list(items)
        if role != 'user':
            clean.extend(group)
            continue
        contents = [blocks(message.get('content', [])) for message in group]
        if not any(DESKTOP_MODEL_COMMAND.search(item.get('text', ''))
                   for content in contents for item in content if item.get('type') == 'text'):
            clean.extend(group)
            continue
        changed = True
        for message, content in zip(group, contents):
            filtered = []
            for item in content:
                if item.get('type') == 'text':
                    text = item.get('text', '')
                    value = DESKTOP_MODEL_NOTICE.sub('', DESKTOP_MODEL_COMMAND.sub('', text))
                    if value != text:
                        if not value.strip():
                            continue
                        item['text'] = value
                filtered.append(item)
            if filtered or not content:
                clean.append({**message, 'content': filtered} if content else message)
    return clean if changed else messages


def gateway_activity_block(block):
    marker = block.get('id') if block.get('type') == 'server_tool_use' else block.get('tool_use_id')
    return (block.get('type') in ('server_tool_use', 'bash_code_execution_tool_result')
            and isinstance(marker, str) and re.fullmatch(r'srvtoolu_sc[0-9a-f]{32}', marker) is not None)


def visible_history(messages):
    # Desktop can refresh its context reminders or omit private thinking when it resends history.
    for msg in messages:
        visible = []
        for item in blocks(msg['content']):
            if item.get('type') in ('thinking', 'redacted_thinking') or gateway_activity_block(item):
                continue
            if item.get('type') == 'text':
                value = SYSTEM_REMINDER.sub('', item['text'])
                if not value.strip():
                    continue
                item['text'] = value
            visible.append(item)
        if visible:
            yield {'role':msg['role'], 'content':visible}


def history_signature(messages, scope):
    return signature(visible_history(messages) if scope else messages)


def history_prefixes(messages):
    """Index the normal history signatures in one pass."""
    prefixes = {}
    digest = hashlib.sha256(b'[')
    empty = True
    encode = json.JSONEncoder(sort_keys=True, ensure_ascii=False).encode
    for index, message in enumerate(messages, 1):
        for row in normalized(visible_history((message,))):
            if not empty:
                digest.update(b', ')
            digest.update(encode(row).encode())
            empty = False
        current = digest.copy()
        current.update(b']')
        prefixes[current.hexdigest()] = index
    return prefixes


DESKTOP_INTERRUPTIONS = frozenset(('[Request interrupted by user]', '[Request interrupted by user for tool use]'))
CLOSED_QUESTION_WAIT = '原追问仍在关闭，请稍后重试。'
DESKTOP_ANSWER_RETRY = frozenset(('继续', 'continue', 'try again'))


def recovery_transcript(history, attachments=None):
    """Represent only client-supplied visible history. Tool records are quoted data."""
    rows = []
    for message in history:
        parts = []
        for block in blocks(message.get('content', [])):
            kind = block.get('type')
            if kind in ('thinking', 'redacted_thinking'):
                continue
            if kind == 'text':
                value = SYSTEM_REMINDER.sub('', block.get('text', '')).strip()
                if value:
                    parts.append(value)
            elif kind in ('tool_use', 'tool_result'):
                record = {k:v for k,v in block.items() if k in ('type','name','id','tool_use_id','input','content','is_error')}
                if kind == 'tool_result' and isinstance(record.get('content'), list):
                    record['content'] = [item.get('text', '') if item.get('type') == 'text' else
                                         {'type':item.get('type')} for item in record['content'] if isinstance(item,dict)]
                parts.append(record)
            else:
                name = None
                if kind in ('image','document') and attachments is not None and len(attachments) < 10:
                    try:
                        file = cloudcli_attachment(block, len(attachments)+1)
                    except CloudCliError:
                        pass
                    else:
                        attachments.append(file)
                        name = file[0]
                parts.append({'type':kind, 'title':name or block.get('title') or '',
                              'note':'See the attached file.' if name else 'Only the attachment description is available.'})
        if parts:
            rows.append(json.dumps({'role':message['role'],'content':parts},ensure_ascii=False))
    return '\n'.join(rows)


def portable_history(transcript, limit):
    if len(transcript) <= limit:
        return transcript
    start = limit // 5
    return transcript[:start]+'\n[… middle omitted …]\n'+transcript[-(limit-start):]


# History recovery sends guidance to CloudCLI and a localized status to Desktop.
RECOVERY_ARCHIVE_HINT = 'The numbered conversation-history attachments contain the full transcript.'
RECOVERY_TRIM_HINT = 'Only the beginning and most recent entries fit in this request.'
RECOVERY_STATUS = {
    RECOVERY_ARCHIVE_HINT: '完整文字记录见按序编号的 conversation-history 附件。',
    RECOVERY_TRIM_HINT: '历史超出本轮可传预算，已保留开头和最近的记录。',
}


def recovery_context(history, attachments, extended):
    transcript = recovery_transcript(history, attachments)
    raw = transcript.encode()
    # A gateway with web credentials can deliver the full transcript through
    # the native file API. Keep each part valid UTF-8 and within its byte limit.
    if attachments is not None and len(raw) > 90000:
        chunks = []
        offset = 0
        while offset < len(raw) and len(chunks) < 10-len(attachments):
            end = min(len(raw), offset+MAX_CLOUDCLI_ATTACHMENT)
            while end < len(raw) and raw[end] & 0xc0 == 0x80:
                end -= 1
            chunks.append(raw[offset:end])
            offset = end
        if offset == len(raw):
            for index, chunk in enumerate(chunks,1):
                attachments.append((f'conversation-history-{index}.txt','text/plain',chunk))
            return portable_history(transcript,22000), RECOVERY_ARCHIVE_HINT
    # Without a file channel, send the full text while it fits a conservative
    # model input budget. In particular, a long history is not itself an error.
    budget = 750000 if extended else 150000
    if len(raw) <= budget:
        return transcript, ''
    return portable_history(transcript,budget//4), RECOVERY_TRIM_HINT


def desktop_session_label(labels, messages, scope):
    if not isinstance(labels,tuple) or len(labels) != 2:
        return None
    def segment(value, limit):
        return re.sub(r'[^\w.@-]+', '-', str(value)).strip('-')[:limit] or 'Desktop'
    user, gateway = labels
    topic = segment(desktop_title(messages), 32)
    return f'{segment(user,32)}·{segment(gateway,48)}·{topic}-{scope[:8]}'


def desktop_assistant_text(message):
    if not isinstance(message, dict) or message.get('role') != 'assistant':
        return None
    visible = [item for item in blocks(message.get('content', []))
               if item.get('type') not in ('thinking', 'redacted_thinking') and not gateway_activity_block(item)]
    if any(item.get('type') != 'text' or not isinstance(item.get('text'), str) for item in visible):
        return None
    return ''.join(item['text'] for item in visible)


def desktop_question_retry(messages):
    """Recognize typed text at an issued card, with an optional local answer and error."""
    if len(messages) < 2:
        return None
    latest = blocks(messages[-1].get('content'))
    text = [value for part in latest if part.get('type') == 'text'
            and (value := SYSTEM_REMINDER.sub('', part['text']).strip())]
    if not text or any(part.get('type') not in ('text', 'tool_result') for part in latest):
        return None
    index = len(messages)-2
    if desktop_assistant_text(messages[index]) in ('API Error: 409 '+CLOSED_QUESTION_WAIT, 'No response requested.'):
        index -= 1
    answered = []
    if index >= 0 and messages[index]['role'] == 'user':
        answer = list(visible_history(messages[index:index+1]))
        answered = answer[0]['content'] if answer else []
        index -= 1
    if index < 0 or messages[index]['role'] != 'assistant':
        return None
    cards = [part['id'] for part in blocks(messages[index]['content'])
             if part.get('type') == 'tool_use' and part.get('name') == 'AskUserQuestion'
             and isinstance(part.get('id'), str)]
    if len(cards) != 1:
        return None
    answers = answered + [part for part in latest if part.get('type') == 'tool_result']
    if len(answers) > 1 or any(part.get('type') != 'tool_result' or part.get('tool_use_id') != cards[0]
                               for part in answers):
        return None
    original_retry = bool(answers and len(text) == 1 and text[0].casefold() in DESKTOP_ANSWER_RETRY)
    return cards[0], index+1, original_retry


def split_desktop_interruptions(messages):
    """Restore the turn boundaries lost when Desktop coalesces consecutive user messages."""
    result, stopped, interrupted_replies = [], set(), set()
    for message in messages:
        if message['role'] != 'user':
            result.append(message)
            continue
        content = blocks(message.get('content', []))
        if not any(item.get('type') == 'text' and item.get('text', '').strip() in DESKTOP_INTERRUPTIONS
                   for item in content):
            result.append(message)
            continue
        pending = []
        for item in content:
            if item.get('type') != 'text' or item.get('text','').strip() not in DESKTOP_INTERRUPTIONS:
                pending.append(item)
                continue
            if pending:
                if pending[-1].get('type') == 'text':
                    pending[-1]['text'] = pending[-1]['text'].removesuffix('\n')
                stopped.add(len(result))
                result.append({'role':'user','content':pending})
                pending = []
            elif result and result[-1]['role'] == 'user':
                stopped.add(len(result)-1)
            elif result and result[-1]['role'] == 'assistant':
                interrupted_replies.add(len(result)-1)
        if pending:
            result.append({'role':'user','content':pending})
    if len(result)-1 in stopped:
        raise CloudCliError('上一轮已停止，请发送新的任务。', 400)
    # A rejected attempt can still appear in the UI even though the gateway
    # never ran it. Try earlier checkpoints only through marked user turns.
    prefixes = []
    stopped_requests = set()
    index = len(result)-2
    while index in stopped:
        prefixes.append(history_signature(result[:index],'cloudcli'))
        stopped_requests.add(history_signature(result[:index+1], 'cloudcli'))
        index -= 1
    # Desktop may display its own placeholder after a canceled local attempt.
    # Ignore it here only next to an explicit stop while locating the partial reply.
    while index > 0:
        if index in stopped:
            stopped_requests.add(history_signature(result[:index+1], 'cloudcli'))
            index -= 1
        elif ((index-1 in stopped or index-1 in interrupted_replies)
              and desktop_assistant_text(result[index]) == 'No response requested.'):
            index -= 1
        else:
            break
    partial_history = result[:index+1] if index in interrupted_replies else None
    if partial_history:
        stopped_requests.add(history_signature(partial_history[:-1], 'cloudcli'))
    return result, prefixes, partial_history, stopped_requests


def desktop_compaction_request(system, task):
    instruction = 'You are a helpful AI assistant tasked with summarizing conversations.'
    if isinstance(system, str):
        system = [{'type': 'text', 'text': system}]
    if not isinstance(system, list):
        return False
    system_text = [part['text'] for part in system if isinstance(part, dict)
                   and part.get('type') == 'text' and isinstance(part.get('text'), str)]
    # The native client may reuse the main agent system prompt for compaction.
    # In that form require both the client header and its closing instructions.
    native_prompt = (any(text.startswith('x-anthropic-billing-header: cc_version=') for text in system_text)
                     and 'REMINDER: Do NOT call any tools. Respond with plain text only' in task
                     and 'Tool calls will be rejected and you will fail the task.' in task)
    return ((instruction in system_text or native_prompt)
            and task.startswith('CRITICAL: Respond with TEXT ONLY. Do NOT call any tools.')
            and 'Your task is to create a detailed summary of the conversation so far' in task
            and '<summary>' in task)


def desktop_compact_context(messages):
    for message in messages:
        if message['role'] != 'user':
            return None
        content = blocks(message.get('content'))
        if not content or any(item.get('type') != 'text' for item in content):
            return None
        text = ''.join(item['text'] for item in content)
        text = text.lstrip()
        while (reminder := SYSTEM_REMINDER.match(text)):
            text = text[reminder.end():].lstrip()
        if text.startswith(DESKTOP_COMPACT_PREFIX+'\n'):
            _, marker, body = text.partition('\nSummary:\n')
            if marker:
                return body.lstrip()
        if SYSTEM_REMINDER.sub('', text).strip():
            return None
    return None


def split_compact_followup(messages):
    # The Messages API allows adjacent user turns to be combined into blocks.
    first = messages[0]
    content = first.get('content')
    if first['role'] == 'user' and isinstance(content, list) and len(content) > 1:
        for index, item in enumerate(content[:-1]):
            if item.get('type') != 'text':
                break
            text = item.get('text', '')
            if not SYSTEM_REMINDER.sub('', text).strip():
                continue
            wrapper = {**first, 'content': content[:index+1]}
            if desktop_compact_context([wrapper]):
                return [wrapper, {**first, 'content': content[index+1:]}, *messages[1:]]
            break
    return messages


class DesktopHistory:
    """One checkpoint per native chat. No user messages or desktop credentials are copied."""
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS turns (chat TEXT PRIMARY KEY, scope TEXT NOT NULL, '
                       'expected TEXT NOT NULL, tail TEXT NOT NULL, session TEXT NOT NULL, '
                       'request TEXT NOT NULL, reply TEXT)')
            db.execute('CREATE INDEX IF NOT EXISTS turns_scope ON turns(scope, expected)')

    def previous(self, scope, prefix, tail, request_id):
        with closing(sqlite3.connect(self.path)) as db:
            if scope:
                row = db.execute('SELECT reply FROM turns WHERE scope=? AND request=?',
                                 (scope, request_id)).fetchone()
                if row:
                    if row[0] is None:
                        raise GatewayError('这条桌面请求已完成。', 409)
                    return None, json.loads(row[0])
            if not prefix:
                return None, None
            matches = db.execute('SELECT chat, session, expected FROM turns WHERE scope=? AND expected=? LIMIT 2',
                                 (scope, prefix)).fetchall()
            # A trimmed Desktop history can still prove continuity with the last complete exchange.
            if not matches and scope and tail:
                matches = db.execute('SELECT chat, session, expected FROM turns WHERE scope=? AND tail=? LIMIT 2',
                                     (scope, tail)).fetchall()
            return (matches[0] if len(matches) == 1 else None), None

    def consume(self, conversation):
        with closing(sqlite3.connect(self.path)) as db, db:
            changed = db.execute('DELETE FROM turns WHERE chat=? AND expected=?',
                                 (conversation.client_id, conversation.checkpoint)).rowcount
            if not changed:
                raise GatewayError('对话已有新消息，请刷新历史后重试。', 409)

    def save(self, conversation, tail, request_id, response):
        reply = json.dumps(response, ensure_ascii=False) if conversation.scope else None
        if reply and len(reply.encode()) > MAX_REQUEST:
            reply = None
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('INSERT OR REPLACE INTO turns VALUES (?,?,?,?,?,?,?)',
                       (conversation.client_id, conversation.scope, conversation.expected, tail,
                        conversation.session_id, request_id, reply))


class CloudCliError(GatewayError):
    """A safe error at the CloudCLI boundary; never exposes agent text or paths."""
    def __init__(self, message, status=502, *, route_reason=None):
        super().__init__(message, status)
        self.route_reason = route_reason
        self.error_type = {
            401: 'authentication_error', 403: 'permission_error', 404: 'not_found_error',
            413: 'request_too_large', 429: 'rate_limit_error', 529: 'overloaded_error',
        }.get(status, 'invalid_request_error' if 400 <= status < 500 else 'api_error')


class CloudCliHistoryMismatch(CloudCliError):
    """The caller supplied history that cannot be attached to a verified remote turn."""


class CloudCliStopped(ConnectionAbortedError):
    """CloudCLI confirmed that the execution owned by the Desktop stream stopped."""


class CloudCliNativeStop(CloudCliError):
    """The upstream response confirmed a stop initiated outside this gateway."""


class CloudCliBalanceStop(CloudCliNativeStop):
    def __init__(self):
        super().__init__('余额不足，已停止本轮对话。', 402, route_reason='balance_exhausted')


class CloudCliRejected(CloudCliError):
    """CloudCLI explicitly refused the request before starting it."""


class CloudCliSessionMissing(CloudCliRejected):
    """The native API confirmed the requested session does not exist."""


class CloudCliEditRefused(CloudCliRejected):
    """CloudCLI refused an edit before changing the transcript."""


class CloudCliWebResponseTooLarge(CloudCliError):
    """A native web response exceeded its read budget."""


class CloudCliWebAuthorizationError(CloudCliError):
    """The CloudCLI web identity is unavailable or no longer accepted."""

    code = 'cloudcli_web_auth_unavailable'

    def __init__(self, message):
        super().__init__(message, 503)


def cloudcli_web_login(port, credentials):
    try:
        with closing(HTTPConnection('127.0.0.1', port, timeout=8)) as conn:
            conn.request('POST', '/api/auth/login', json.dumps(credentials).encode(),
                         {'Content-Type': 'application/json'})
            with conn.getresponse() as response:
                if response.status in (401, 403):
                    raise CloudCliWebAuthorizationError('CloudCLI 拒绝了网关保存的网页登录信息。')
                if response.status != 200:
                    raise CloudCliError('CloudCLI 网页登录服务暂不可用。', 503)
                data = json.loads(response.read(16384))
        token = data.get('token')
        if isinstance(token, str) and re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', token):
            return token
    except (OSError, HTTPException, ValueError, AttributeError):
        pass
    raise CloudCliError('CloudCLI 未能验证桌面追问的身份。', 503)


def cloudcli_local_token(path):
    """Read a short-lived CloudCLI session issued by the local administrator."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError()
            raw = stream.read(4097)
        token = raw.decode('ascii').strip()
        if len(raw) <= 4096 and re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', token):
            claims = json.loads(base64.urlsafe_b64decode(token.split('.')[1]+'==='))
            if isinstance(claims, dict) and type(claims.get('exp')) is int and 0 < claims['exp']-time.time() <= 300:
                return token
    except (OSError, ValueError, RecursionError):
        pass
    raise CloudCliWebAuthorizationError('CloudCLI 桌面会话凭据缺失或已过期，请重新授权。')


def cloudcli_websocket():
    try:
        from websocket import create_connection, WebSocketException
    except ImportError:
        raise CloudCliError('桌面追问需要在网关上安装 websocket-client。', 503) from None
    return create_connection, WebSocketException


def cloudcli_attachment(block, number):
    source = block.get('source')
    source = source if isinstance(source, dict) else {}
    media, encoding, value = source.get('media_type'), source.get('type'), source.get('data')
    if media is None and encoding == 'text':
        media = 'text/plain'
    image = block.get('type') == 'image'
    if not isinstance(media, str) or not isinstance(value, str):
        raise CloudCliError('附件需要包含内嵌数据和 MIME 类型。', 400)
    if image:
        if not media.startswith('image/') or media not in CLOUDCLI_MEDIA:
            raise CloudCliError('CloudCLI 支持 PNG、JPEG、GIF 和 WebP 格式的图片。', 400)
    elif not DESKTOP_DOCUMENT_MEDIA.fullmatch(media):
        raise CloudCliError('CloudCLI 不支持该文档的 MIME 类型。', 400)
    if encoding != 'base64' and (encoding != 'text' or media not in DESKTOP_PREVIEW_MEDIA.values()):
        raise CloudCliError('请以 Base64 或文本形式提供附件内容。', 400)
    try:
        data = base64.b64decode(value, validate=True) if encoding == 'base64' else value.encode()
    except (ValueError, binascii.Error, UnicodeError):
        raise CloudCliError('附件数据无效，请重新添加附件。', 400) from None
    if not data:
        raise CloudCliError('桌面客户端发送了空附件。', 400)
    if len(data) > MAX_CLOUDCLI_ATTACHMENT:
        raise CloudCliError('每个附件必须小于 10 MiB。', 413)
    name = block.get('title')
    name = re.sub(r'[^\w.-]+', '_', name).strip('._')[:100] if isinstance(name, str) else ''
    if not name:
        name = f'attachment-{number}'
    extension = CLOUDCLI_MEDIA.get(media)
    if extension and not name.lower().endswith(extension):
        name += extension
    elif extension is None and not PurePosixPath(name).suffix:
        name += '.bin'
    return name, media, data


def desktop_read_attachments(messages, task, first_number):
    # Claude Desktop represents files opened in its composer as a native Read
    # preview. Only pair explicit references in this turn with their preview.
    candidates = []
    for message in reversed(messages):
        if message['role'] != 'user':
            break
        texts = [block.get('text') for block in blocks(message.get('content')) if block.get('type') == 'text']
        if candidates and (not texts or any(SYSTEM_REMINDER.sub('', text).strip()
                                            for text in texts if isinstance(text, str))):
            break
        candidates[:0] = [text for text in texts if isinstance(text, str)]
    files, consumed = [], set()
    pending = None
    for text in candidates:
        if match := DESKTOP_READ_INPUT.fullmatch(text):
            pending = None
            try:
                candidate = json.loads(match[1]).get('file_path')
            except (ValueError, AttributeError):
                continue
            path = binding_directory(candidate)
            if path and f'@"{candidate}"' in task:
                pending = (path, text)
        elif pending and (match := DESKTOP_READ_RESULT.fullmatch(text)):
            path, original = pending
            pending = None
            media = DESKTOP_PREVIEW_MEDIA.get(path.suffix.lower())
            if not media:
                continue
            lines = match[1].split('\n')
            if all(re.match(r'^[ \t]*\d+\t', line) for line in lines):
                contents = '\n'.join(line.partition('\t')[2] for line in lines)
                if contents:
                    files.append(cloudcli_attachment({'type': 'document', 'title': path.name,
                        'source': {'type': 'text', 'media_type': media, 'data': contents}}, first_number+len(files)))
                    consumed.update((original, text))
    return files, consumed


def cloudcli_failure(event, progress=None):
    detail = event.get('content') or event.get('error') or event.get('message')
    error = detail if isinstance(detail, dict) else {}
    statuses = (event.get('api_error_status'), event.get('statusCode'), event.get('status'), error.get('status'))
    status = next((n for n in statuses if type(n) is int and n in CLOUDCLI_ERROR_STATUS), None)
    detail = error.get('message', detail)
    provider_status = anthropic_error(event, detail)
    if provider_status in CLOUDCLI_ERROR_STATUS:
        status = provider_status
    if status is None:
        match = re.match(r'^API Error:\s*([45]\d\d)\b', detail) if isinstance(detail, str) else None
        if match and int(match[1]) in CLOUDCLI_ERROR_STATUS:
            status = int(match[1])
        elif isinstance(detail, str) and detail.startswith('Not logged in') and '/login' in detail:
            status = 401
        else:
            if progress is not None:
                return progress.incomplete('CloudCLI 未确认任务成功，请查看原会话。')
            status = 502
    return CloudCliError(f'CloudCLI 任务失败（HTTP {status}）。' if status != 502
                         else 'CloudCLI 未确认任务成功，请查看原会话。', status)


@dataclass
class CloudCliForm:
    server: str
    message: str
    fields: dict
    consent: str = '要将这些选项提交给此 MCP 服务吗？'

    @staticmethod
    def label(value):
        # The native answer envelope uses quoted question and option labels.
        return (isinstance(value, str) and 0 < len(value.strip()) <= 100 and value == value.strip()
                and not any(not c.isprintable() or c in '"<>' for c in value))

    @classmethod
    def read(cls, original):
        schema, server, message = (original.get(k) for k in ('requestedSchema','serverName','message'))
        if (original.get('mode','form') != 'form' or not cls.label(server) or not isinstance(message,str)
                or not message.strip() or len(message) > 3600 or not isinstance(schema, dict)
                or schema.get('type') != 'object' or set(schema)-{'type','properties','required','additionalProperties',
                                                                   'title','description','$schema'}
                or schema.get('additionalProperties',False) is not False):
            return None
        props, required = schema.get('properties'), schema.get('required',[])
        if (not isinstance(props,dict) or not 1 <= len(props) <= 3 or not isinstance(required,list)
                or not all(isinstance(key,str) and key in props for key in required)):
            return None
        form = cls(server,message,{})
        questions = []
        for key, field in props.items():
            if (not cls.label(key) or not isinstance(field,dict) or
                    set(field)-{'type','enum','oneOf','enumNames','title','description','default'}):
                return None
            title = field.get('title',key)
            if not cls.label(title):
                return None
            if field.get('type') == 'boolean' and not any(k in field for k in ('enum','oneOf','enumNames')):
                choices = {'是':True, '否':False}
            elif field.get('type') == 'string':
                if 'oneOf' in field and 'enum' not in field and 'enumNames' not in field:
                    rows = field['oneOf']
                    if not isinstance(rows,list) or not all(isinstance(x,dict) and set(x)=={'title','const'} for x in rows):
                        return None
                    values, labels = [x['const'] for x in rows], [x['title'] for x in rows]
                elif 'enum' in field and 'oneOf' not in field:
                    values = field['enum']
                    labels = field.get('enumNames',values)
                else:
                    return None
                if (not isinstance(values,list) or not isinstance(labels,list) or not 1 <= len(values) <= 4
                        or len(values) != len(labels) or not all(cls.label(x) for x in values+labels)
                        or len(set(labels)) != len(labels) or len(set(values)) != len(values)):
                    return None
                choices = dict(zip(labels,values))
            else:
                return None
            if key not in required:
                if '不填写' in choices:
                    return None
                choices['不填写'] = None
            if not 2 <= len(choices) <= 4:
                return None
            # Unique, stable even when two different fields have the same display title.
            name = title if title == key else f'{title} ({key})'
            if name in form.fields or name == form.consent:
                return None
            form.fields[name] = (key,choices)
            description=field.get('description')
            if description is not None and (not isinstance(description,str) or len(description)>400):
                return None
            questions.append({'question':name,'header':title[:12],'multiSelect':False,
                              'options':[{'label':label,'description':description or label} for label in choices]})
        questions.append({'question':form.consent,'header':'提交表单','multiSelect':False,'options':[
            {'label':'提交','description':'将选中的字段交给发起此请求的服务'},
            {'label':'拒绝','description':'结束这次请求，不提交字段'}]})
        return form, questions

    SKIPPED = '[User did not answer this question — they sent a message instead. Treat that message as their response; do not re-ask.]'
    SKIP_REASON = 'The user skipped this MCP form without submitting any fields.'

    def decision(self, answers, response):
        if answers.get(self.consent) == self.SKIPPED:
            return {**response, 'message': self.SKIP_REASON}
        if answers.get(self.consent) == '拒绝':
            return {**response,'message':'The user declined this MCP form.'}
        if not self.fields:
            if answers.get(self.consent) == '等待网页处理':
                return None
            raise CloudCliError('请在原网页处理这份表单，或明确选择拒绝。', 400)
        if answers.get(self.consent) != '提交':
            raise CloudCliError('请明确选择提交或拒绝此表单。',400)
        values = {}
        for question,(key,choices) in self.fields.items():
            label = answers.get(question)
            if label not in choices:
                raise CloudCliError('所选值不在这份 MCP 表单的选项中。',400)
            if choices[label] is not None:
                values[key] = choices[label]
        return {**response,'allow':True,'updatedInput':{'content':values}}


@dataclass
class CloudCliApproval:
    session: str
    request_id: str
    original: dict
    block: dict
    plan: Optional[str] = None
    upstream_tool: Optional[str] = None
    form: Optional[CloudCliForm] = None
    source_questions: Optional[list] = None

    @property
    def tool_name(self):
        return self.upstream_tool or self.block['name']

    @classmethod
    def read(cls, event, session, native_tools, plan_candidate, tool_approvals=False):
        request_id, original = event.get('requestId'), event.get('input')
        tool = event.get('toolName')
        if (not session or event.get('sessionId') != session or not isinstance(tool, str)
                or not isinstance(request_id, str) or not CLOUDCLI_SESSION_ID.fullmatch(request_id)
                or not isinstance(original, dict)):
            return None
        if tool == 'McpElicitation':
            if 'AskUserQuestion' not in native_tools:
                return None
            parsed = CloudCliForm.read(original)
            if parsed is None:
                # Preserve schemas and external authorization flows the picker cannot express.
                # Desktop can decline or wait for the original web form without sending consent.
                server = original.get('serverName')
                form = CloudCliForm(server if CloudCliForm.label(server) else 'MCP',
                                    '', {}, consent='这份表单需要在 CloudCLI 原会话中处理。')
                questions = [{'question':form.consent,'header':'网页表单','multiSelect':False,'options':[
                    {'label':'等待网页处理','description':'在 CloudCLI 填写，完成后此对话会继续'},
                    {'label':'拒绝','description':'拒绝此次请求，不向服务提供数据'}]}]
            else:
                form, questions = parsed
            card = {'type':'tool_use','id':'toolu_'+uuid.uuid4().hex,'name':'AskUserQuestion',
                    'input':{'questions':questions}}
            return cls(session,request_id,original,card,upstream_tool=tool,form=form)
        if tool not in ('AskUserQuestion', 'ExitPlanMode'):
            if (not tool_approvals or 'AskUserQuestion' not in native_tools
                    or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,100}', tool)
                    or len(json.dumps(original, ensure_ascii=False).encode()) > 24000):
                return None
            question = {'question': '是否允许 CloudCLI 执行上面显示的这一次操作？',
                        'header': '远端授权', 'multiSelect': False, 'options': [
                            {'label': '允许一次', 'description': '由 CloudCLI 执行这一项操作'},
                            {'label': '拒绝', 'description': '拒绝这一项操作'},
                        ]}
            fields = {'type': 'tool_use', 'id': 'toolu_'+uuid.uuid4().hex, 'name': 'AskUserQuestion',
                      'input': {'questions': [question]}}
            return cls(session, request_id, original, fields, upstream_tool=tool)
        if tool not in native_tools:
            return None
        if tool == 'ExitPlanMode':
            plan = original.get('plan')
            if plan is None and plan_candidate is not None:
                summary = {key: value for key, value in plan_candidate.items() if key != 'plan'}
                if summary == original:
                    plan = plan_candidate['plan']
            if (not isinstance(plan, str) or not plan.strip() or len(plan.encode()) > 24000
                    or len(json.dumps(original, ensure_ascii=False).encode()) > 28000):
                return None
            fields = {'type': 'tool_use', 'id': 'toolu_'+uuid.uuid4().hex, 'name': tool,
                      'input': {'allowedPrompts': []}}
            return cls(session, request_id, original, fields, plan)
        questions = original.get('questions')
        if not isinstance(questions, list) or not 1 <= len(questions) <= 4:
            return None
        clean = []
        for item in questions:
            if (not isinstance(item, dict) or not isinstance(item.get('question'), str) or not item['question'].strip()
                    or not isinstance(item.get('header'), str) or type(item.get('multiSelect')) is not bool):
                return None
            options = item.get('options')
            if not isinstance(options, list) or not 2 <= len(options) <= 4 or any(
                    not isinstance(option, dict) or not isinstance(option.get('label'), str) or not option['label']
                    or not isinstance(option.get('description'), str) for option in options):
                return None
            if any(q['question'] == item['question'] for q in clean):
                return None
            clean.append({key: item[key] for key in ('question', 'header', 'multiSelect')})
            clean[-1]['options'] = [{key: option[key] for key in ('label', 'description')} for option in options]
        block = {'type': 'tool_use', 'id': 'toolu_'+uuid.uuid4().hex, 'name': 'AskUserQuestion',
                 'input': {'questions': clean}}
        if len(json.dumps(block, ensure_ascii=False).encode()) > 24000:
            return None
        return cls(session, request_id, original, block)

    def localize_questions(self, translate):
        if self.tool_name != 'AskUserQuestion':
            return
        original = self.block['input']['questions']
        displayed = copy.deepcopy(original)
        fields = []
        for item in displayed:
            fields.extend((item, role) for role in ('question', 'header'))
            for option in item['options']:
                fields.extend((option, role) for role in ('label', 'description'))
        translated = translate([(role, owner[role]) for owner, role in fields])
        if not isinstance(translated, list) or len(translated) != len(fields):
            return
        for (owner, role), value in zip(fields, translated):
            if not isinstance(value, str):
                return
            if value != owner[role] and role in ('question', 'label'):
                value = value.strip()
                if not value or not value.isprintable() or '", "' in value or '"="' in value:
                    return
            owner[role] = value
        if displayed == original or len({item['question'] for item in displayed}) != len(displayed):
            return
        for source, item in zip(original, displayed):
            labels = [option['label'] for option in item['options']]
            if len(set(labels)) != len(labels):
                return
            if item['multiSelect'] and any(', ' in label for label in labels):
                if labels != [option['label'] for option in source['options']]:
                    return
        block = {**self.block, 'input': {'questions': displayed}}
        try:
            size = len(json.dumps(block, ensure_ascii=False).encode())
        except UnicodeError:
            return
        if size <= 24000:
            self.source_questions = original
            self.block = block

    def source_answers(self, answers):
        # Rendered text can identify a choice in Desktop, but only the CloudCLI
        # labels and question keys are sent in its permission response.
        original = {}
        for source, item in zip(self.source_questions, self.block['input']['questions']):
            options = {shown['label']: real['label'] for shown, real in zip(item['options'], source['options'])}
            answer = answers[item['question']]
            if answer in options:
                answer = options[answer]
            elif item['multiSelect']:
                choices = answer.split(', ')
                if all(choice in options for choice in choices):
                    answer = ', '.join(options[choice] for choice in choices)
            original[source['question']] = answer
        return original

    def decision(self, result, *, note='', review=None):
        decision = {'type': 'chat.permission-response', 'requestId': self.request_id, 'allow': False}
        if note and (self.tool_name != 'AskUserQuestion' or result.get('is_error') is True):
            raise CloudCliError('请将补充文字作为单独一条消息发送，再处理工具审批或关闭追问。', 400)
        if result.get('is_error') is True:
            return {**decision, 'message': 'The user declined or dismissed the request in Claude Desktop.'}
        content = result.get('content')
        if isinstance(content, list) and all(isinstance(item, dict) and item.get('type') == 'text'
                                              and isinstance(item.get('text'), str) for item in content):
            content = ''.join(item['text'] for item in content)
        if not isinstance(content, str) or len(content) > 32000:
            raise CloudCliError('Claude Desktop 返回了无法识别的答复。', 400)
        if self.plan is not None:
            approved = 'User has approved exiting plan mode. You can now proceed.'
            if content.startswith(approved) and self.only_context(content[len(approved):]):
                return {**decision, 'allow': True, 'updatedInput': self.original}
            if not content.startswith('User has approved your plan. You can now start coding.'):
                raise CloudCliError('Claude Desktop 未明确批准此计划。', 400)
            _, found, local_plan = content.partition('\n\n## Approved Plan:\n')
            if found:
                local_plan = re.split(r'\n\n<system-reminder>\s*## Exited Plan Mode\b', local_plan, maxsplit=1)[0]
            if not found or local_plan.strip() != self.plan.strip():
                raise CloudCliError('桌面端批准的计划与 CloudCLI 当前计划不一致。', 409)
            return {**decision, 'allow': True, 'updatedInput': self.original}
        answers, questions = self.question_answers(self.block, content)
        if self.form is not None:
            return self.form.decision(answers, decision)
        if self.upstream_tool is not None:
            selected = answers[questions[0]]
            if selected == '允许一次':
                return {**decision, 'allow': True, 'updatedInput': self.original}
            if selected == '拒绝':
                return {**decision, 'message': 'The user denied this tool request in Claude Desktop.'}
            raise CloudCliError('请为此次工具请求选择「允许一次」或「拒绝」。', 400)
        if self.source_questions is not None:
            answers = self.source_answers(answers)
            questions = list(answers)
        updated = {**self.original, 'answers': answers}
        if note:
            # The native tool returns annotations alongside the choices, in question order.
            last = questions[-1]
            annotations = updated.get('annotations', {})
            previous = annotations.get(last, {}) if isinstance(annotations, dict) else None
            if not isinstance(previous, dict) or not isinstance(previous.get('notes', ''), str):
                raise CloudCliError('CloudCLI 返回的追问标注无效。')
            text = review(note) if review is not None else note
            notes = '\n\n'.join(filter(None, (previous.get('notes'), text)))
            updated['annotations'] = {**annotations, last: {**previous, 'notes': notes}}
        return {**decision, 'allow': True, 'updatedInput': updated}

    @staticmethod
    def question_answers(block, content):
        # Desktop can render a different answer envelope for free-text input.
        prefix = 'Your questions have been answered: '
        suffix = '. You can now continue with these answers in mind.'
        if content.startswith('The user answered: '):
            prefix = 'The user answered: '
            suffix = ('. Read the answers carefully — they may request clarification, '
                      'changes, or that you not proceed — and follow what they actually say.')
        end = content.rfind(suffix)
        tail = content[end+len(suffix):]
        if not content.startswith(prefix) or end < len(prefix) or not CloudCliApproval.only_context(tail):
            raise CloudCliError('Claude Desktop 返回了无法识别的答复。', 400)
        body = content[len(prefix):end]
        questions = [item['question'] for item in block['input']['questions']]
        names = '|'.join(re.escape(question) for question in questions)
        pattern = f'(?:^|", )"({names})"="'
        matches = list(re.finditer(pattern, body))
        if (not matches or matches[0].start() != 0 or not body.endswith('"')
                or {match[1] for match in matches} != set(questions) or len(matches) != len(questions)):
            raise CloudCliError('Claude Desktop 的答复与原问题不匹配。', 400)
        answers = {match[1]: body[match.end():matches[index+1].start() if index+1 < len(matches) else -1]
                   for index, match in enumerate(matches)}
        if any(re.search(r'", "[^"\n]*"="', answer) for answer in answers.values()):
            raise CloudCliError('Claude Desktop 答复中包含无法识别的问题。', 400)
        if any(not answer.strip() or len(answer) > 4096 for answer in answers.values()):
            raise CloudCliError('Claude Desktop 的答复为空或超过大小限制。', 400)
        return answers, questions

    @staticmethod
    def only_context(text):
        return not re.sub(r'<system-reminder>.*?</system-reminder>', '', text, flags=re.S).strip()


@dataclass
class CloudCliPausedTurn:
    events: object
    progress: object
    question: CloudCliApproval
    previous_history: str
    project: str
    workspace: Optional[str]
    request: str
    reply: dict
    expected: str
    timer: Optional[threading.Timer] = None
    alternate_history: Optional[str] = None
    replayed_history: Optional[str] = None

    @property
    def histories(self):
        return (self.expected, self.alternate_history, self.replayed_history)


SSH_TRANSPORT_ERROR = re.compile(
    r'^(?:Connection timed out during banner exchange\b'
    r'|ssh: connect to host [^\n]+ port \d+: Connection (?:timed out|refused)\b'
    r'|kex_exchange_identification: read: Connection reset by peer\b'
    r'|Connection (?:reset|closed) by [^\n]+ port \d+\b'
    r'|client_loop: send disconnect: Broken pipe\b)', re.M)
ANSWER_FENCE = re.compile(r'[ \t]*(?:>[ \t]*)*(`{3,}|~{3,})(.*)')
TOOL_RESULT_MILESTONES = {
    'Bash': '命令已返回结果',
    'Edit': '文件修改操作已返回',
    'MultiEdit': '文件修改操作已返回',
    'NotebookEdit': '文件修改操作已返回',
    'Write': '文件修改操作已返回',
}


class CloudCliProgress:
    """Send assistant text and native thinking, with brief summaries for remote activity."""

    def __init__(self, stream, web_origin, native_tools=(), model=None, tool_approvals=False, device=None, *,
                 translate_answer=None, translate_question=None):
        self.stream = stream
        self.web_origin = web_origin
        self.native_tools = native_tools
        self.tool_approvals = tool_approvals
        self.permission_mode = None
        self.plan_candidate = None
        self.deferred_questions = []
        self.awaiting_decision = None
        self.decision_deadline = None
        self.on_session = None
        self.on_disconnect = None
        self.turn_watch = None
        self.live_usage = None
        self.budget_exhausted = False
        self.stop_requested = threading.Event()
        self.client_detached = threading.Event()
        self.output_closed = False
        self.stopping = threading.Event()
        self.dispatched = False
        self.dispatch_ms = None
        self.forwarded_text = None
        self.workspace_prompt_fingerprint = None
        self.turn_position = None
        self.edit_anchor = None
        self.session = None
        self.parts = []
        self.resume_turn = None
        self.resume_prompt = None
        self.reply_bytes = 0
        self.pending = ''
        self.sent = 0
        self.translate_answer = translate_answer
        self.translate_question = translate_question
        self.answer_parts = []
        self.answer_line = ''
        self.answer_fence = None
        self.has_assistant_text = False
        self.notice_chars = {'activity': 0, 'action': 0, 'alert': 0}
        self.milestones = set()
        self.last_todo_list = None
        self.thinking_chars = 0
        self.tools = {}
        self.tool_parents = {}
        self.agent_labels = {}
        self.task_labels = {}
        self.task_page_shown = False
        self.reported_results = set()
        self.announced_tools = set()
        self.previewed_results = set()
        self.activity_detail_bytes = 0
        self.device_command = shlex.split(device['command']) if device else ()
        self.device_name = 'Windows' if device and device['platform'] == 'windows' else '本机设备'
        self.device_tools = {}
        self.device_failure = False
        self.device_retry_reported = False
        self.tasks = {}
        self.followup_cutoff = None
        self.activity_reported = False
        self.permissions = {}
        self.questions = {}
        self.unrecognized = set()
        self.account_footer = None
        self.model = model
        self.reported_model = None
        self.other_models = set()

    def has_reader(self):
        return self.resume_turn is not None and self.resume_turn.reader is not None

    def write(self, text, kind='text'):
        self.flush_answer()
        self.write_part(text, kind)

    def write_answer(self, text, *, complete=False):
        if not text or self.output_closed:
            return
        if self.translate_answer is None:
            self.write_part(text)
            return
        if complete or self.stream is None or not getattr(self.stream, 'send_events', True):
            self.answer_parts.append(self.answer_line+text)
            self.answer_line = ''
            return

        # A paragraph may span several deltas, including its blank separator.
        lines = (self.answer_line + text).split('\n')
        self.answer_line = lines.pop()
        ready = 0
        for line in lines:
            self.answer_parts.append(line+'\n')
            fence = ANSWER_FENCE.fullmatch(line.rstrip('\r'))
            if fence:
                marker, info = fence.groups()
                if self.answer_fence is None:
                    self.answer_fence = marker
                elif marker.startswith(self.answer_fence) and not info.strip():
                    self.answer_fence = None
            if self.answer_fence is None and not line.strip():
                ready = len(self.answer_parts)
        if ready:
            paragraphs = ''.join(self.answer_parts[:ready])
            del self.answer_parts[:ready]
            self.write_translated_answer(paragraphs)

    def flush_answer(self):
        if not (self.answer_parts or self.answer_line):
            return
        text = ''.join(self.answer_parts)+self.answer_line
        self.answer_parts.clear()
        self.answer_line = ''
        self.answer_fence = None
        self.write_translated_answer(text)

    def write_translated_answer(self, text):
        if not self.output_closed:
            body = text.rstrip(' \t\r\n')
            translated = self.translate_answer(body) if body else ''
            self.write_part(translated+text[len(body):])

    def write_part(self, text, kind='text'):
        if not text or self.output_closed:
            return
        self.reply_bytes += len(text.encode('utf-8'))
        if self.reply_bytes > MAX_CLOUDCLI_REPLY:
            raise CloudCliError('CloudCLI 回复超过网关允许的大小。')
        if self.stream is not None and not self.client_detached.is_set():
            try:
                if kind == 'thinking':
                    self.stream.thinking(text)
                else:
                    self.stream.text(text)
            except ConnectionAbortedError:
                if self.on_disconnect is None:
                    raise
                self.on_disconnect(self.stream)
                if self.output_closed:
                    return
        turn = self.resume_turn
        with turn.changed if turn else nullcontext():
            if self.parts and self.parts[-1]['type'] == kind:
                self.parts[-1][kind] += text
            else:
                block = {'type': kind, kind: text}
                if kind == 'thinking':
                    block['signature'] = ''
                self.parts.append(block)
            if turn:
                turn.changed.notify_all()

    def notice(self, title, output=None, *, action=None, alert=False):
        # Routine activity goes out as thinking, so clients fold it away once the answer starts.
        # Requests for action and failures (alert) stay in the answer, where they cannot be missed.
        interactive = action is not None
        kind = 'text' if interactive or alert else 'thinking'
        lines = []
        if isinstance(output, str) and output.strip():
            preview = ''.join(c if c.isprintable() or c == '\n' else ' ' for c in output[:6000])
            lines = preview.split('\n')[:120]
            if len(output) > 6000 or preview.count('\n') >= 120:
                lines.append('…')
        if kind == 'thinking':
            body = '\n\n[SafeCode] '+title+''.join('\n  '+line for line in lines)
        else:
            body = '\n\n> **SafeCode** · '+title
            if lines:
                # Indented quoted code keeps Markdown and HTML from tool output inert.
                body += '\n>\n'+'\n'.join('>     '+line for line in lines)
            if action:
                body += '\n>\n> '+action
        bucket = 'action' if interactive else 'alert' if alert else 'activity'
        limit = {'action': 32000, 'alert': 16000, 'activity': 64000}[bucket]
        used = self.notice_chars[bucket]
        if used + len(body) > limit:
            if used <= limit:
                self.notice_chars[bucket] = limit + 1
                overflow = '后续活动超出显示上限，可在 CloudCLI 查看。'
                self.write(('\n\n[SafeCode] ' if kind == 'thinking' else '\n\n> **SafeCode** · ')+overflow+'\n\n', kind)
            return
        self.notice_chars[bucket] += len(body)
        self.write(body+'\n\n', kind)

    def milestone(self, title):
        if self.stream is None or not getattr(self.stream, 'send_events', True) or title in self.milestones:
            return
        self.milestones.add(title)
        self.write(f'\n\n> **SafeCode** · {title}\n\n')

    @staticmethod
    def fields(data, keys):
        if not isinstance(data, dict):
            return ''
        return '\n'.join(f'{label}: {data[key]}' for key, label in keys.items()
                         if type(data.get(key)) in (str, int) and data[key] != '')

    @staticmethod
    def tool_name(name):
        return name if isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_.:-]{1,100}', name) else 'CloudCLI'

    def open_session(self):
        if self.web_origin and self.session:
            return f'[打开 CloudCLI 原会话]({self.web_origin}/session/{self.session})'
        return f'打开 CloudCLI 会话 `{self.session}`' if self.session else '打开 CloudCLI 原会话'

    def question(self, data, source, action=None):
        questions = data.get('questions') if isinstance(data, dict) else None
        if not isinstance(questions, list):
            return
        details = []
        for question in questions:
            if not isinstance(question, dict) or not isinstance(question.get('question'), str):
                continue
            mode = '多选' if question.get('multiSelect') is True else '单选'
            header = question.get('header')
            heading = self.preview(header, 120) if isinstance(header, str) else ''
            lines = [f'{heading}（{mode}）', self.preview(question['question'], 1600)]
            options = question.get('options')
            if isinstance(options, list):
                for index, option in enumerate(options, 1):
                    if not isinstance(option, dict) or not isinstance(option.get('label'), str):
                        continue
                    label, description = option['label'], option.get('description')
                    line = f'{index}. {self.preview(label, 240)}'
                    if isinstance(description, str) and description:
                        line += ' — '+self.preview(description, 640)
                    lines.append(line)
            lines.append('其他：可在 CloudCLI 输入自定义答案。')
            details.append('\n'.join(lines))
        if not details:
            return
        fingerprint = hashlib.sha256('\n'.join(details).encode()).digest()
        if self.questions.get(fingerprint, source) != source:
            # The same question may arrive as both a tool call and an approval.
            del self.questions[fingerprint]
            return
        self.questions[fingerprint] = source
        for output in details:
            self.notice('Claude 提出了选择题', output,
                        action=action or self.open_session()+'查看题目并处理待答选项。')

    @staticmethod
    def preview(text, length):
        return text if len(text) <= length else text[:length-1]+'…'

    def permission(self, event):
        kind, request = event['kind'], event.get('requestId')
        if not isinstance(request, str) or not request:
            return
        if kind == 'permission_request':
            if request in self.permissions:
                return
            tool = self.tool_name(event.get('toolName'))
            self.permissions[request] = tool
            data = event.get('input')
            if tool == 'McpElicitation':
                source = self.fields(data, {'serverName':'MCP 服务', 'message':'请求'})
                self.notice('这份 MCP 表单请在 CloudCLI 填写', source, action=self.open_session()+'处理此请求。')
                return
            if tool == 'AskUserQuestion':
                self.question(data, kind)
            detail = self.fields(data, {'description': '说明', 'command': '命令', 'plan': '计划',
                                        'file_path': '文件', 'message': '消息', 'url': '网址'})
            waiting = '等待回答' if tool == 'AskUserQuestion' else '等待授权'
            self.notice(f'`{tool}` {waiting}', detail, action=self.open_session()+'处理此请求。')
            return
        tool = self.permissions.pop(request, 'CloudCLI')
        title = '已收到处理结果' if kind == 'permission_resolved' else '等待已取消'
        self.notice(f'`{tool}` {title}', event.get('reason'), alert=kind == 'permission_cancelled')

    def task(self, event):
        status = event.get('status')
        task = event.get('taskId')
        if not isinstance(task, str) or not task:
            return
        previous = self.tasks.get(task)
        event_type = event.get('event')
        if not status and (event.get('kind') == 'task_started' or event_type == 'started'
                           or event_type == 'progress' and previous is None):
            status = 'running'
        labels = {'running': '运行中', 'completed': '已完成', 'failed': '失败', 'stopped': '已停止'}
        if not isinstance(status, str) or status not in labels or previous in ('completed', 'failed', 'stopped') or status == previous:
            return
        self.tasks[task] = status
        self.activity()
        description = event.get('description')
        description = description.strip() if isinstance(description, str) else ''
        if task not in self.task_labels:
            self.task_labels[task] = self.preview(description, 160)
        summary = event.get('summary')
        summary = summary.strip() if isinstance(summary, str) else ''
        has_new_summary = bool(summary and summary not in (description, self.task_labels[task]))
        if status == 'completed':
            self.milestone('后台任务已完成')
        if status == 'running' and self.followup_cutoff is not None:
            self.milestone(BACKGROUND_RUNNING_NOTICE)
        if status == 'completed' and previous == 'running':
            detail = '任务 ID  '+self.preview(task, 100)
            if has_new_summary:
                detail += '\n'+self.preview(summary, 900)
            self.activity_detail('后台任务已完成', detail)
            return
        # Keep the stable task identifier alongside the name when parallel tasks share a title.
        rows = [self.task_labels[task], '任务 ID  '+self.preview(task, 100)]
        parent = event.get('parentToolUseId')
        if isinstance(parent, str) and parent in self.tools:
            rows.append('所属工具  '+self.agent_labels.get(parent,self.tools[parent]))
        if has_new_summary:
            rows.append(self.preview(summary, 900))
        agents = event.get('agents')
        if isinstance(agents, list):
            for agent in agents[:6]:
                if isinstance(agent, dict) and isinstance(agent.get('label'), str):
                    state = agent.get('state')
                    rows.append(self.preview(agent['label'], 100)+' · '+labels.get(state, '处理中')
                                if isinstance(state, str) else self.preview(agent['label'], 100))
        self.activity_detail('后台任务'+labels[status], '\n'.join(row for row in rows if row), alert=status == 'failed')
        if status == 'running' and self.web_origin and self.session and not self.task_page_shown:
            self.task_page_shown = True
            self.notice('后台任务管理', action=self.open_session()+'查看任务或停止其中一项。')

    def activity(self):
        if not self.activity_reported:
            self.activity_reported = True
            self.notice('正在执行工具操作')

    def show_todos(self, todos):
        lines = []
        for item in todos[:20]:
            if isinstance(item, dict) and isinstance(item.get('content'), str):
                status = item.get('status')
                mark = '☑' if status == 'completed' else '◉' if status == 'in_progress' else '☐'
                label = ' '.join(self.preview(item['content'], 160).split())
                if label:
                    lines.append(f'{mark} {label}')
        if len(todos) > 20:
            lines.append('…')
        if lines != self.last_todo_list:
            self.last_todo_list = lines
            self.activity_detail('任务清单', '\n'.join(lines) or '暂无任务')

    def activity_detail(self, title, output, *, alert=False):
        # Keep room for the assistant reply, decisions and completion notices.
        if alert:
            self.notice(title, output, alert=True)
            return
        budget = min(32000, MAX_CLOUDCLI_REPLY // 4)
        if self.activity_detail_bytes >= budget:
            return
        cost = 80 + len(title.encode()) + 6 * (output or '').count('\n') + len((output or '').encode())
        if self.activity_detail_bytes + cost > budget:
            self.activity_detail_bytes = budget
            self.notice('更多工具详情可在 CloudCLI 原会话查看')
            return
        self.activity_detail_bytes += cost
        self.notice(title, output)

    def track_device_command(self, identifier, data):
        command = data.get('command') if isinstance(data, dict) else None
        if not self.device_command or not isinstance(command, str):
            return
        try:
            args = shlex.split(command)
            config = args.index('-F')
        except ValueError:
            return
        if (args[0] != 'ssh' or args[config+1:config+2] != self.device_command[2:3]
                or self.device_command[-1] not in args[config+2:]):
            return
        self.device_tools[identifier] = self.device_failure
        if self.device_failure and not self.device_retry_reported:
            self.device_retry_reported = True
            self.notice(f'正在再次尝试连接 {self.device_name}')

    @staticmethod
    def result_preview(content):
        # CloudCLI also serializes multimodal result blocks as a JSON string.
        if isinstance(content, str) and content.lstrip().startswith('['):
            try:
                decoded = json.loads(content)
            except (ValueError, RecursionError):
                decoded = None
            if isinstance(decoded, list) and decoded:
                text_blocks = all(isinstance(b, dict) and b.get('type') == 'text'
                                  and isinstance(b.get('text'), str) for b in decoded)
                # A mixed result can contain media alongside an unknown block.
                # Keep its text only, so the raw encoded payload is never displayed.
                has_media = any(isinstance(b, dict) and isinstance(b.get('source'), dict)
                                and (b.get('type') in ('image', 'document', 'audio', 'video')
                                     or b['source'].get('type') == 'base64') for b in decoded)
                if text_blocks or has_media:
                    content = decoded
        if isinstance(content, list):
            content = '\n'.join(block['text'] for block in content if isinstance(block, dict)
                                and block.get('type') == 'text' and isinstance(block.get('text'), str))
        if isinstance(content, str):
            return CloudCliProgress.preview(content.strip(), 1600)

    def tool_result(self, event):
        identifier = event.get('toolId')
        if not isinstance(identifier, str):
            return
        parent = event.get('parentToolUseId') or self.tool_parents.get(identifier)
        if parent and (not isinstance(parent, str) or self.tool_parents.get(identifier) != parent or parent not in self.tools):
            return
        self.tools.setdefault(identifier, 'CloudCLI')
        result = event.get('toolResult')
        nested = result if isinstance(result, dict) else {}
        failed = any(item.get(flag) is True for item in (event, nested) for flag in ('isError', 'is_error'))
        output = event.get('content')
        retry = self.device_tools.pop(identifier, None)
        if retry is not None and isinstance(output, str):
            match = SSH_TRANSPORT_ERROR.search(output[:16384])
            if match:
                failed = True
                if not self.device_failure:
                    detail = '连接超时' if 'timed out' in match[0] else '连接中断'
                    self.notice(f'{self.device_name} SSH {detail}，本次命令未完成', alert=True)
                self.device_failure = True
            elif retry and self.device_failure and not failed and output.strip():
                self.device_failure = self.device_retry_reported = False
                self.notice(f'{self.device_name} 的后续命令已返回结果')
        if identifier in self.reported_results:
            return
        self.reported_results.add(identifier)
        tool = self.tools[identifier]
        if tool in ('AskUserQuestion','CloudCLI'):
            return
        if not failed:
            preview = (parent, tool)
            if preview in self.previewed_results:
                return
            self.previewed_results.add(preview)
        state = '失败' if failed else '已返回'
        if parent:
            if tool in ('ToolSearch', 'TaskStop'):
                return
            owner = self.agent_labels.get(parent,self.tools[parent])
            detail = self.result_preview(output) if tool != 'Bash' else None
            self.activity_detail(f'子任务 · `{tool}` {state}', owner+('\n'+detail if detail else ''), alert=failed)
        else:
            detail = None if tool == 'Bash' else self.result_preview(output)
            self.activity_detail(f'`{tool}` {state}', detail, alert=failed)
            if not failed and tool in TOOL_RESULT_MILESTONES:
                self.milestone(TOOL_RESULT_MILESTONES[tool])

    def incomplete(self, message, status=502):
        if self.device_failure:
            return CloudCliError(f'{self.device_name} 连接中断，本轮未完成。连接恢复后可在原对话重试。', 503)
        return CloudCliError(message, status)

    def report_thinking(self, content):
        remaining = 64000 - self.thinking_chars
        if remaining <= 0 or not isinstance(content, str) or not content:
            return
        if not content.strip() and (not self.parts or self.parts[-1]['type'] != 'thinking'):
            return
        # CloudCLI exposes a display excerpt, without a provider signature.
        preview = ''.join(c if c.isprintable() or c in '\n\t' else ' ' for c in content[:remaining])
        self.thinking_chars += len(preview)
        self.write(preview, 'thinking')

    def assistant(self, event, parent):
        value = event.get('content')
        if not isinstance(value, str) or not value:
            return
        if parent:
            return
        reported_model = event.get('model')
        if not (isinstance(reported_model, str) and reported_model.startswith('claude-')
                and MODEL.fullmatch(reported_model)):
            reported_model = None
        if reported_model:
            self.reported_model = reported_model
        requested_model = self.model.removesuffix('[1m]') if self.model else None
        if (reported_model and requested_model and requested_model not in CLOUDCLI_MODEL_SELECTORS
                and reported_model.removesuffix('[1m]') != requested_model
                and not (requested_model in CLAUDE_MODEL_FAMILIES
                         and cloudcli_model_family(reported_model) == requested_model)):
            self.other_models.add(reported_model)
        if event.get('compact') or event.get('isCompactSummary') or event.get('isLocalCommandStdout'):
            title = '上下文压缩摘要' if event.get('isCompactSummary') else (
                '本地命令输出' if event.get('isLocalCommandStdout') else '上下文压缩')
            self.notice(title, value)
        elif self.pending.startswith(value):
            self.write_answer(value[self.sent:], complete=True)
            self.pending = self.pending[len(value):]
            self.sent = max(0, self.sent-len(value))
            self.has_assistant_text |= bool(value.strip())
        else:
            self.write_answer(value[self.sent:] if value.startswith(self.pending) else value, complete=True)
            self.pending = ''
            self.sent = 0
            self.has_assistant_text |= bool(value.strip())
        self.flush_answer()

    def feed(self, event):
        kind = event.get('kind')
        parent = event.get('parentToolUseId')
        parent = parent if isinstance(parent, str) else None
        if kind == 'stream_delta':
            delta = event.get('content')
            if not isinstance(delta, str) or not delta:
                return
            if parent:
                return
            if len(self.pending) + len(delta) > MAX_CLOUDCLI_REPLY:
                raise CloudCliError('CloudCLI 回复超过网关允许的大小。')
            self.pending += delta
            # A provider can surface an error as text before it identifies the error.
            prefixes = ('API Error:', 'Not logged in')
            if not self.sent and any(p.startswith(self.pending) or self.pending.startswith(p) for p in prefixes):
                return
            self.write_answer(self.pending[self.sent:])
            self.sent = len(self.pending)
        elif kind == 'text':
            if event.get('role') == 'assistant':
                self.assistant(event, parent)
            elif event.get('isLocalCommand') is True:
                self.notice('本地命令', event.get('displayText') or event.get('content'))
        elif kind == 'thinking':
            if not parent:
                self.report_thinking(event.get('content'))
        elif kind == 'tool_use':
            tool, identifier = self.tool_name(event.get('toolName')), event.get('toolId')
            if not isinstance(identifier, str) or identifier in self.tools:
                return
            self.tools[identifier] = tool
            if parent:
                self.tool_parents[identifier] = parent
            data = event.get('toolInput')
            if tool in ('Agent', 'Task') and isinstance(data, dict) and isinstance(data.get('description'), str):
                self.agent_labels[identifier] = self.preview(data['description'].strip(), 160) or tool
            if tool == 'Bash':
                self.track_device_command(identifier, data)
            if tool == 'AskUserQuestion':
                if tool in self.native_tools:
                    self.deferred_questions.append(data)
                else:
                    self.question(data, kind)
            else:
                if tool == 'ExitPlanMode' and isinstance(data, dict) and isinstance(data.get('plan'), str):
                    self.plan_candidate = data
                self.activity()
                if not parent and tool == 'TodoWrite' and isinstance(data, dict) and isinstance(data.get('todos'), list):
                    self.show_todos(data['todos'])
                elif not parent and tool not in self.announced_tools:
                    self.announced_tools.add(tool)
                    detail = None
                    if tool != 'Bash':
                        detail = self.fields(data, {'description': '说明', 'command': '命令', 'file_path': '文件'})
                        detail = self.preview(detail, 600)
                    self.activity_detail(f'正在运行 `{tool}`', detail)
        elif kind == 'tool_result':
            self.tool_result(event)
            self.activity()
        elif kind in ('permission_request', 'permission_resolved', 'permission_cancelled'):
            self.permission(event)
        elif kind in ('task_started', 'task_status', 'task_notification'):
            self.task(event)
        elif kind == 'history_truncated':
            title = '已回到你编辑的位置，正在重新执行' if self.edit_anchor is not None else 'CloudCLI 调整了本轮上下文'
            self.notice(title, event.get('summary') or event.get('content'))
        elif kind == 'status':
            if event.get('text') != 'token_budget':
                self.notice('CloudCLI 状态', event.get('text') or event.get('content') or event.get('status'))
        elif isinstance(kind, str) and kind not in ('complete', 'session_created', 'stream_delta', 'stream_end'):
            if kind not in self.unrecognized:
                self.unrecognized.add(kind)
                self.notice('CloudCLI 返回了当前版本未识别的事件', kind)

    def finish(self, usage=None):
        for data in self.deferred_questions:
            self.question(data, 'tool_use', action='可以在当前 Desktop 对话中回复。')
        if self.other_models:
            self.notice('CloudCLI 报告本轮使用了其他模型', '\n'.join(sorted(self.other_models)), alert=True)
        if self.permissions:
            self.notice('CloudCLI 已结束本轮，仍有请求未报告处理结果',
                        action=self.open_session()+'查看状态。')
        if not self.has_assistant_text and not self.sent:
            self.notice('CloudCLI 已完成本轮，未返回额外的助手文字', alert=True)
        if self.account_footer is not None and usage is not None:
            self.flush_answer()
            lines = self.account_footer(self.reported_model or self.model, usage, self.live_usage)
            self.write_part(''.join('\n\n> **SafeCode** · '+line for line in lines)+'\n\n')
        return self.take_content()

    def take_content(self):
        self.flush_answer()
        content, self.parts = self.parts, []
        self.reply_bytes = 0
        return content

    def show_plan(self, approval):
        text = approval.plan
        prompts = approval.original.get('allowedPrompts')
        if isinstance(prompts, list) and prompts:
            text += '\n\nCloudCLI 提交的工具权限说明\n'+json.dumps(prompts, ensure_ascii=False, indent=2)
        text = ''.join(c if c in '\r\n\t' or c.isprintable() else ' ' for c in text)
        self.write('\n\n> **SafeCode** · 请先阅读云端计划，再在 Desktop 确认。\n>\n'
                   +'\n'.join('>     '+row for row in text.splitlines())+'\n\n')

    def show_tool_approval(self, approval):
        inputs = json.dumps(approval.original, ensure_ascii=False, indent=2)
        inputs = ''.join(c if c.isprintable() or c == '\n' else ' ' for c in inputs)
        self.write(f'\n\n> **SafeCode** · CloudCLI 等待授权 `{approval.tool_name}`\n>\n'
                   +'\n'.join('>     '+row for row in inputs.splitlines())+'\n\n')


class CloudCliSideProgress(CloudCliProgress):
    # The SDK shows only the answer in its side window. Activity belongs to its own run.
    def notice(self, title, output=None, *, action=None, alert=False):
        pass


def cloudcli_events(response, progress, expected_session=None, *, transport_socket=None):
    """Consume CloudCLI's one-line data events and require successful termination."""
    lines = total = 0
    usage = dict.fromkeys(CLOUDCLI_USAGE_FIELDS, 0)
    complete = False
    possible_error = None
    startup_deadline = time.monotonic() + CLOUDCLI_START_TIMEOUT

    def confirmation_timeout():
        if progress.decision_deadline is not None:
            return CloudCliError('等待 CloudCLI 确认追问答复超时。请先查看原会话的处理结果，再继续对话。',
                                 409, route_reason='question_ack_timeout')
        return CloudCliError('等待 CloudCLI 确认会话超时，请查看原会话后重试。', 504)

    while True:
        deadline = progress.decision_deadline if progress.decision_deadline is not None else startup_deadline
        remaining = deadline - time.monotonic() if deadline is not None else None
        if remaining is not None and remaining <= 0:
            raise confirmation_timeout()
        try:
            if isinstance(response, CloudCliSocketEvents):
                line = response.readline(MAX_REQUEST + 1, deadline)
            elif transport_socket is not None and response.isclosed():
                line = b''
            else:
                if transport_socket is not None:
                    transport_socket.settimeout(remaining)
                line = response.readline(MAX_REQUEST + 1)
        except TimeoutError:
            if deadline is None:
                raise CloudCliError('读取运行中的 CloudCLI 会话时连接超时。', 504) from None
            raise confirmation_timeout() from None
        if deadline is not None and time.monotonic() >= deadline:
            raise confirmation_timeout()
        lines += 1
        total += len(line)
        diagnostic(streamLines=lines, receivedBytes=total)
        if not line:
            break
        if len(line) > MAX_REQUEST:
            raise CloudCliError('CloudCLI 响应超过网关允许的大小。')
        if not line.startswith(b'data:'):
            continue
        try:
            event = json.loads(line[5:])
        except (ValueError, UnicodeError):
            raise CloudCliError('CloudCLI 返回了无效事件。') from None
        if not isinstance(event, dict):
            raise CloudCliError('CloudCLI 返回了无效事件。')
        kind, event_type = event.get('kind'), event.get('type')
        if kind == 'error' or event_type == 'error' or (kind != 'tool_result' and event.get('is_error') is True):
            if progress.budget_exhausted and progress.stopping.is_set():
                raise CloudCliBalanceStop()
            if complete and isinstance(response, CloudCliSocketEvents) and response.following:
                progress.notice('CloudCLI 的后台阶段返回了错误', event.get('message') or event.get('content'), alert=True)
                continue
            raise cloudcli_failure(event, progress)
        if event_type == 'status' and event.get('message') not in ('Session started', 'Repository cloned and session started'):
            progress.notice('CloudCLI 状态', event.get('message'))
        if event_type == 'session-id':
            candidate = event.get('sessionId')
            if not isinstance(candidate, str) or not CLOUDCLI_SESSION_ID.fullmatch(candidate):
                raise CloudCliError('CloudCLI 返回的会话 ID 无效。')
            if expected_session is not None and expected_session != candidate:
                raise CloudCliError('CloudCLI 恢复的会话与原会话不一致。')
            if progress.session is not None and progress.session != candidate:
                raise CloudCliError('CloudCLI 更改了当前任务的会话 ID。')
            opened = progress.session is None
            progress.session = candidate
            startup_deadline = None
            if opened:
                if progress.on_session:
                    progress.on_session(candidate)
                if not any(part['type'] == 'text' for part in progress.parts):
                    progress.milestone('已接收任务')
        if kind == 'text' and event.get('role') == 'assistant' and not event.get('parentToolUseId'):
            content = event.get('content')
            if event.get('isApiErrorMessage') is True or event.get('is_api_error_message') is True:
                raise cloudcli_failure(event, progress)
            if possible_error is not None and content != possible_error['content']:
                progress.feed(possible_error)
                possible_error = None
            if isinstance(content, str) and (re.match(r'^API Error:\s*[45]\d\d\b', content)
                    or content.startswith('Not logged in') and '/login' in content):
                # A successfully generated log example remains ordinary output.
                possible_error = event
                continue
        if possible_error is not None and kind == 'stream_delta' and not event.get('parentToolUseId'):
            progress.feed(possible_error)
            possible_error = None
        if kind == 'status' and event.get('text') == 'token_budget':
            budget = event.get('tokenBudget')
            if isinstance(budget, dict):
                usage.update({dst: budget[src] for dst, src in CLOUDCLI_USAGE_FIELDS.items()
                              if type(budget.get(src)) is int and budget[src] >= 0})
        if kind == 'complete':
            if event.get('aborted') is True:
                if progress.budget_exhausted and progress.stopping.is_set():
                    raise CloudCliBalanceStop()
                if progress.stopping.is_set():
                    raise CloudCliStopped('桌面端已停止本轮 CloudCLI 任务。')
                if progress.session and progress.dispatched:
                    raise CloudCliNativeStop('本轮已在 CloudCLI 中停止。请在原对话发送下一条消息。', 400)
                raise progress.incomplete('CloudCLI 任务已取消。', 409)
            # CloudCLI's Codex adapter maps turn.completed to a bare complete,
            # turn.failed to error, and suppresses a second completion with an exit code.
            native_codex_end = (isinstance(response, CloudCliSocketEvents) and codex_model(progress.model)
                                and event.get('provider') == 'codex' and 'exitCode' not in event
                                and event.get('actualSessionId') == progress.session and not event.get('error'))
            if event.get('success') is False or not (native_codex_end or
                    (type(event.get('exitCode')) is int and event['exitCode'] == 0)):
                raise cloudcli_failure(possible_error or event, progress)
            if native_codex_end:
                response.await_codex_usage = True
            complete = True
        if event_type == 'done':
            if progress.budget_exhausted and progress.stopping.is_set():
                raise CloudCliBalanceStop()
            if progress.session and complete:
                if progress.awaiting_decision:
                    raise CloudCliError('CloudCLI 尚未确认桌面端提交的答复。', 409)
                if possible_error is not None:
                    progress.feed(possible_error)
                return progress.session, progress.finish(usage), usage
            break
        if progress.awaiting_decision and event.get('requestId') == progress.awaiting_decision:
            if kind == 'permission_cancelled':
                raise CloudCliError('桌面答复被接收前，CloudCLI 追问已取消。', 409)
            if kind == 'permission_resolved':
                progress.awaiting_decision = None
                progress.decision_deadline = None
        if (progress.native_tools and not progress.output_closed and not progress.awaiting_decision
                and not complete and kind == 'permission_request'):
            question = CloudCliApproval.read(event, progress.session, progress.native_tools,
                                             progress.plan_candidate, progress.tool_approvals)
            if event.get('toolName') == 'ExitPlanMode':
                progress.plan_candidate = None
            if question is not None:
                progress.deferred_questions = [data for data in progress.deferred_questions if data != question.original]
                progress.permissions[question.request_id] = question.tool_name
                if question.plan is not None:
                    progress.show_plan(question)
                if question.upstream_tool is not None:
                    if question.form is not None:
                        form = question.form
                        if form.fields:
                            progress.notice('MCP 表单', form.server+'\n'+form.message)
                        else:
                            message = question.original.get('message')
                            detail = form.server+'\n'+progress.preview(message, 600) if isinstance(message, str) else form.server
                            progress.notice('MCP 网页表单', detail, action=progress.open_session()+'处理此请求。')
                    else:
                        progress.show_tool_approval(question)
                if progress.output_closed:
                    continue
                with response.keepalive() if isinstance(response, CloudCliSocketEvents) else nullcontext():
                    if progress.translate_question is not None:
                        question.localize_questions(progress.translate_question)
                    yield question
                continue
        progress.feed(event)
    if progress.budget_exhausted and progress.stopping.is_set():
        raise CloudCliBalanceStop()
    if possible_error is not None:
        raise cloudcli_failure(possible_error, progress)
    raise progress.incomplete('CloudCLI 已结束，本轮未收到经确认的回复。')


class CloudCliFollowupBoundary:
    def __init__(self):
        self.after_task_notification = False

    def new_user_turn(self, event):
        if event.get('kind') != 'text' or event.get('parentToolUseId'):
            return False
        preceded_by_notification = self.after_task_notification
        self.after_task_notification = False
        if event.get('role') != 'user':
            return False
        content = event.get('content')
        self.after_task_notification = isinstance(content, str) and content.lstrip().startswith('<task-notification>')
        # A native notification can be followed by an empty turn opener in the transcript.
        return not (self.after_task_notification or event.get('isSynthetic') is True
                    or preceded_by_notification and content == '(no content)')


class CloudCliSocketEvents:
    """Expose the chat WebSocket's normalized turn events to the Messages adapter."""

    PAUSED_HEARTBEAT_SECONDS = 10
    FIRST_STARTUP_CHECK_SECONDS = 1
    STARTUP_RECHECK_SECONDS = 10
    BACKGROUND_POLL_SECONDS = 3
    BACKGROUND_HISTORY_POLL_SECONDS = 12
    BACKGROUND_QUIET_SECONDS = 18

    def __init__(self, connection, session, text_only_deadline=None, *, background_state=None, progress=None):
        self.connection = connection
        self.session = session
        self.text_only_deadline = text_only_deadline
        self.started = False
        self.complete = False
        self.await_codex_usage = False
        self.first_frame = None
        self.startup_active = None
        self.background_state = background_state
        self.progress = progress
        self.following = False
        self.quiet_since = None
        self.background_history = None
        self.next_history_check = None
        self.followup_history_ids = set()
        self.followup_texts = Counter()
        self.recovered_texts = Counter()
        self.followup_boundary = CloudCliFollowupBoundary()

    @contextmanager
    def keepalive(self):
        # CloudCLI checks for pong every 30 seconds. While the HTTP turn waits
        # for a Desktop answer, no recv() is active to reply to its ping.
        finished = threading.Event()

        def send_pongs():
            _, websocket_error = cloudcli_websocket()
            while not finished.wait(self.PAUSED_HEARTBEAT_SECONDS):
                try:
                    self.connection.pong()
                except (OSError, websocket_error):
                    return

        worker = threading.Thread(target=send_pongs, daemon=True)
        worker.start()
        try:
            yield
        finally:
            finished.set()
            worker.join(timeout=1)

    def readline(self, limit, deadline):
        if not self.started:
            self.started = True
            if self.startup_active is None:
                self.first_frame = self.read_event(limit, deadline)
            else:
                interval = self.FIRST_STARTUP_CHECK_SECONDS
                while True:
                    try:
                        self.first_frame = self.read_event(limit, min(deadline, time.monotonic()+interval))
                        break
                    except TimeoutError:
                        if self.startup_active():
                            # CloudCLI reserves the run before the CLI can start.
                            return self.confirmed_session()
                        if time.monotonic() >= deadline:
                            raise
                        interval = self.STARTUP_RECHECK_SECONDS
            return self.confirmed_session() if self.first_frame else b''
        if self.first_frame is not None:
            event, self.first_frame = self.first_frame, None
            return event
        if self.following:
            return self.read_followup(limit)
        if self.complete:
            if self.await_codex_usage:
                self.await_codex_usage = False
                # Usage is optional and follows the successful Codex completion.
                # Bound that read and never consume text from a subsequent turn.
                _, websocket_error = cloudcli_websocket()
                try:
                    tail = self.read_event(limit, time.monotonic()+1)
                    if tail:
                        item = json.loads(tail[5:])
                        if item.get('kind') == 'error' or (item.get('kind') == 'status'
                                and item.get('text') == 'token_budget' and item.get('provider') == 'codex'):
                            return tail
                except (OSError, websocket_error):
                    pass
            return b'data: {"type":"done"}'
        return self.read_event(limit, deadline)

    def confirmed_session(self):
        return b'data: '+json.dumps({'type': 'session-id', 'sessionId': self.session}).encode()

    def recover_followup_history(self):
        if self.background_history is None:
            return True
        try:
            rows = self.background_history(self.progress.followup_cutoff)
        except CloudCliError:
            return False
        for row in rows:
            identifier, value = row['id'], row['text']
            if identifier in self.followup_history_ids:
                continue
            if self.followup_texts[value]:
                self.followup_texts[value] -= 1
            else:
                pending = self.progress.pending
                if pending and not value.startswith(pending):
                    # Keep an unrelated live text block intact until its final frame.
                    return False
                if not pending:
                    self.progress.write('\n\n')
                self.progress.assistant({'content':value,'model':row.get('model')},None)
                self.recovered_texts[value] += 1
            self.followup_history_ids.add(identifier)
        return True

    def close_followup(self, finished):
        self.following = False
        if finished:
            if self.recover_followup_history():
                self.progress.followup_cutoff = None
            self.progress.notice('后台任务已结束')
        return b'data: {"type":"done"}'

    def read_followup(self, limit):
        _, websocket_error = cloudcli_websocket()
        while True:
            if self.progress.stop_requested.is_set():
                # CloudCLI's foreground run has already ended. Its native
                # task controls can still stop work launched on this stream.
                for task, status in tuple(self.progress.tasks.items()):
                    if status == 'running':
                        with suppress(OSError, websocket_error):
                            self.connection.settimeout(self.BACKGROUND_POLL_SECONDS)
                            self.connection.send(json.dumps({'type': 'chat.stop-task', 'sessionId': self.session,
                                                             'taskId': task}))
                return self.close_followup(False)
            if self.progress.client_detached.is_set() and not self.progress.has_reader():
                if (getattr(self.progress.stream, 'desktop_turn_id', None)
                        and self.progress.stop_requested.wait(1.5)):
                    continue
                if not self.progress.has_reader():
                    return self.close_followup(False)
            if self.background_history is not None and time.monotonic() >= self.next_history_check:
                self.recover_followup_history()
                self.next_history_check = time.monotonic()+self.BACKGROUND_HISTORY_POLL_SECONDS
            try:
                frame = self.read_event(limit, time.monotonic()+self.BACKGROUND_POLL_SECONDS)
            except TimeoutError:
                alive = self.background_state()
                if alive is not False:
                    self.quiet_since = None
                    if alive is True:
                        self.progress.milestone(BACKGROUND_RUNNING_NOTICE)
                elif self.quiet_since is None:
                    self.quiet_since = time.monotonic()
                elif time.monotonic()-self.quiet_since >= self.BACKGROUND_QUIET_SECONDS:
                    return self.close_followup(True)
                continue
            except (OSError, websocket_error):
                return self.close_followup(False)
            if not frame:
                return self.close_followup(False)
            self.quiet_since = None
            return frame

    def read_event(self, limit, deadline):
        from websocket import ABNF, WebSocketTimeoutException
        effective_deadline = deadline
        if self.text_only_deadline is not None and (deadline is None or self.text_only_deadline <= deadline):
            effective_deadline = self.text_only_deadline
        while True:
            remaining = effective_deadline - time.monotonic() if effective_deadline is not None else None
            try:
                if remaining is not None and remaining <= 0:
                    raise WebSocketTimeoutException()
                self.connection.settimeout(remaining)
                # Control traffic is not a confirmation of a new turn.
                opcode, line = self.connection.recv_data(control_frame=True)
            except WebSocketTimeoutException:
                if self.text_only_deadline is not None and effective_deadline == self.text_only_deadline:
                    raise CloudCliError('CloudCLI 纯文本请求超时。', 504) from None
                raise TimeoutError() from None
            if opcode == ABNF.OPCODE_CLOSE:
                return b''
            if opcode in (ABNF.OPCODE_PING, ABNF.OPCODE_PONG):
                continue
            if not line:
                return b''
            if len(line) > limit:
                raise CloudCliError('CloudCLI 响应超过网关允许的大小。')
            event = json.loads(line)
            if not isinstance(event, dict):
                raise CloudCliError('CloudCLI 返回了无效的聊天事件。')
            kind, session = event.get('kind'), event.get('sessionId')
            if session and session != self.session:
                continue
            if self.text_only_deadline is not None and session == self.session and kind in (
                    'tool_use', 'tool_result', 'permission_request', 'task_started'):
                raise CloudCliError('CloudCLI 在纯文本请求中尝试调用工具。')
            if kind == 'protocol_error':
                code = event.get('code')
                if code == 'RUN_IN_PROGRESS':
                    raise CloudCliEditRefused('此 CloudCLI 会话已有任务正在运行。', 409)
                if code in ('ANCHOR_NOT_FOUND', 'ANCHOR_REQUIRED', 'ANCHOR_LOOKUP_FAILED', 'EDIT_NOT_SUPPORTED'):
                    raise CloudCliEditRefused('CloudCLI 无法确认要编辑的原消息。', 409)
                raise CloudCliError('CloudCLI 未接受桌面端发送的消息。', 400)
            if session == self.session and kind not in ('session_upserted', 'chat_subscribed', 'side_question',
                                                        'scheduled_messages_changed', 'loading_progress'):
                if codex_model(getattr(self.progress, 'model', None)):
                    if event.get('provider') not in (None, 'codex'):
                        raise CloudCliError('CloudCLI 返回的会话来源与 Codex 不一致。请核对原会话。', 409)
                if kind == 'complete':
                    self.complete = True
                    succeeded = event.get('exitCode') == 0 and event.get('success') is not False and not event.get('aborted')
                    if succeeded and not self.following and self.background_state:
                        cutoff = time.time()
                        running = 'running' in self.progress.tasks.values() or self.background_state() is True
                        # A settled task, including a stopped monitor, can trigger
                        # another automatic turn before a new task is registered.
                        if running or self.progress.tasks:
                            self.following = True
                            self.progress.followup_cutoff = cutoff
                            self.next_history_check = time.monotonic()+self.BACKGROUND_HISTORY_POLL_SECONDS
                            if running:
                                self.progress.milestone(BACKGROUND_RUNNING_NOTICE)
                elif self.followup_boundary.new_user_turn(event) and self.following:
                    return b''
                elif self.following and not event.get('parentToolUseId'):
                    if kind == 'stream_delta' and self.recovered_texts:
                        # Delta frames have no transcript row ID. Wait for their complete text
                        # before writing a block when the same block may already be on screen.
                        continue
                    if (kind == 'text' and event.get('role') == 'assistant' and isinstance(event.get('content'),str)
                            and not (event.get('isApiErrorMessage') or event.get('is_api_error_message'))):
                        value = event['content']
                        if self.recovered_texts[value]:
                            self.recovered_texts[value] -= 1
                            if not self.recovered_texts[value]:
                                del self.recovered_texts[value]
                            continue
                        self.followup_texts[value] += 1
                return b'data: '+(line.encode() if isinstance(line, str) else line)


class CloudCliStopWatch:
    settlement_poll_seconds = .2
    settlement_seconds = .6
    stopped_settlement_seconds = 2
    settlement_limit_seconds = 6

    def __init__(self, backend, progress, dispatch_ms):
        self.backend = backend
        self.progress = progress
        self.dispatch_ms = dispatch_ms
        self.can_abort = bool(backend.config.get('desktopQuestions'))
        self.finished = threading.Event()
        self.lock = threading.Lock()
        self.session = None
        self.opened_ms = None
        self.started_at = None
        self.attempted = False
        self.usage_check_at = 0

    def start(self, session):
        self.session = session
        self.opened_ms = int(time.time()*1000)
        threading.Thread(target=self.watch, daemon=True).start()

    def inactive(self, stream):
        return self.finished.is_set() or self.progress.stream is not stream

    def find_run(self):
        started = self.current_start()
        return started if started is not None and self.dispatch_ms <= started <= self.opened_ms else None

    def current_start(self):
        if codex_model(self.progress.model):
            return self.backend.running_since(self.session, provider='codex')
        return self.backend.running_since(self.session)

    def watch(self):
        if self.can_abort:
            try:
                self.started_at = self.find_run()
            except CloudCliError:
                pass
        while not self.finished.wait(.25):
            stream = self.progress.stream
            if self.progress.live_usage is not None and time.monotonic() >= self.usage_check_at:
                self.usage_check_at = time.monotonic() + 1
                if self.poll_usage() and self.can_abort:
                    self.progress.budget_exhausted = True
                    self.progress.stop_requested.set()
            if self.progress.stop_requested.is_set():
                self.stop(stream)
                if self.progress.live_usage is None:
                    return
                continue
            if stream is None:
                continue
            if not self.progress.client_detached.is_set() and (stream.disconnected()
                    or not stream.ping_if_idle(self.finished)):
                self.detach(stream)

    def poll_usage(self):
        if self.progress.live_usage is None or self.session is None:
            return False
        try:
            return self.progress.live_usage.poll(self.session, self.dispatch_ms)
        except (OSError, sqlite3.Error):
            try:
                meter = self.progress.live_usage
                return meter.registry.balance_exhausted(meter.key_id)
            except sqlite3.Error:
                return False

    def settle_usage(self):
        meter = self.progress.live_usage
        if meter is None or self.session is None:
            return
        # Native abort precedes the final transcript writes. Keep the Key's queue
        # slot until those writes have had a chance to arrive and be billed.
        quiet = self.stopped_settlement_seconds if self.progress.stop_requested.is_set() else self.settlement_seconds
        start = time.monotonic()
        deadline = start + self.settlement_limit_seconds
        last_change, previous = start, meter.billed_pending()
        while True:
            self.poll_usage()
            now, billed = time.monotonic(), meter.billed_pending()
            if billed != previous:
                last_change, previous = now, billed
            if now >= deadline or now - last_change >= quiet:
                return
            time.sleep(self.settlement_poll_seconds)

    def detach(self, stream):
        if not self.inactive(stream):
            turn = self.progress.resume_turn
            if turn is None:
                self.progress.client_detached.set()
            else:
                with turn.changed:
                    if not turn.client_detached.is_set():
                        turn.detached_at = turn.cursor()
                        turn.client_detached.set()

    def stop(self, stream):
        with self.lock:
            if self.attempted or self.session is None or self.inactive(stream):
                return
            if not self.can_abort:
                # The Agent API has no cancel operation. Keep reading this response
                # so its owner can recover the result without dispatching it again.
                self.attempted = True
                return
            if not self.progress.budget_exhausted:
                self.attempted = True
        try:
            connect, websocket_error = cloudcli_websocket()
        except CloudCliError:
            return
        try:
            # A replacement run created from the CloudCLI UI must never be stopped.
            started = self.started_at if self.started_at is not None else self.find_run()
            if started is None:
                return
            with closing(self.backend.web_socket(connect)) as ws:
                if self.inactive(stream) or self.current_start() != started:
                    return
                if self.inactive(stream):
                    return
                self.progress.stopping.set()
                ws.send(json.dumps({'type': 'chat.abort', 'sessionId': self.session}))
                self.attempted = True
                self.progress.output_closed = True
        except (OSError, CloudCliError, websocket_error):
            if self.progress.budget_exhausted and not self.attempted:
                self.progress.stopping.clear()
            return


_native_catalog_lock = threading.Lock()
_native_catalog_options = {}
_native_catalog_expires = 0.0


def native_cloudcli_options():
    """Read the work account's model choices without making a model request."""
    global _native_catalog_options, _native_catalog_expires
    with _native_catalog_lock:
        if time.monotonic() >= _native_catalog_expires:
            try:
                catalog = native_model_catalog(timeout=5, include_options=True)
                options = dict(catalog.get('options', {}))
                for row in catalog['data']:
                    model = row['id']
                    option = {'label': row.get('display_name'), 'description': row.get('description'),
                              'effort': {'values': [{'value': level} for level in row.get('supported_effort_levels', [])]}}
                    options.setdefault(model, option)
                    if row.get('supports_1m'):
                        options.setdefault(model+'[1m]', option)
                _native_catalog_options = options
                retry = 600 if options else 60
            except (GatewayError, OSError, ValueError, TypeError, AttributeError, KeyError):
                retry = 60
            _native_catalog_expires = time.monotonic()+retry
        return _native_catalog_options


@dataclass
class DesktopSteerReceipt:
    history: list
    reply: dict
    cursor: Optional[tuple] = None

    def after(self, response):
        if self.cursor is None:
            return self.reply
        index, offset = self.cursor
        content = response['content'][index:]
        prefix = self.reply['content'][0]
        if content and offset:
            block = content[0]
            kind = block['type']
            content[0] = {**block, kind: block[kind][offset:]}
            if not content[0][kind]:
                content.pop(0)
        if content and content[0]['type'] == 'text':
            prefix = {**prefix, 'text': prefix['text'] + content.pop(0)['text']}
        return {**response, 'content': [prefix, *content]}


@dataclass(frozen=True)
class CloudCliRestartTurn:
    session: str
    fingerprint: str
    prepared_ms: int
    previous_anchor: Optional[str]


class ActiveCloudCliTurn:
    def __init__(self, history):
        self.history = history
        self.client_detached = threading.Event()
        self.stop_requested = threading.Event()
        self.finished = threading.Event()
        self.changed = threading.Condition()
        self.fingerprint = None
        self.progress = None
        self.parts = ()
        self.response = None
        self.error = None
        self.reader = None
        self.reader_cursor = None
        self.detached_at = None
        self.desktop_turn_id = None
        self.steer_lock = threading.Lock()
        self.steers = {}

    def complete(self, response=None, error=None):
        with self.changed:
            self.response = response
            self.error = error
            self.changed.notify_all()

    def cursor(self):
        if not self.parts:
            return (0, 0)
        last = self.parts[-1]
        return len(self.parts)-1, len(last[last['type']])

    def steer_cursor(self, observer):
        with self.changed:
            if self.reader is not None and not self.reader.disconnected():
                return None
            original = self.progress.stream
            if not self.client_detached.is_set() and original is not None and original.disconnected():
                observer.detach(original)
            return self.reader_cursor or self.detached_at

    def steer_histories(self, messages, content):
        assistant = {'role': 'assistant', 'content': content}
        histories = []
        ordered = [*messages, assistant] if content else list(messages)
        with self.steer_lock:
            for receipt in self.steers.values():
                if receipt is None:
                    continue
                history = receipt.history
                reply = receipt.after({'role': 'assistant', 'content': content})
                if receipt.cursor is not None:
                    histories.append(history_signature(history, 'cloudcli'))
                histories.append(history_signature([*history, reply], 'cloudcli'))
                if content and receipt.cursor is None:
                    histories.append(history_signature([*history, reply, assistant], 'cloudcli'))
                ordered.extend((history[-1], reply))
                histories.append(history_signature(ordered, 'cloudcli'))
        return histories

    def steer_replies(self, response):
        with self.steer_lock:
            return [('steer:'+message_id, receipt, receipt.after(response))
                    for message_id, receipt in self.steers.items() if receipt is not None]

    def resume(self, stream, receipt=None):
        index, offset = receipt.cursor if receipt is not None else (0, 0)
        with self.changed:
            if self.reader is not None and not self.reader.disconnected():
                raise CloudCliError('此会话已有桌面连接正在恢复。', 409)
            self.reader = stream
            self.reader_cursor = (index, offset)
            self.desktop_turn_id = getattr(stream, 'desktop_turn_id', None)
        try:
            if receipt is not None:
                stream.text(receipt.reply['content'][0]['text'])
            while not stream.disconnected():
                with self.changed:
                    if self.error is not None:
                        raise self.error
                    chunks = []
                    if stream.send_events and index < len(self.parts):
                        for part in self.parts[index:]:
                            kind = part['type']
                            chunks.append((kind, part[kind][offset:]))
                            index += 1
                            offset = 0
                        index -= 1
                        offset = len(self.parts[index][self.parts[index]['type']])
                    response = self.response
                    if response is None and self.finished.is_set():
                        raise CloudCliError('原任务已结束，网关没有收到可恢复的结果。', 409)
                    if response is None and not any(text for _, text in chunks):
                        self.changed.wait(1)
                for kind, text in chunks:
                    stream.write(kind, text)
                with self.changed:
                    if self.reader is stream:
                        self.reader_cursor = (index, offset)
                if response is not None:
                    if receipt is not None:
                        response = receipt.after(response)
                    return {**response, 'id': stream.message_id} if stream.started else response
                stream.queue_ping()
            raise ConnectionAbortedError('恢复 CloudCLI 对话时桌面客户端已断开。')
        finally:
            with self.changed:
                if self.reader is stream:
                    self.reader = None


class CloudCliBackend:
    project_lock = threading.Lock()
    portable_lock = threading.Lock()
    portable_turns = WeakValueDictionary()

    def __init__(self, directory, config, device=None):
        self.config = config
        self.open_live_usage = None
        self.attach_live_usage = None
        self.requires_budget_abort = None
        self.device = device
        self.project_bindings = None
        self.desktop_policy = None
        self.codex_access = None
        self.agent_features = {}
        self.agent_features_until = 0
        self.desktop_key = None
        self.desktop_key_note = None
        self.portable_sources = None
        self.parallel = False
        self.active_conversations = {}
        self.active_lock = threading.Lock()
        self.paused_turns = {}
        self.approval_lock = threading.Lock()
        self.approval_token = None
        self.approval_expires = 0
        self.model_options_lock = threading.Lock()
        self.model_options = ({}, False)
        self.automatic_models = (
            config['hostControl'] is None and tuple(config['models']) == DEFAULT_CLOUDCLI_MODELS
            and Path(config['projectPath']) == (Path.home()/DEFAULT_CLOUDCLI_PROJECT).resolve())
        self.model_options_expires = 0
        self.path = directory/'cloudcli-history.sqlite3'
        # Display and capability changes preserve existing session bindings.
        identity = {k: v for k, v in config.items() if k not in ('webOrigin', 'desktopQuestions',
                                                                  'extendedContextModels', 'desktopToolApprovals')}
        identity['apiKey'] = hashlib.sha256(config['apiKey'].encode()).hexdigest()
        if config['hostControl'] is not None:
            # Workspace and shell settings do not change the identity of a saved conversation.
            identity['hostControl'] = {k: v for k, v in config['hostControl'].items()
                                       if k not in ('projectWorkspaces', 'allowSshShell')}
        legacy_scope = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        # Keep the original namespace (including all pending-request receipts) when
        # upgrading. Model catalogs and device display names may change between turns.
        authority = [config['port'], identity['apiKey'], config['projectPath'],
                     (config['hostControl'] or {}).get('clientId')]
        binding = hashlib.sha256(json.dumps(authority).encode()).hexdigest()
        self.upstream_binding = binding
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS upstream_scopes (binding TEXT PRIMARY KEY, scope TEXT NOT NULL)')
            db.execute('INSERT OR IGNORE INTO upstream_scopes VALUES (?,?)', (binding,legacy_scope))
            self.identity = db.execute('SELECT scope FROM upstream_scopes WHERE binding=?',(binding,)).fetchone()[0]
            db.execute('CREATE TABLE IF NOT EXISTS sessions (scope TEXT NOT NULL, history TEXT NOT NULL, '
                       'session TEXT NOT NULL, created REAL NOT NULL, PRIMARY KEY (scope, history))')
            db.execute('CREATE TABLE IF NOT EXISTS codex_usage (session TEXT PRIMARY KEY, '
                       'input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS session_projects (session TEXT PRIMARY KEY NOT NULL, '
                       'project TEXT NOT NULL, workspace TEXT, updated REAL NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS desktop_projects (path TEXT PRIMARY KEY, project_id TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS desktop_web_history (scope TEXT PRIMARY KEY, '
                       'project_id TEXT NOT NULL, session TEXT NOT NULL, path TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS desktop_followups (scope TEXT PRIMARY KEY, '
                       'session TEXT NOT NULL, after REAL NOT NULL, replies TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS imported_session_receipts (scope TEXT PRIMARY KEY, session TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS requests (identity TEXT PRIMARY KEY, scope TEXT NOT NULL, '
                       'reply TEXT, created REAL NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS side_sessions (upstream TEXT, session TEXT, created REAL NOT NULL, '
                       'PRIMARY KEY (upstream,session))')
            db.execute('CREATE TABLE IF NOT EXISTS desktop_resume_receipts (scope TEXT PRIMARY KEY, '
                       'request TEXT NOT NULL, session TEXT NOT NULL, prompt TEXT NOT NULL, finished REAL NOT NULL)')
            db.execute('CREATE INDEX IF NOT EXISTS desktop_resume_prompt ON desktop_resume_receipts(prompt)')
            db.execute('CREATE TABLE IF NOT EXISTS compact_receipts (scope TEXT PRIMARY KEY, history TEXT NOT NULL, '
                       'session TEXT NOT NULL, marker TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS request_operations (identity TEXT PRIMARY KEY, '
                       'operation TEXT NOT NULL, pending INTEGER NOT NULL)')
            db.execute('CREATE INDEX IF NOT EXISTS request_operations_pending ON request_operations(operation) WHERE pending=1')
            db.execute('CREATE TABLE IF NOT EXISTS interrupted_continuations (scope TEXT PRIMARY KEY, '
                       'request TEXT NOT NULL, session TEXT NOT NULL, '
                       'history TEXT NOT NULL, fingerprint TEXT NOT NULL, dispatched INTEGER NOT NULL, ended INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS restart_turn_receipts (request TEXT PRIMARY KEY, '
                       'session TEXT NOT NULL, history TEXT NOT NULL, fingerprint TEXT NOT NULL, '
                       'prepared_ms INTEGER NOT NULL, previous_anchor TEXT)')
            db.execute('CREATE INDEX IF NOT EXISTS restart_turn_history ON restart_turn_receipts(history)')
            db.execute('CREATE TABLE IF NOT EXISTS desktop_scope_aliases (scope TEXT PRIMARY KEY, original TEXT NOT NULL, '
                       'retry_fingerprint TEXT NOT NULL)')
            db.execute('CREATE INDEX IF NOT EXISTS desktop_scope_retries ON desktop_scope_aliases(retry_fingerprint)')
            # A receipt identifies an issued card. It never authorizes a tool decision.
            db.execute('CREATE TABLE IF NOT EXISTS question_receipts (scope TEXT PRIMARY KEY, history TEXT NOT NULL, '
                       'card TEXT NOT NULL, session TEXT NOT NULL, model TEXT NOT NULL, project TEXT NOT NULL, '
                       'workspace TEXT, created REAL NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS desktop_question_repairs (scope TEXT NOT NULL, '
                       'trigger TEXT NOT NULL, card TEXT NOT NULL, PRIMARY KEY (scope,trigger))')
            db.execute('CREATE TABLE IF NOT EXISTS session_state (scope TEXT NOT NULL, session TEXT NOT NULL, '
                       'model TEXT NOT NULL, tip_anchor TEXT, updated REAL NOT NULL, PRIMARY KEY (scope, session))')
            db.execute('CREATE TABLE IF NOT EXISTS edit_turns (scope TEXT NOT NULL, session TEXT NOT NULL, '
                       'prefix TEXT NOT NULL, position INTEGER NOT NULL, anchor TEXT NOT NULL, '
                       'updated REAL NOT NULL, PRIMARY KEY (scope, session, prefix))')
            db.execute('CREATE TABLE IF NOT EXISTS session_device_targets (session TEXT PRIMARY KEY, '
                       'machine TEXT NOT NULL, device TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS desktop_branch_receipts (scope TEXT PRIMARY KEY, '
                       'fingerprint TEXT NOT NULL, session TEXT UNIQUE, created REAL NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS workspace_prompts (scope TEXT NOT NULL, session TEXT NOT NULL, '
                       'position INTEGER NOT NULL, fingerprint TEXT NOT NULL, PRIMARY KEY (scope, session))')
            db.execute('CREATE TABLE IF NOT EXISTS stopped_before_anchor (scope TEXT NOT NULL, session TEXT NOT NULL, '
                       'prefix TEXT NOT NULL, prior_anchor TEXT, PRIMARY KEY (scope,session))')
            db.execute('CREATE TABLE IF NOT EXISTS anchor_receipts (scope TEXT NOT NULL, session TEXT NOT NULL, '
                       'prefix TEXT NOT NULL, position INTEGER NOT NULL, fingerprint TEXT NOT NULL, '
                       'dispatched INTEGER NOT NULL, ended INTEGER NOT NULL, PRIMARY KEY (scope,session))')
            db.execute('CREATE TABLE IF NOT EXISTS delayed_edit_anchors (scope TEXT NOT NULL, session TEXT NOT NULL, '
                       'prefix TEXT NOT NULL, position INTEGER NOT NULL, fingerprint TEXT NOT NULL, '
                       'dispatched INTEGER NOT NULL, ended INTEGER NOT NULL, PRIMARY KEY (scope,session,prefix,position))')

    def verified_model_options(self, *, refresh=False):
        if not self.config.get('desktopQuestions'):
            return {}, False
        with self.model_options_lock:
            if not refresh and time.monotonic() < self.model_options_expires:
                return self.model_options
            try:
                body = self.fetch_model_options()
                listing = body['data']['models']
                options = {entry['value']: entry for entry in listing['OPTIONS']
                           if isinstance(entry, dict) and isinstance(entry.get('value'), str)
                           and CLOUDCLI_MODEL_ID.fullmatch(entry['value'])}
                if refresh and not options:
                    raise ValueError('CloudCLI 返回的模型列表为空。')
                self.model_options = options, listing.get('CUSTOM_MODELS_ONLY') is True
                self.model_options_expires = time.monotonic()+600
            except CloudCliWebAuthorizationError:
                if refresh:
                    raise
                self.model_options_expires = time.monotonic()+60
            except (CloudCliError, OSError, HTTPException, ValueError, TypeError, KeyError, RecursionError):
                if refresh:
                    raise CloudCliError('CloudCLI 网页模型列表暂不可用。', 503) from None
                self.model_options_expires = time.monotonic()+60
            return self.model_options

    def fetch_model_options(self):
        return self.web_request('GET', '/api/providers/claude/models', timeout=CLOUDCLI_SETUP_SECONDS)

    def codex_provider_models(self):
        status = self.web_request('GET', '/api/providers/codex/auth/status', timeout=CLOUDCLI_SETUP_SECONDS)['data']
        if (status.get('provider') != 'codex' or status.get('installed') is not True
                or status.get('authenticated') is not True):
            raise CloudCliError('Codex 尚未就绪。请在 CloudCLI 的 Codex 账户页确认安装和登录状态。', 503)
        catalog = self.web_request('GET', '/api/providers/codex/models', timeout=CLOUDCLI_SETUP_SECONDS)['data']
        if catalog['provider'] != 'codex' or not isinstance(catalog['models']['OPTIONS'], list):
            raise ValueError()
        return catalog['models']

    def sync_codex_catalog(self, permitted):
        """Refresh CLI metadata without an inference request. Only add missing, visible account models."""
        if not self.config.get('desktopQuestions') or not permitted(None):
            return
        cli = Path.home()/'.local/bin/codex'
        if not cli.is_file() or not os.access(cli, os.X_OK):
            return
        models = self.codex_provider_models()
        if models.get('CUSTOM_MODELS_ONLY') is not False or models.get('BEDROCK'):
            return
        # Run the user's CLI outside a project. Let it handle its own login and cache.
        subprocess.run([str(cli), 'debug', 'models'], cwd=Path.home(), stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=25)
        self.register_codex_models(models, permitted)

    def register_codex_models(self, models, permitted):
        levels = models.get('EFFORT_LEVELS')
        if (models.get('CUSTOM_MODELS_ONLY') is not False or models.get('BEDROCK')
                or not isinstance(levels, list)):
            return
        known = {r['value'] for r in models['OPTIONS'] if isinstance(r, dict) and isinstance(r.get('value'), str)}
        for slug, row in codex_catalog_rows().items():
            if slug in known:
                continue
            supported = [item.get('effort') for item in row.get('supported_reasoning_levels', [])
                         if isinstance(item, dict)]
            values = [level for level in CODEX_EFFORTS if level in levels and level in supported]
            if not values or not permitted(CODEX_PREFIX+slug):
                continue
            default = row.get('default_reasoning_level')
            if default not in values:
                default = 'medium' if 'medium' in values else values[0]
            # Derive the label from the validated slug, never copy arbitrary catalog text into Desktop.
            version, _, variant = slug[4:].partition('-')
            label = ('GPT-'+version+' '+variant.replace('-', ' ').title()).rstrip()
            entry = dict(id=slug, model=label, effort=dict(values=values, default=default))
            try:
                self.web_request('POST', '/api/providers/codex/models', json.dumps(entry).encode(), timeout=4)
            except CloudCliError as error:
                if error.status != 409:
                    raise

    def codex_choices(self, *, access=None):
        # The shared management backend must never retain a particular editor's authorization.
        permitted = self.codex_access if access is None else access
        if not permitted or not permitted() or not self.config.get('desktopQuestions'):
            raise CloudCliError('请核对当前 Key 的模型权限和 CloudCLI 的 Codex 登录状态。', 403)
        try:
            options = {o['value']: o for o in self.codex_provider_models()['OPTIONS']
                       if isinstance(o, dict) and isinstance(o.get('value'), str)}
            account = codex_account_models()
            if not account:
                raise CloudCliError('未读到 Codex 账户的可用模型。请在服务器刷新 Codex 模型目录后重试。', 503)
            choices = {}
            for slug, efforts in account.items():
                if slug not in options:
                    continue
                option = options[slug]
                label = option.get('label')
                levels = self.supported_efforts(option)
                model = CODEX_PREFIX+slug
                choices[model] = {
                    'id': model, 'type': 'model',
                    'desktop_model_id': CODEX_DESKTOP_PREFIX+slug.removeprefix('gpt-'),
                    'display_name': label[:80] if isinstance(label, str) and label.strip() and label.isprintable() else slug,
                    'supported_effort_levels': [v for v in CODEX_EFFORTS if v in levels and v in efforts],
                }
            return choices
        except (ValueError, AttributeError, KeyError, TypeError, RecursionError):
            raise CloudCliError('CloudCLI 返回的 Codex 模型目录无效。请刷新模型列表后重试。', 503) from None

    def append_codex_models(self, data, allowed_models, *, desktop=False):
        if self.codex_access is None or (allowed_models is not None and not any(map(codex_model, allowed_models))):
            return
        # A disconnected optional provider must never break Claude discovery.
        try:
            choices = self.codex_choices()
        except CloudCliError:
            return
        for model, row in choices.items():
            if allowed_models is not None and model not in allowed_models:
                continue
            if desktop:
                # Desktop only caps an existing effort picker with maxEffort.
                # Borrow its five-level UI profile without changing the GPT route.
                # Do not advertise unsupported intermediate levels or give a
                # fixed Ultra preset an editable effort.
                levels = tuple(v for v in row['supported_effort_levels'] if v in EFFORT_ORDER)
                if len(levels) >= 2 and levels == EFFORT_ORDER[:len(levels)]:
                    row = {**row, 'behaves_as': 'claude-sonnet-5'}
            data.append(row)
            # Desktop's effort enum ends at max. Use a separate fixed-effort route,
            # never reinterpret max, and do not add a billable model identity.
            if desktop and 'ultra' in row['supported_effort_levels']:
                slug = model.removeprefix(CODEX_PREFIX)
                data.append({'id': CODEX_ULTRA_PREFIX+slug, 'type': 'model',
                             'desktop_model_id': CODEX_DESKTOP_ULTRA_PREFIX+slug.removeprefix('gpt-'),
                             'display_name': row['display_name']+' · Ultra'})

    def model_choices(self):
        provider, custom_only = self.verified_model_options()
        if provider and not self.automatic_models:
            choices = dict(provider)
            if not custom_only:
                for model in self.config['models']:
                    if cloudcli_model_family(model) in provider:
                        choices.setdefault(model, {})
        elif not self.automatic_models:
            choices = {model: provider.get(model, {}) for model in self.config['models']}
        elif custom_only:
            choices = dict(provider)
        else:
            native = native_cloudcli_options()
            # CloudCLI supplies the current labels and effort options. Native discovery also supplies
            # concrete IDs and capabilities when the account only has an Agent API Key.
            choices = {model: {**native.get(model, {}), **option} for model, option in provider.items()}
            for model, option in native.items():
                choices.setdefault(model, option)
            if not choices:
                choices = dict.fromkeys(self.config['models'], {})
            else:
                # Existing Desktop profiles may still send the old concrete ID when CloudCLI
                # advertises that model family by alias. Keep those IDs usable during refresh.
                for model in self.config['models']:
                    if cloudcli_model_family(model) in provider:
                        choices.setdefault(model, {})
            self.route_resolved_models(choices, native, provider)
        for model in self.config.get('extendedContextModels', []):
            if model in choices:
                choices.setdefault(model+'[1m]', provider.get(model+'[1m]', choices[model]))
        return choices

    @staticmethod
    def route_resolved_models(choices, native, provider):
        # CloudCLI validates effort against its own model IDs. When native discovery
        # proves which concrete version a family alias selects, use the CloudCLI alias
        # for existing Desktop configs that still request that exact version.
        for alias in CLAUDE_MODEL_FAMILIES:
            resolved = native.get(alias, {}).get('behaves_as')
            if alias not in choices or not resolved or resolved == alias:
                continue
            for suffix in ('', '[1m]'):
                current, target = resolved+suffix, alias+suffix
                if current in choices and current not in provider and target in choices:
                    choices[current] = {**choices[current], 'route': target,
                                        'effort': choices[target].get('effort', choices[current].get('effort'))}

    @staticmethod
    def supported_efforts(option):
        effort = option.get('effort')
        levels = effort.get('values') if isinstance(effort, dict) else None
        return [level.get('value') for level in levels if isinstance(level, dict)] if isinstance(levels, list) else []

    @staticmethod
    def desktop_model_identity(model, option, native):
        base = model.removesuffix('[1m]')
        # CloudCLI's best selects Fable when available, and Opus otherwise.
        # Opus Plan normally executes on Sonnet and changes to Opus in Plan mode.
        fallback = {'best': ('fable', 'opus'), 'opusplan': ('sonnet',)}
        candidates = (option.get('behaves_as'), option.get('resolvedModel'),
                      *(native.get(alias, {}).get('behaves_as')
                        for alias in (model, base, *fallback.get(base, ()))))
        for candidate in candidates:
            if isinstance(candidate, str) and candidate.startswith('claude-') and MODEL.fullmatch(candidate):
                return candidate.removesuffix('[1m]')
        return None

    def web_desktop_catalog(self, allowed_models):
        provider, custom_only = self.verified_model_options(refresh=True)
        native = native_cloudcli_options() if not custom_only else {}
        data = []
        for model, option in provider.items():
            if codex_model(model):
                continue
            if allowed_models is not None and model not in allowed_models:
                continue
            levels = self.supported_efforts(option)
            label = option.get('label')
            label = label if isinstance(label, str) and label.strip() and label.isprintable() else model
            row = {'id': model, 'type': 'model', 'display_name': label[:160],
                   'supported_effort_levels': [level for level in EFFORT_ORDER if level in levels]}
            if model.endswith('[1m]'):
                # Desktop otherwise invents a label for the context variant.
                row['desktop_model_id'] = DESKTOP_CONTEXT_MODEL_PREFIX+model.removesuffix('[1m]')
            elif model in (*CLAUDE_MODEL_FAMILIES, *CLOUDCLI_MODEL_SELECTORS):
                row['desktop_model_id'] = DESKTOP_MODEL_ALIAS_PREFIX+model
            resolved = self.desktop_model_identity(model, option, native)
            if resolved and levels:
                row['behaves_as'] = resolved
            data.append(row)
        self.append_codex_models(data, allowed_models, desktop=True)
        return {'data': data, 'has_more': False, 'first_id': data[0]['id'] if data else None,
                'last_id': data[-1]['id'] if data else None}

    def catalog(self, allowed_models=None, *, web_desktop=False):
        if web_desktop and self.config.get('desktopQuestions'):
            return self.web_desktop_catalog(allowed_models)
        choices = self.model_choices()
        if allowed_models is not None:
            choices = {model: option for model, option in choices.items()
                       if option.get('route', model) in allowed_models}
        provider, custom_only = self.verified_model_options()
        # Configured gateways use the web catalog for the available routes and
        # efforts. The CLI fills in model identities absent from the web rows.
        # Give that information only to non-custom selectors.
        native = native_cloudcli_options() if provider and not custom_only and any(
            model.removesuffix('[1m]') in (*CLAUDE_MODEL_FAMILIES, *CLOUDCLI_MODEL_SELECTORS)
            and self.supported_efforts(option) and not self.desktop_model_identity(model, option, {})
            for model, option in choices.items()) else {}
        families = set()
        data = []
        for model, option in choices.items():
            if codex_model(model):
                continue
            base = model.removesuffix('[1m]')
            if model != base and base in choices:
                continue  # Desktop expands supports1m into a context variant in its picker.
            family = cloudcli_model_family(model)
            default = family is not None and family not in families
            families.add(family)
            name = option.get('label')
            name = name if isinstance(name, str) and name.strip() and name.isprintable() else model
            levels = self.supported_efforts(option)
            extended_option = choices.get(model+'[1m]')
            if extended_option is not None and not levels:
                levels = self.supported_efforts(extended_option)
            row = {'id': model, 'type': 'model', 'display_name': name[:160],
                   'anthropic_family_tier': family, 'is_family_default': default,
                   'supported_effort_levels': [level for level in EFFORT_ORDER+('ultracode',) if level in levels],
                   'supports_1m': extended_option is not None or model != base}
            description = option.get('description')
            if isinstance(description, str) and description.isprintable():
                row['description'] = description[:320]
            resolved = self.desktop_model_identity(model, option, native)
            if resolved and (levels or model.startswith('claude-')):
                row['behaves_as'] = resolved
            if model != base:
                row['prefer_1m'] = True
            if base in (*CLAUDE_MODEL_FAMILIES, *CLOUDCLI_MODEL_SELECTORS):
                alias = DESKTOP_MODEL_ALIAS_PREFIX+model
                if alias not in choices:
                    row['desktop_model_id'] = alias
            ultracode_id = DESKTOP_ULTRACODE_PREFIX+model
            if 'ultracode' in levels and ultracode_id not in choices:
                row['desktop_ultracode_model_id'] = ultracode_id
                row['ultracode_supports_1m'] = model != base or (extended_option is not None
                    and 'ultracode' in self.supported_efforts(extended_option))
            data.append(row)
        self.append_codex_models(data, allowed_models)
        if not data and allowed_models is None:
            raise CloudCliError('当前 CloudCLI 供应商没有可选模型。', 503)
        return {'data': data, 'has_more': False, 'first_id': data[0]['id'] if data else None,
                'last_id': data[-1]['id'] if data else None}

    def managed_models(self):
        provider, _ = self.verified_model_options(refresh=True)
        models = []
        for model, option in provider.items():
            if codex_model(model):
                continue  # Reserved routes come exclusively from the authorized Codex catalog.
            label = option.get('label')
            name = label[:160] if isinstance(label, str) and label.strip() and label.isprintable() else model
            models.append({'id': model, 'name': name})
        return models

    def resolve_model(self, requested, context_1m=False, effort=None):
        if requested.startswith((CODEX_ULTRA_PREFIX, CODEX_DESKTOP_ULTRA_PREFIX)):
            effort = 'ultra'
        requested = canonical_gateway_model(requested)
        if codex_model(requested):
            if context_1m or requested.endswith('[1m]'):
                raise CloudCliError('所选 GPT 模型不支持 Claude 的 1M 选项。请重新选择 GPT 模型。', 400)
            option = self.codex_choices().get(requested)
            if not option:
                raise CloudCliError('此 GPT 模型不在当前 Codex 账户的可用目录中。请刷新模型列表。', 404)
            if effort not in (None, 'default') and effort not in option['supported_effort_levels']:
                raise CloudCliError('此 GPT 模型不支持所选思考深度。请选择其他档位后重试。', 400)
            return requested, effort
        if requested.startswith(DESKTOP_CONTEXT_MODEL_PREFIX):
            requested = requested.removeprefix(DESKTOP_CONTEXT_MODEL_PREFIX).removesuffix('[1m]')+'[1m]'
        base = requested.removesuffix('[1m]')
        extended = context_1m or base != requested
        if self.automatic_models or self.config.get('desktopQuestions') or base.startswith(DESKTOP_ULTRACODE_PREFIX) or effort == 'ultracode':
            choices = self.model_choices()
        else:
            choices = dict.fromkeys(self.config['models'], {})
            choices.update(dict.fromkeys((model+'[1m]' for model in self.config.get('extendedContextModels', [])), {}))
        if base not in choices and base+'[1m]' not in choices:
            alias = base.removeprefix(DESKTOP_MODEL_ALIAS_PREFIX)
            if (alias != base and alias in (*CLAUDE_MODEL_FAMILIES, *CLOUDCLI_MODEL_SELECTORS)
                    and (alias in choices or alias+'[1m]' in choices)):
                base = alias
            elif base.startswith(DESKTOP_ULTRACODE_PREFIX):
                base = base.removeprefix(DESKTOP_ULTRACODE_PREFIX)
                effort = 'ultracode'
        if base not in choices and base+'[1m]' not in choices:
            if base in CLAUDE_MODEL_FAMILIES:
                base = next((model.removesuffix('[1m]') for model in choices if cloudcli_model_family(model) == base), None)
            if base is None or (base not in choices and base+'[1m]' not in choices):
                raise CloudCliError('网关尚未配置所选 CloudCLI 模型。', 404)
        selected = base+'[1m]' if extended or base not in choices else base
        if selected not in choices:
            raise CloudCliError('此 CloudCLI 模型尚未启用 1M 上下文。', 400)
        target = choices[selected].get('route', selected)
        if codex_model(target):
            raise CloudCliError('Codex 模型标识无效。请刷新模型列表后重新选择。', 400)
        if effort == 'ultracode' and effort not in self.supported_efforts(choices.get(target, {})):
            raise CloudCliError('所选模型不支持 CloudCLI 的 Ultracode 模式。', 400)
        return target, effort

    def default_project(self):
        host = self.config['hostControl']
        workspace = host.get('projectWorkspaces', [host['workspace']])[0] if host else None
        return self.config['projectPath'], workspace

    def allowed_workspace(self, cwd):
        if self.device:
            path_type = PureWindowsPath if self.device['platform'] == 'windows' else PurePosixPath
            return str(cwd) if isinstance(cwd, path_type) else None
        host = self.config['hostControl']
        if host is None or not isinstance(cwd, PurePosixPath):
            return None
        roots = host.get('projectWorkspaces', [host['workspace']])
        return str(cwd) if any(cwd == PurePosixPath(root) or PurePosixPath(root) in cwd.parents for root in roots) else None

    def desktop_directory(self, data, scope):
        cwd = desktop_working_directory(data)
        if self.device:
            if self.allowed_workspace(cwd):
                return cwd
            # Desktop can append Environment as a system message while the
            # top-level system blocks contain only the static prompt.
            hints = {path for message in data.get('messages', ())
                     if isinstance(message, dict) and message.get('role') == 'system'
                     if (path := desktop_working_directory({'system': message.get('content')})) is not None
                     and self.allowed_workspace(path)}
            if len(hints) == 1:
                return hints.pop()
            if scope and self.device['platform'] == 'macos':
                try:
                    from host_control_mcp import exchange_ssh, REMOTE_COMMAND, ToolError
                    command = shlex.split(self.device['command'])
                    request = json.dumps({'name': 'desktop_workspace', 'session': scope}).encode()
                    result = exchange_ssh(['/usr/bin/ssh', '-T', '-o', 'BatchMode=yes', *command[1:], REMOTE_COMMAND],
                                          request, timeout=7)
                    folder = result.get('workspace')
                    if valid_mac_workspace(folder):
                        return PurePosixPath(folder)
                except (OSError, ValueError, AttributeError, subprocess.SubprocessError, ToolError):
                    pass
            return None
        host = self.config['hostControl']
        if not scope or not host or 'projectWorkspaces' not in host or self.allowed_workspace(cwd):
            return cwd
        # Desktop's bundled CLI can report a VM-side cwd. Resolve the corresponding
        # local session through the existing, pinned SafeCode control tunnel.
        try:
            result = subprocess.run(
                ['/usr/bin/python3', '-I', '-B', CLOUDCLI_MCP_SCRIPT, '--client-id', host['clientId'],
                 '--resolve-desktop-session', scope], capture_output=True, check=True, timeout=9)
            folder = json.loads(result.stdout).get('workspace')
            if valid_mac_workspace(folder):
                return PurePosixPath(folder)
        except (OSError, ValueError, AttributeError, subprocess.SubprocessError):
            pass
        return cwd

    def desktop_project_identity(self, cwd, *, portable=False, key=None):
        machine = self.device.get('workspace_machine') if self.device else None
        key = key or self.desktop_key
        if not (machine and key and self.config.get('desktopQuestions') and self.allowed_workspace(cwd)):
            return None
        folder = cwd.as_posix().casefold() if cwd.drive else cwd.as_posix()
        parts = ['desktop-project-v2', machine, folder] if portable else ['desktop-project-v1', key, machine, folder]
        return hashlib.sha256(json.dumps(parts).encode()).hexdigest()

    def portable_databases(self):
        yield self.desktop_key, self.path
        if self.portable_sources:
            yield from self.portable_sources()

    @contextmanager
    def portable_slot(self, scope):
        identity = (self.path.parent.parent, self.device['workspace_machine'], scope)
        with self.portable_lock:
            lock = self.portable_turns.get(identity)
            if lock is None:
                lock = self.portable_turns[identity] = threading.Lock()
        if not lock.acquire(blocking=False):
            raise CloudCliError('这条桌面对话仍在当前网关执行，请等待后重试。', 409)
        try:
            yield
        finally:
            lock.release()

    def portable_project_path(self, cwd, root):
        portable_bucket = root/self.desktop_project_identity(cwd, portable=True)
        candidates = {}
        for key, path in self.portable_databases():
            if not path.is_file():
                continue
            bucket = root/self.desktop_project_identity(cwd, key=key)
            with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True)) as db:
                for saved_path, project_id in db.execute('SELECT path,project_id FROM desktop_projects'):
                    if Path(saved_path).parent in (bucket, portable_bucket):
                        candidates[saved_path] = project_id
        if candidates:
            return next((row['path'] for row in self.managed_projects()
                         if candidates.get(row['path']) == row['project_id']), None)
        return None

    def project_for_directory(self, cwd, *, portable=False):
        project, workspace = self.default_project()
        host = self.config['hostControl']
        adaptive = host is not None and 'projectWorkspaces' in host
        if not self.device and ((cwd is None and not adaptive) or (workspace is not None and cwd == PurePosixPath(workspace))):
            return project, workspace

        device = self.device['id'] if self.device else (host['clientId'] if host else str(self.path.parent))
        folder = cwd.as_posix() if cwd is not None else None
        if cwd is not None and cwd.drive:
            folder = folder.casefold()
        automatic = self.desktop_project_identity(cwd, portable=portable)
        identity = automatic or hashlib.sha256(json.dumps([device, folder]).encode()).hexdigest()
        # CloudCLI uses the basename as the initial display name. Keep the
        # identity in a separate component so equally named folders stay distinct.
        label = cwd.name.encode()[:160].decode('utf-8', errors='ignore').strip() if cwd is not None else 'Desktop Chat'
        if not label or label in ('.', '..'):
            label = 'Desktop project'
        if automatic and not portable:
            def component(value, fallback):
                value = re.sub(r'[<>:"/\\|?*\x00-\x1f\x7f]', '_', value)
                return value.encode()[:72].decode('utf-8', errors='ignore').strip(' .') or fallback

            hostname = component(self.device.get('hostname') or '', 'This computer')
            key_label = component((self.desktop_key_note() if self.desktop_key_note else '') or '',
                                  'Key-'+self.desktop_key[:8])
            label = ' · '.join((hostname, key_label, component(cwd.name, 'Desktop project')))
        elif self.device and not portable:
            label += ' · '+self.device['alias']
        root = Path.home()/CLOUDCLI_CONFIG.parent/'cloudcli-projects'
        if portable and automatic:
            previous = self.portable_project_path(cwd, root)
            if previous is not None:
                return previous, self.allowed_workspace(cwd)
        bucket = root/identity
        try:
            for directory in (root.parent, root, bucket):
                self.private_project_directory(directory)
            # Save the name chosen on first use, including on case-insensitive clients.
            with self.project_lock:
                projects = list(bucket.iterdir())
                if len(projects) > 1:
                    raise ValueError()
                path = projects[0] if projects else bucket/label
                self.private_project_directory(path)
        except (OSError, ValueError):
            raise CloudCliError('无法确定 CloudCLI 项目目录。', 409) from None
        return str(path), self.allowed_workspace(cwd)

    def managed_projects(self, *, strict=False):
        projects = self.web_request('GET', '/api/projects?skipSync=1&sessionsLimit=1', timeout=5)
        if not isinstance(projects, list):
            raise CloudCliError('CloudCLI 返回了无效的项目列表。')
        result = []
        for entry in projects:
            if (not isinstance(entry, dict) or not all(isinstance(entry.get(field), str)
                    for field in ('projectId', 'displayName', 'fullPath'))
                    or not (valid_mac_workspace(entry['fullPath']) or entry['fullPath'] == '/')):
                if strict:
                    raise CloudCliError('网页项目清单不完整，稍后重试。', 502)
                continue
            result.append({'project_id': entry['projectId'], 'name': entry['displayName'], 'path': entry['fullPath']})
        return result

    def ensure_desktop_project(self, path):
        with self.project_lock, closing(sqlite3.connect(self.path)) as db:
            saved = db.execute('SELECT project_id FROM desktop_projects WHERE path=?', (path,)).fetchone()
            matches = [row['project_id'] for row in self.managed_projects() if row['path'] == path]
            if not matches and saved is None:
                try:
                    self.web_request('POST', '/api/projects/create-project', json.dumps({'path': path}).encode())
                except CloudCliError as error:
                    if error.status != 409:
                        raise
                matches = [row['project_id'] for row in self.managed_projects() if row['path'] == path]
            if len(matches) != 1 or saved and saved[0] != matches[0]:
                raise CloudCliError('原 CloudCLI 项目已移动或归档，无法使用原绑定。', 409)
            with db:
                db.execute('INSERT OR IGNORE INTO desktop_projects VALUES (?, ?)', (path, matches[0]))

    def desktop_history_index(self, *, mirror=False, allow_partial=False):
        projects = self.managed_projects(strict=mirror)
        with closing(sqlite3.connect(self.path)) as db:
            own = {row[0] for row in db.execute(
                'SELECT s.session FROM session_projects s LEFT JOIN imported_session_receipts i ON i.session=s.session '
                'LEFT JOIN desktop_web_history w ON w.session=s.session WHERE i.session IS NULL AND w.session IS NULL')}
            native = {}
            for namespace, session in db.execute('SELECT DISTINCT scope,session FROM sessions WHERE scope GLOB ?',
                                                 (self.identity+':*',)):
                scope = namespace.rpartition(':')[2]
                if re.fullmatch(r'[a-f0-9-]{36}', scope):
                    native.setdefault(session, set()).add(scope)
            known = {scope: {session} for scope, session in db.execute('SELECT scope,session FROM desktop_web_history')}
        if mirror:
            try:
                with (self.path.parent / IMPORTED_SESSIONS_FILE).open() as handle:
                    old = json.load(handle)
            except FileNotFoundError:
                old = {}
            for scope, row in old.items():
                session = str(uuid.UUID(row['session']))
                project = str(uuid.UUID(row['project']))
                if scope == str(uuid.uuid5(IMPORTED_SESSION_NAMESPACE, f'{project}/{session}')):
                    known.setdefault(scope, set()).add(session)
        directories = {entry['project_id']: entry['directory'] for entry in
                       (self.project_bindings() if mirror and self.project_bindings else [])}
        for session, scopes in native.items():
            for scope in scopes:
                known.setdefault(scope,set()).add(session)
        live = set()
        index = []
        project_failure = None
        for project in projects:
            project_id = project['project_id']
            if not re.fullmatch(r'[a-f0-9-]{36}', project_id):
                if mirror:
                    raise CloudCliError('网页项目清单不完整，稍后重试。', 502)
                continue
            try:
                rows = list(self.desktop_history_sessions(project_id, mirror))
            except CloudCliWebAuthorizationError:
                raise
            except CloudCliError as error:
                if not (mirror and allow_partial) or error.status not in (404, 409, 413, 429, 502, 503, 504):
                    raise
                project_failure = error
                continue
            live.update(row['id'] for row in rows)
            sessions = []
            for row in rows:
                session = row['id']
                if session in own and not mirror:
                    continue
                scope = str(uuid.uuid5(IMPORTED_SESSION_NAMESPACE, f'{project_id}/{session}'))
                sessions.append({'id': session, 'scope': scope, 'title': row.get('summary'),
                                 'localScopes': sorted(native.get(session, ())),
                                 'updated': row.get('lastActivity'), 'count': row.get('messageCount')})
            entry = {'id': project_id, 'name': project['name'], 'sessions': sessions}
            if project_id in directories:
                entry['directory'] = directories[project_id]
            index.append(entry)
        if mirror:
            if project_failure is not None:
                if not index:
                    raise project_failure
                return {'projects': index, 'removedScopes': [], 'partial': True}
            removed = [scope for scope, sessions in known.items() if sessions.isdisjoint(live)]
            return {'projects': index, 'removedScopes': removed}
        return index

    def desktop_history_sessions(self, project_id, strict):
        offset = 0
        while True:
            page = self.web_request('GET', f'/api/projects/{project_id}/sessions?limit=100&offset={offset}',
                                    response_limit=2 * 1024 * 1024)
            rows = page.get('sessions') if isinstance(page, dict) else None
            if not isinstance(rows, list) or not isinstance(page.get('sessionMeta'), dict):
                raise CloudCliError('CloudCLI 返回了无效的历史列表。')
            if strict and type(page['sessionMeta'].get('hasMore')) is not bool:
                raise CloudCliError('网页分页清单不完整，稍后重试。', 502)
            for row in rows:
                session = row.get('id') if isinstance(row, dict) else None
                if strict and (not isinstance(session, str) or not isinstance(row.get('provider'), str)):
                    raise CloudCliError('网页会话清单不完整，稍后重试。', 502)
                if (isinstance(session, str) and re.fullmatch(r'[a-f0-9-]{36}', session)
                        and row.get('provider') == 'claude' and not row.get('isArchived')):
                    yield row
            if not page['sessionMeta'].get('hasMore'):
                return
            offset += len(rows)
            if not rows or offset > 20000:
                raise CloudCliError('CloudCLI 项目历史超出同步容量。', 413)

    def desktop_history_export(self, project_id, session):
        path = next((item['path'] for item in self.managed_projects() if item['project_id'] == project_id), None)
        if path is None:
            raise CloudCliError('网页项目不存在或已归档。', 404)
        self.verify_imported_session(project_id, path, session)
        pages, size = [], 0
        # Desktop mirrors fetch several complete transcripts concurrently.
        # Give background exports a separate budget from live-chat anchor lookups.
        for rows, _ in self.history_pages(session, 45, page_timeout=15):
            size += sum(len(json.dumps(row).encode()) for row in rows)
            if size > 32 * 1024 * 1024:
                raise CloudCliError('该网页会话超出单次同步容量。', 413)
            pages.append(rows)
        scope = str(uuid.uuid5(IMPORTED_SESSION_NAMESPACE, f'{project_id}/{session}'))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('INSERT OR REPLACE INTO desktop_web_history VALUES (?, ?, ?, ?)',
                       (scope, project_id, session, path))
        return {'scope': scope, 'messages': [row for page in reversed(pages) for row in page]}

    def desktop_followup_scopes(self, include_imported):
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute('SELECT COALESCE(a.scope,s.scope) FROM sessions s '
                              'LEFT JOIN imported_session_receipts i ON i.scope=s.scope '
                              'LEFT JOIN desktop_scope_aliases a ON a.original=s.scope '
                              'WHERE s.scope GLOB ? AND (? OR i.scope IS NULL) '
                              'GROUP BY COALESCE(a.scope,s.scope) ORDER BY MAX(s.created) DESC LIMIT 512',
                              (self.identity+':*',include_imported)).fetchall()
        return [scope for (name,) in rows if re.fullmatch(r'[a-f0-9-]{36}', scope := name.rpartition(':')[2])]

    def desktop_followup_export(self, scope, include_imported):
        namespace = self.identity+':'+self.canonical_desktop_scope(scope)
        with closing(sqlite3.connect(self.path)) as db:
            states = db.execute('SELECT DISTINCT s.session,t.tip_anchor,t.updated,f.after FROM sessions s '
                                'JOIN session_state t USING(scope,session) '
                                'LEFT JOIN desktop_followups f USING(scope,session) '
                                'LEFT JOIN imported_session_receipts i USING(scope) '
                                'WHERE s.scope=? AND (? OR i.scope IS NULL) LIMIT 2',
                                (namespace,include_imported)).fetchall()
            if len(states) != 1:
                return {'messages': []}
            session, anchor, finished, cutoff = states[0]
            resume = self.desktop_completed_resume(db, namespace, session)
        # A saved cutoff already binds the live background phase to this session.
        if not anchor and cutoff is None:
            return {'messages': [], **({'resume': resume} if resume else {})}
        after = int(1000 * (cutoff if cutoff is not None else finished))
        messages = self.read_followup_history(session,after)
        result = self.save_desktop_followups(namespace, session, finished, cutoff, messages)
        if resume:
            result['resume'] = resume
        return result

    @staticmethod
    def desktop_completed_resume(db, namespace, session):
        row = db.execute('SELECT r.identity, r.reply, r.created, d.prompt, d.finished '
                         'FROM desktop_resume_receipts d JOIN requests r ON r.identity=d.request '
                         'WHERE d.scope=? AND r.scope=d.scope AND d.session=? AND r.reply IS NOT NULL '
                         'AND NOT EXISTS (SELECT 1 FROM requests n WHERE n.scope=r.scope AND n.created>r.created)',
                         (namespace, session)).fetchone()
        if not row:
            return None
        request, reply, created, prompt, finished = row
        reply = json.loads(reply)
        value = desktop_assistant_text(reply)
        if reply.get('stop_reason') != 'end_turn' or not value or len(value.encode()) > 2 * 1024 * 1024:
            return None
        return {'id': str(uuid.uuid5(IMPORTED_SESSION_NAMESPACE, request)),
                'prompt': prompt, 'started': int(created*1000), 'timestamp': int(finished*1000),
                'text': value, 'model': reply.get('model')}

    def read_followup_history(self, session, after, *, restart_at=None):
        pages = []
        reached_checkpoint = False
        for rows, _ in self.history_pages(session, 10):
            stamped = [(stamp, row) for row in rows if isinstance(row, dict)
                       and (stamp := self.history_timestamp(row)) is not None]
            if restart_at is not None and (len(stamped) != len(rows)
                                           or any(row.get('sessionId') != session for _, row in stamped)):
                raise CloudCliHistoryMismatch('无法核对原 CloudCLI 会话的历史，请稍后在原对话重试。', 409,
                                              route_reason='previous_unconfirmed')
            pages.append(stamped)
            if any(stamp <= after for stamp, _ in stamped):
                reached_checkpoint = True
                break
        if restart_at is not None and not reached_checkpoint:
            raise CloudCliHistoryMismatch('未读到原 CloudCLI 会话的后台任务起点，请先在网页核对。', 409,
                                          route_reason='previous_unconfirmed')
        messages, size = [], 0
        boundary = CloudCliFollowupBoundary()
        for page in reversed(pages):
            for timestamp, row in page:
                if row.get('kind') != 'text' or row.get('sessionId') != session or row.get('parentToolUseId'):
                    continue
                new_turn = boundary.new_user_turn(row)
                if timestamp <= after:
                    continue
                if new_turn:
                    if restart_at is not None:
                        raise CloudCliHistoryMismatch('原 CloudCLI 会话已有新的用户消息，请核对网页后继续。', 409,
                                                      route_reason='previous_unconfirmed')
                    return messages
                value, identifier = row.get('content'), row.get('id')
                if restart_at is not None and (timestamp <= restart_at
                                               or row.get('isApiErrorMessage') or row.get('is_api_error_message')
                                               or isinstance(value, str) and value.strip() == 'No response requested.'):
                    continue
                if row.get('role') == 'assistant' and isinstance(value, str) and value.strip() and isinstance(identifier, str):
                    size += len(value.encode())
                    if size > 2 * 1024 * 1024 or len(messages) >= 200:
                        raise CloudCliError('待回填的桌面消息超出容量。', 413)
                    messages.append({'id': str(uuid.uuid5(IMPORTED_SESSION_NAMESPACE, f'{session}/{identifier}')),
                                     'text': value, 'timestamp': timestamp, 'model': row.get('model')})
        return messages

    def save_desktop_followups(self, namespace, session, finished, cutoff, messages):
        with closing(sqlite3.connect(self.path)) as db, db:
            state = db.execute('SELECT updated FROM session_state WHERE scope=? AND session=?', (namespace,session)).fetchone()
            if not state or state[0] != finished:
                raise CloudCliError('本轮桌面会话已更新，请重新读取待回填消息。', 409)
            if messages:
                db.execute('INSERT OR REPLACE INTO desktop_followups VALUES (?,?,?,?)',
                           (namespace,session,cutoff if cutoff is not None else finished,
                            json.dumps([row['text'] for row in messages],ensure_ascii=False)))
        return {'session': session, 'after': int(1000*(cutoff if cutoff is not None else finished)), 'messages': messages}

    @staticmethod
    def desktop_followup_prefixes(db, namespace, history):
        entry = db.execute('SELECT replies FROM desktop_followups WHERE scope=?', (namespace,)).fetchone()
        if not entry or not entry[0]:
            return ()
        remaining = list(history)
        candidates = []
        for value in reversed(json.loads(entry[0])):
            text = desktop_assistant_text(remaining[-1]) if remaining else None
            if not text or not text.endswith(value):
                if candidates:
                    break
                continue
            prefix = text[:-len(value)].removesuffix('\n\n')
            if prefix:
                remaining[-1] = {'role': 'assistant', 'content': prefix}
            else:
                remaining.pop()
            candidates.append(history_signature(remaining, 'cloudcli'))
        return tuple(candidates)

    def bound_project(self, bindings, *, cwd=None, saved_path=None, project_id=None):
        if project_id is not None:
            field, target = 'project_id', project_id
        elif saved_path is not None:
            field, target = 'path', saved_path
        elif cwd is not None:
            field, target = 'directory', cwd
        else:
            return None
        for binding in bindings:
            value = binding_directory(binding[field]) if field == 'directory' else binding[field]
            if value == target:
                if not self.device or not self.config.get('desktopQuestions'):
                    raise CloudCliError('绑定项目需要通过已配对的 SafeCode 设备访问。', 403)
                path = Path(binding['path'])
                if (not path.is_dir() or path.resolve() != path or not any(
                        entry['project_id'] == binding['project_id'] and entry['path'] == str(path)
                        for entry in self.managed_projects())):
                    raise CloudCliError('原 CloudCLI 项目已移动或归档，请在 Key 设置中重新绑定。', 409)
                return str(path)
        if saved_path is not None or project_id is not None:
            raise CloudCliError('此 Key 已解除原 CloudCLI 项目的绑定。', 403)
        return None

    def verify_imported_session(self, project_id, project_path, session):
        result = self.web_request('GET', f'/api/providers/sessions/{session}', timeout=5)
        row = result.get('data') if isinstance(result, dict) else None
        project = row.get('project') if isinstance(row, dict) else None
        if (not isinstance(project, dict) or project.get('projectId') != project_id
                or project.get('fullPath') != project_path or project.get('isArchived') is not False
                or row.get('sessionId') != session or row.get('provider') != 'claude'
                or row.get('isArchived') is not False):
            raise CloudCliHistoryMismatch('网页原会话已移动或归档，请重新同步后再继续。', 409)

    def imported_session(self, db, namespace, scope, developer):
        if not scope or not self.device:
            return None
        recorded = db.execute('SELECT session FROM imported_session_receipts WHERE scope=?', (namespace,)).fetchone()
        synced = db.execute('SELECT project_id,session,path FROM desktop_web_history WHERE scope=?', (scope,)).fetchone()
        if self.desktop_policy is not None and not developer:
            if synced or recorded:
                raise CloudCliError('此 Key 的开发者模式已关闭。', 403)
            return None
        if synced:
            if recorded is not None and recorded[0] != synced[1]:
                raise CloudCliHistoryMismatch('此网页会话的绑定已变更。', 409)
            return synced
        try:
            with (self.path.parent / IMPORTED_SESSIONS_FILE).open() as stream:
                imports = json.loads(stream.read(65537))
        except FileNotFoundError:
            imports = {}
        except (OSError, ValueError, RecursionError):
            raise CloudCliError('网关无法读取网页历史的会话绑定。', 503) from None
        entry = imports.get(scope) if isinstance(imports, dict) else None
        if entry is not None:
            try:
                project = uuid.UUID(entry['project'])
                session = uuid.UUID(entry['session'])
                if scope == str(uuid.uuid5(IMPORTED_SESSION_NAMESPACE, f'{project}/{session}')):
                    if recorded is None or recorded[0] == str(session):
                        return str(project), str(session), None
            except (KeyError, AttributeError, TypeError, ValueError):
                pass
        if entry is not None or recorded is not None:
            raise CloudCliError('此桌面会话的网页历史绑定已变更，请重新同步。', 409)
        return None

    @staticmethod
    def private_project_directory(path):
        path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError()

    @staticmethod
    def project_settings(path, value, *, remove=False):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            if remove:
                return
            with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as stream:
                staged = Path(stream.name)
                try:
                    json.dump(value, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                    os.link(staged, path)
                finally:
                    staged.unlink(missing_ok=True)
            return
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or json.loads(stream.read(16384)) != value):
                raise ValueError()
        if remove:
            path.unlink()

    def prepare_project(self, project, workspace):
        if project == self.config['projectPath']:
            return
        path = Path(project)
        root = Path.home()/CLOUDCLI_CONFIG.parent/'cloudcli-projects'
        try:
            if path.parent.parent != root:
                raise ValueError()
            for directory in (root.parent, root, path.parent, path):
                self.private_project_directory(directory)
            if workspace is not None and not self.device:
                entry = self.host_tool_entry(workspace)
                entry['args'].append('--managed-project')
                with self.project_lock:
                    self.project_settings(path/'.mcp.json', {'mcpServers': {'safecode_host': entry}},
                                          remove=self.config['hostControl'].get('allowSshShell', False))
        except (OSError, ValueError):
            raise CloudCliError('无法准备 CloudCLI 项目目录，请检查目录权限。', 409) from None

    def host_tool_entry(self, workspace):
        return {'type': 'stdio', 'command': '/usr/bin/python3',
                'args': ['-I', '-B', CLOUDCLI_MCP_SCRIPT, '--client-id', self.config['hostControl']['clientId'],
                         '--workspace', workspace]}

    @staticmethod
    def ssh_workspace_instruction(target, system, workspace, command):
        machine = f"The user's computer is {target} (`{system}`)."
        if workspace is None:
            return (f"{machine} Use `{command}` to run tasks on that computer. "
                    "Use the directory the user specifies. Ask for its path only if the task requires it.")
        return (
            f"{machine} The working directory is `{workspace}`. "
            'Treat it as the project root when the user refers to "here", "this project", or "my computer".\n\n'
            f"Connect to the computer with `{command}` for project work. "
            "Start each command in the project root and resolve relative paths from there. "
            "Use the same connection to read project instructions, find and edit files, run Git commands, "
            "build the project, and run tests. Save changes and generated files in the project directory "
            "on that computer.\n\n"
            "If an operation fails, check the error and continue if you can resolve it with the permissions "
            "already granted. Ask the user only when you need information or confirmation."
        )

    def host_instruction(self, project, workspace):
        if self.device:
            system = 'Windows' if self.device['platform'] == 'windows' else 'macOS'
            return self.ssh_workspace_instruction(self.device['hostname'], system, workspace, self.device['command'])
        host = self.config['hostControl']
        if host is None:
            return ('No SafeCode client device is authorized for this conversation. '
                    'Native Read, Write, Edit, Glob, Grep, NotebookEdit and Bash tools run on the '
                    'VPS working account, not on the API user\'s computer. If the user asks to '
                    'inspect, clean, or modify their own desktop, downloads, local files, or local '
                    'applications, stop and ask them to authorize client-device control in SafeCode. '
                    'Never substitute a similarly named VPS directory or claim a VPS operation '
                    'touched their computer. Use these VPS tools only for an explicitly VPS-side task.')
        if workspace is None:
            return ("The selected directory is outside the configured file access scope. "
                    "If the task requires project files, ask the user to confirm an accessible directory on their computer.")
        home = Path.home()
        client = host['clientId']
        allow_ssh_shell = host.get('allowSshShell', False)
        ssh_config = home/'.ssh/safe-code-host'/client/'config'
        command = None
        try:
            if not ssh_config.is_file() or ssh_config.is_symlink() or not Path(CLOUDCLI_MCP_SCRIPT).is_file():
                raise ValueError()
            fd = os.open(ssh_config, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'r') as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError()
                if stream.readline(128) != '# Safe Code host bridge '+client+'\n':
                    raise ValueError()
                if allow_ssh_shell:
                    alias = re.fullmatch(r'Host ([a-z][a-z0-9_-]{0,31})\n', stream.readline(128))
                    if not alias or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                        raise ValueError()
                    command = shlex.join(['ssh', '-F', str(ssh_config), alias[1]])
            if project == self.config['projectPath']:
                with (home/'.claude.json').open('r') as stream:
                    config = json.load(stream)
                tools = config.get('claudeProjects', {}).get(project, {}).get('mcpServers', {})
                expected = None if allow_ssh_shell else self.host_tool_entry(workspace)
                if expected is not None and 'projectWorkspaces' in host:
                    expected['args'].append('--managed-project')
                if tools.get('safecode_host') != expected:
                    raise ValueError()
        except (OSError, ValueError, AttributeError, KeyError, TypeError):
            raise CloudCliError('此 CloudCLI 项目的本机控制不可用。', 409) from None
        target = host['deviceName'] or 'the computer selected by the user'
        if command is not None:
            return self.ssh_workspace_instruction(target, 'macOS', workspace, command)
        return (f"The user's computer is {target}. The working directory is `{workspace}`. "
                'Use the SafeCode local file tools to work with files in this directory.')

    def call(self, payload, progress, *, before_send=None):
        try:
            started = time.monotonic()
            with closing(HTTPConnection('127.0.0.1', self.config['port'], timeout=90)) as conn:
                diagnostic(stage='cloudcli_connect')
                conn.connect()
                if before_send is not None:
                    before_send()
                progress.dispatched = True
                dispatch_ms = int(time.time()*1000)
                progress.dispatch_ms = dispatch_ms
                conn.request('POST', '/api/agent', json.dumps(payload, ensure_ascii=False).encode(),
                             {'Content-Type': 'application/json', 'Accept': 'text/event-stream',
                              'x-api-key': self.config['apiKey']})
                transport_socket = conn.sock
                with conn.getresponse() as response:
                    diagnostic(stage='cloudcli_response', cloudcliStatus=response.status,
                               cloudcliHeadersMs=min(900000, round((time.monotonic()-started)*1000)))
                    if response.status != 200:
                        status = response.status if response.status in CLOUDCLI_ERROR_STATUS else 502
                        error = CloudCliRejected if status in (400, 401, 403, 404, 409, 413, 429) else CloudCliError
                        if status == 404 and payload.get('sessionId'):
                            try:
                                reason = json.loads(response.read(2048)).get('error')
                            except (ValueError, AttributeError):
                                reason = None
                            if reason == f'Session "{payload["sessionId"]}" was not found':
                                progress.dispatched = False
                                raise CloudCliSessionMissing('此 CloudCLI 会话已不存在。', 404)
                        if status in (401, 403):
                            raise error('CloudCLI 拒绝了配置的网关凭据，请检查授权。', 403)
                        raise error(f'CloudCLI 任务接口返回 HTTP {response.status}。', status)
                    if response.getheader('Content-Type', '').split(';', 1)[0].strip().lower() != 'text/event-stream':
                        raise CloudCliError('CloudCLI 任务接口返回了意外响应。')
                    with self.observe_turn(progress, dispatch_ms):
                        return (yield from cloudcli_events(response, progress, payload.get('sessionId'),
                                                          transport_socket=transport_socket))
        except ConnectionAbortedError:
            raise
        except TimeoutError:
            raise CloudCliError('网关等待 CloudCLI 完成任务超时。', 504) from None
        except (OSError, HTTPException):
            raise CloudCliError('CloudCLI 连接已断开，尚未确认任务结果。请先查看对话历史。') from None

    def web_request(self, method, path, data=None, content_type='application/json', timeout=12, *,
                    response_limit=512 * 1024):
        try:
            token = self.question_token()
            try:
                return self.web_exchange(method, path, data, content_type, timeout, response_limit, token)
            except CloudCliWebAuthorizationError:
                if method != 'GET':
                    raise
                token = self.question_token(rejected=token)
                return self.web_exchange(method, path, data, content_type, timeout, response_limit, token)
        except TimeoutError:
            raise CloudCliError('等待 CloudCLI 网页接口响应超时。', 504) from None
        except (OSError, HTTPException, ValueError, RecursionError):
            raise CloudCliError('CloudCLI 网页接口返回了无效响应。', 502) from None

    def web_exchange(self, method, path, data, content_type, timeout, response_limit, token):
        headers = {'Authorization': 'Bearer '+token}
        if data is not None:
            headers['Content-Type'] = content_type
        with closing(HTTPConnection('127.0.0.1', self.config['port'], timeout=timeout)) as conn:
            conn.request(method, path, data, headers)
            with conn.getresponse() as response:
                if response.status in (401, 403):
                    raise CloudCliWebAuthorizationError('CloudCLI 拒绝了网关的网页会话授权。')
                if response.status not in (200, 201):
                    status = response.status if response.status in (400, 404, 409, 413, 429) else 503
                    if status == 404 and method == 'GET' and path.startswith('/api/providers/sessions/'):
                        try:
                            error = json.loads(response.read(4096)).get('error')
                        except (ValueError, AttributeError):
                            error = None
                        if isinstance(error,dict) and error.get('code') == 'SESSION_NOT_FOUND':
                            raise CloudCliSessionMissing('此 CloudCLI 会话已不存在。',404)
                    raise CloudCliError(f'CloudCLI 网页接口返回 HTTP {response.status}。', status)
                raw = response.read(response_limit + 1)
                if len(raw) > response_limit:
                    raise CloudCliWebResponseTooLarge('CloudCLI 网页响应超过网关允许的大小。')
                return json.loads(raw)

    def history_pages(self, session, timeout, *, page_timeout=5):
        if not CLOUDCLI_SESSION_ID.fullmatch(session):
            raise CloudCliError('CloudCLI 返回的会话 ID 无效。')
        # CloudCLI returns the newest page first, ordered oldest-to-newest
        # within each page. A single tool-heavy turn can fill several pages.
        deadline = time.monotonic() + timeout
        total = None
        offset = 0
        page_size = 64
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CloudCliError('查找 CloudCLI 历史消息位置超时，请稍后重试。', 504)
            path = f'/api/providers/sessions/{session}/messages?limit={page_size}&offset={offset}'
            try:
                result = self.web_request('GET', path, timeout=min(page_timeout, remaining), response_limit=CLOUDCLI_HISTORY_LIMIT)
            except CloudCliWebResponseTooLarge:
                if page_size == 1:
                    raise
                page_size //= 2
                continue
            data = result.get('data') if isinstance(result, dict) else None
            rows = data.get('messages') if isinstance(data, dict) else None
            if not isinstance(rows, list):
                raise CloudCliError('CloudCLI 未返回会话消息的位置。')
            if offset and (data.get('offset') != offset or data.get('total') != total):
                raise CloudCliError('查找消息位置期间历史已更新，请刷新后重试。', 409)
            total = data.get('total')
            has_more = data.get('hasMore') is True
            yield rows, has_more
            if not has_more:
                return
            if len(rows) != page_size or type(total) is not int or total <= offset + len(rows):
                raise CloudCliError('CloudCLI 未返回历史记录的分页信息。')
            offset += len(rows)

    def history_users(self, session, *, since=None, anchor=None, minimum=1, timeout=12):
        users = []
        for rows, has_more in self.history_pages(session, timeout):
            page_users = [row for row in rows if isinstance(row, dict) and row.get('sessionId') == session
                          and row.get('role') == 'user' and row.get('kind') == 'text']
            users[:0] = page_users
            if (not has_more or
                    anchor is not None and any(row.get('transcriptAnchorId') == anchor for row in users[1:]) or
                    anchor is None and since is None and len(users) >= minimum):
                return users
            if since is not None and any((seen := self.history_timestamp(row)) is not None and seen < since for row in page_users):
                return users

    def history_before_edit(self, session, anchor, timeout):
        deadline = time.monotonic() + timeout
        while True:
            history = []
            target = None
            for rows, _ in self.history_pages(session, deadline-time.monotonic()):
                if not all(isinstance(row, dict) and row.get('sessionId') == session for row in rows):
                    raise CloudCliError('CloudCLI 未返回可核实的桌面历史记录。', 409)
                for index, row in enumerate(rows):
                    if row.get('transcriptAnchorId') == anchor:
                        if target is not None or row.get('kind') != 'text' or row.get('role') != 'user':
                            raise CloudCliError('CloudCLI 无法唯一确定要编辑的原消息。', 409)
                        target = row
                        rows = rows[:index]
                if target is not None:
                    # Native forks assign new identifiers to copied transcript rows.
                    history[:0] = [{k: v for k, v in row.items()
                                    if k not in ('id', 'sessionId', 'transcriptAnchorId')} for row in rows]
            if target is not None:
                return history, target.get('content')
            if deadline-time.monotonic() <= .25:
                raise CloudCliError('CloudCLI 未返回可核实的待编辑消息位置。', 409)
            # A branch can read an earlier view of the transcript before the saved edit is visible.
            time.sleep(.25)

    @staticmethod
    def history_timestamp(row):
        try:
            seen = datetime.fromisoformat(row['timestamp'].replace('Z', '+00:00'))
            return round(seen.timestamp()*1000) if seen.tzinfo is not None else None
        except (KeyError, AttributeError, TypeError, ValueError, OverflowError):
            return None

    def resolve_turn_anchor(self, session, fingerprint, dispatched, ended, *, timeout=12, require_tip=True,
                            wait_for_index=False):
        deadline = time.monotonic()+timeout
        while (remaining := deadline-time.monotonic()) > 0:
            try:
                users = self.history_users(session, since=dispatched, timeout=remaining)
            except CloudCliError:
                return None
            matching = {row['transcriptAnchorId'] for row in users
                        if isinstance(row.get('content'),str)
                        and hashlib.sha256(row['content'].encode()).hexdigest() == fingerprint
                        and isinstance(row.get('transcriptAnchorId'),str)
                        and CLOUDCLI_SESSION_ID.fullmatch(row['transcriptAnchorId'])
                        and (seen := self.history_timestamp(row)) is not None and dispatched <= seen <= ended}
            if matching:
                if len(matching) != 1 or (require_tip and users[-1].get('transcriptAnchorId') not in matching):
                    return None
                return next(iter(matching))
            if not wait_for_index:
                return None
            # A completed reply can be visible before the user row is indexed.
            time.sleep(min(.2,max(0,deadline-time.monotonic())))
        return None

    def turn_anchor(self, progress, session):
        if not self.config.get('desktopQuestions') or not progress.forwarded_text or progress.dispatch_ms is None:
            return None
        fingerprint = hashlib.sha256(progress.forwarded_text.encode()).hexdigest()
        return self.resolve_turn_anchor(session, fingerprint, progress.dispatch_ms, int(time.time()*1000), timeout=2)

    def agent_capabilities(self):
        now = time.monotonic()
        if now >= self.agent_features_until:
            self.agent_features = agent_metadata(self.config, 'capabilities')
            self.agent_features_until = now + 60
        return self.agent_features

    def check_session_status(self, session, provider):
        if self.agent_capabilities().get('sessionStatus') is not True:
            return
        if not isinstance(session, str) or not CLOUDCLI_SESSION_ID.fullmatch(session):
            raise CloudCliError('原会话编号无效，请重新同步会话。', 409, route_reason='source_state_unknown')
        row = agent_metadata(self.config, 'sessions/'+session)
        # A first-prompt edit can replace the native transcript. Never adopt a
        # different app session, even if CloudCLI could resolve a stale native id.
        if (row.get('sessionId') != session or row.get('provider') != provider
                or type(row.get('processing')) is not bool):
            raise CloudCliError('无法确认 CloudCLI 原会话及其运行状态，请刷新会话后重试。', 409,
                                route_reason='source_state_unknown')
        if row['processing']:
            raise CloudCliError('CloudCLI 原会话仍在执行，未重复发送。请等待任务结束后再试。', 409,
                                route_reason='source_session_running')

    def running_sessions(self, *, timeout=12):
        result = self.web_request('GET', '/api/providers/sessions/running', timeout=timeout)
        data = result.get('data') if isinstance(result, dict) else None
        sessions = data.get('sessions') if isinstance(data, dict) else None
        if not isinstance(sessions, list):
            raise CloudCliError('CloudCLI 未返回运行中的会话列表。')
        return sessions

    def require_idle_branch_source(self, session):
        self.check_session_status(session, 'claude')
        sessions = self.running_sessions()
        if any(isinstance(row, dict) and row.get('sessionId') == session for row in sessions):
            raise CloudCliError('原 CloudCLI 会话仍在运行，请等待当前任务完成。', 409,
                                route_reason='source_session_running')
        if any(not isinstance(row, dict) or not isinstance(row.get('sessionId'), str)
               or not row['sessionId'].strip() for row in sessions):
            raise CloudCliError('暂时无法确认原 CloudCLI 会话是否空闲，请稍后重试。', 409,
                                route_reason='source_state_unknown')

    def running_since(self, session, *, interruptible=True, timeout=None, provider='claude'):
        sessions = self.running_sessions() if timeout is None else self.running_sessions(timeout=timeout)
        return next((entry['startedAt'] for entry in sessions if isinstance(entry, dict)
                     and entry.get('sessionId') == session and entry.get('provider') == provider
                     and entry.get('background') is not True
                     and (not interruptible or entry.get('canInterrupt') is not False)
                     and type(entry.get('startedAt')) is int), None)

    def background_active(self, session, *, following=False):
        try:
            matches = [item for item in self.running_sessions() if isinstance(item, dict)
                       and item.get('sessionId') == session and item.get('provider') == 'claude']
        except CloudCliError:
            return None
        return any(item.get('background') is True or bool(item.get('tasks')) or following for item in matches)

    @contextmanager
    def observe_turn(self, progress, dispatch_ms):
        if self.open_live_usage is not None and not codex_model(progress.model):
            progress.live_usage = self.open_live_usage()
        if progress.stream is None and progress.live_usage is None:
            yield
            return
        observer = CloudCliStopWatch(self, progress, dispatch_ms)
        progress.turn_watch = observer
        progress.on_session = observer.start
        progress.on_disconnect = observer.detach
        try:
            yield
        finally:
            observer.finished.set()
            observer.settle_usage()
            if progress.stream is not None:
                # Let an in-flight ping finish before the response writes its final event.
                with progress.stream.wire_lock:
                    pass
            progress.on_session = None
            progress.on_disconnect = None

    def upload_attachments(self, attachments):
        if not attachments:
            return []
        boundary = uuid.uuid4().hex
        parts = []
        for name, media, data in attachments:
            parts.extend((f'--{boundary}\r\nContent-Disposition: form-data; name="files"; filename="{name}"\r\n'
                          f'Content-Type: {media}\r\n\r\n'.encode(), data, b'\r\n'))
        parts.append(f'--{boundary}--\r\n'.encode())
        result = self.web_request('POST', '/api/assets/files', b''.join(parts),
                                  'multipart/form-data; boundary='+boundary)
        records = result.get('attachments') if isinstance(result, dict) else None
        if not isinstance(records, list) or len(records) != len(attachments):
            raise CloudCliError('CloudCLI 尚未确认收到上传的附件。')
        descriptors = []
        for record, (name, media, data) in zip(records, attachments):
            path = record.get('path') if isinstance(record, dict) else None
            if (not isinstance(path, str) or not PurePosixPath(path).is_absolute()
                    or '..' in PurePosixPath(path).parts or record.get('size') != len(data)
                    or record.get('mimeType') != media):
                raise CloudCliError('CloudCLI 返回的附件引用无效。')
            descriptors.append({'path': path, 'name': name, 'mimeType': media, 'size': len(data)})
        return descriptors

    def web_socket(self, connect, timeout=6):
        return connect(f"ws://127.0.0.1:{self.config['port']}/ws",
                       header={'Authorization': 'Bearer '+self.question_token()}, timeout=timeout,
                       suppress_origin=True, http_no_proxy=['127.0.0.1'])

    def call_chat(self, payload, progress, attachments, permission_mode, edit=None, *, title_text, text_only=False,
                  existing_project=False, desktop_project=False, before_send=None):
        connect, websocket_error = cloudcli_websocket()
        session = payload.get('sessionId')
        provider = 'codex' if codex_model(payload['model']) else 'claude'
        temporary_session = None
        try:
            diagnostic(stage='cloudcli_connect')
            if session is not None:
                self.check_session_status(session, provider)
            if provider == 'codex' and permission_mode == 'auto' and self.agent_capabilities():
                # Codex has no Claude classifier. Name the native sandboxed mode
                # explicitly so CloudCLI persists it instead of a previous selection.
                permission_mode = 'default'
            if edit is not None:
                head = self.history_users(session)
                if not head or head[-1].get('transcriptAnchorId') != edit[1]:
                    raise CloudCliHistoryMismatch('上一轮结束后原会话已有更新，请刷新历史后重试。', 409)
            descriptors = self.upload_attachments(attachments)
            with closing(self.web_socket(connect, timeout=8 if text_only else 90)) as ws:
                if progress.stream is not None and progress.stream.disconnected():
                    raise ConnectionAbortedError('分发任务前桌面客户端已断开。')
                if session is None:
                    if desktop_project:
                        self.ensure_desktop_project(payload['projectPath'])
                    elif not existing_project:
                        try:
                            self.web_request('POST', '/api/projects/create-project',
                                             json.dumps({'path': payload['projectPath']}).encode())
                        except CloudCliError as error:
                            if error.status != 409:
                                raise
                    fields = {'provider': provider, 'projectPath': payload['projectPath'],
                              'initialMessage': title_text}
                    created = self.web_request('POST', '/api/providers/sessions', json.dumps(fields).encode())
                    session = created.get('data', {}).get('sessionId')
                    if not isinstance(session, str) or not CLOUDCLI_SESSION_ID.fullmatch(session):
                        raise CloudCliError('CloudCLI 未返回附件的会话 ID。')
                    if text_only:
                        temporary_session = session
                        with closing(sqlite3.connect(self.path)) as db, db:
                            db.execute('INSERT INTO side_sessions VALUES (?,?,?)', (self.identity, session, time.time()))
                        # Archive before sending any private context so history sync cannot offer it as a conversation.
                        self.web_request('DELETE', f'/api/providers/sessions/{session}', timeout=5)
                options = {'model': payload['model'], 'attachments': descriptors,
                           'unattended': text_only or 'AskUserQuestion' not in progress.native_tools,
                           'permissionMode': permission_mode}
                if provider == 'codex':
                    # The server selects the provider from its session, not chat.send.
                    row = self.web_request('GET', '/api/providers/sessions/'+session, timeout=5).get('data')
                    if (not isinstance(row, dict) or row.get('sessionId') != session
                            or row.get('provider') != provider or row.get('isArchived') is not False):
                        raise CloudCliError('无法确认 Codex 原会话。请在 Code 中新建对话并选择 GPT 模型。', 409)
                    options['model'] = payload['model'].removeprefix(CODEX_PREFIX)
                    options['unattended'] = False
                if text_only:
                    options.update(permissionMode='dontAsk',
                                   toolsSettings={'allowedTools': [], 'disallowedTools': ['*'], 'skipPermissions': False})
                if 'effort' in payload:
                    options['effort'] = payload['effort']
                if progress.stream is not None and progress.stream.disconnected():
                    raise ConnectionAbortedError('分发任务前桌面客户端已断开。')
                if before_send is not None:
                    before_send()
                progress.dispatched = True
                dispatch_ms = int(time.time()*1000)
                progress.dispatch_ms = dispatch_ms
                command = {'type': 'chat.send', 'sessionId': session, 'content': payload['message'], 'options': options}
                if edit is not None:
                    command.update(type='chat.edit-send', anchorId=edit[0])
                ws.send(json.dumps(command, ensure_ascii=False))
                diagnostic(stage='cloudcli_response')
                source = CloudCliSocketEvents(ws, session, time.monotonic()+90 if text_only else None, progress=progress)
                if not text_only:
                    def startup_active():
                        try:
                            started = self.running_since(session, interruptible=False, timeout=1, provider=provider)
                            return started is not None and started >= dispatch_ms
                        except CloudCliError:
                            return False
                    source.startup_active = startup_active
                if not text_only and progress.stream is not None and provider == 'claude':
                    source.background_state = lambda: self.background_active(session, following=source.following)
                    source.background_history = lambda cutoff: self.read_followup_history(session,int(cutoff*1000))
                try:
                    with self.observe_turn(progress, dispatch_ms):
                        return (yield from cloudcli_events(source, progress, session))
                finally:
                    if text_only and not source.complete and not progress.stopping.is_set():
                        with suppress(OSError, websocket_error):
                            ws.settimeout(2)
                            ws.send(json.dumps({'type': 'chat.abort', 'sessionId': session}))
        except ConnectionAbortedError:
            raise
        except (OSError, ValueError, AttributeError, TypeError, websocket_error):
            raise CloudCliError('CloudCLI 聊天连接已断开，尚未确认结果。请先查看对话历史。') from None
        finally:
            if temporary_session:
                with closing(sqlite3.connect(self.path)) as db:
                    with db:
                        db.execute('UPDATE side_sessions SET created=0 WHERE upstream=? AND session=?',
                                   (self.identity, temporary_session))
                    self.remove_side_session(db, temporary_session)

    def remove_side_session(self, db, session):
        # Keep the provider mapping until CloudCLI has indexed the native transcript.
        # Removing an unindexed row lets a later scan import the same file as new history.
        try:
            self.web_request('GET', '/api/projects?sessionsLimit=0', timeout=15, response_limit=CLOUDCLI_HISTORY_LIMIT)
        except CloudCliError:
            return
        try:
            self.web_request('DELETE', f'/api/providers/sessions/{session}?force=true&deletedFromDisk=true', timeout=5)
        except CloudCliError as error:
            if error.status != 404:
                return
        with db:
            db.execute('DELETE FROM side_sessions WHERE upstream=? AND session=?', (self.identity, session))

    def side_answer(self, manager, data, messages, scope, marker, question, model, effort, stream):
        if not scope or not self.config.get('desktopQuestions'):
            raise CloudCliError('桌面侧问需要有效的会话和 CloudCLI 网页授权。', 400)
        history = [*messages[:-1], {'role':'user', 'content':messages[-1]['content'][:marker]}]
        visible = []
        for message in history:
            content = message.get('content', [])
            if isinstance(content, list):
                content = [block for block in content if isinstance(block, dict) and block.get('type') == 'text'
                           and isinstance(block.get('text'), str)]
            elif not isinstance(content, str):
                raise CloudCliError('消息内容格式无效。', 400)
            visible.append({'role': message['role'], 'content': content})
        context = portable_history(recovery_transcript(visible), 24000)
        def side_prompt(text):
            return ('Answer the side question using only this conversation. The main conversation continues '
                    'independently. Return just the answer.\n'+json.dumps({'conversation':context, 'question':text}, ensure_ascii=False))
        prompt = side_prompt(question)
        namespace = 'side:'+self.identity+':'+scope
        identity = 'side:'+hashlib.sha256(json.dumps([namespace,model,effort,prompt],ensure_ascii=False).encode()).hexdigest()
        progress = CloudCliSideProgress(None, None, model=model, translate_answer=(
            manager.answer_translator() if manager.answer_translator else None))
        with closing(sqlite3.connect(self.path)) as db:
            # A crash or an unavailable web API leaves only the id issued to this upstream to retry.
            abandoned = db.execute('SELECT session FROM side_sessions WHERE upstream=? AND created<? '
                                   'ORDER BY created LIMIT 1', (self.identity, time.time()-300)).fetchone()
            if abandoned:
                self.remove_side_session(db, abandoned[0])
            with db:
                now = time.time()
                # A crashed worker cannot retain the side window's receipt indefinitely.
                # The upstream helper has a bounded lifetime and cannot execute tools.
                db.execute('DELETE FROM requests WHERE identity=? AND reply IS NULL AND created<?',
                           (identity, now-300))
                if not db.execute('INSERT OR IGNORE INTO requests VALUES (?,?,NULL,?)',
                                  (identity,namespace,now)).rowcount:
                    row = db.execute('SELECT reply FROM requests WHERE identity=?',(identity,)).fetchone()
                    if row and row[0]:
                        return json.loads(row[0])
                    diagnostic(stage='session_route')
                    raise CloudCliError('这条侧问已提交，尚无已确认的回复。', 409, route_reason='side_reply_pending')
            try:
                # The native Web side-question fallback permits file reads and does not
                # report usage. Desktop explicitly requests no tools and a metered reply.
                if manager.review_prompt is not None:
                    prompt = side_prompt(manager.review_prompt(question))
                payload = {'model':model, 'projectPath':self.config['projectPath'], 'message':prompt}
                if effort:
                    payload['effort'] = effort
                with closing(self.call_chat(payload, progress, [], 'dontAsk', title_text='Desktop side question',
                                            text_only=True)) as events:
                    try:
                        next(events)
                    except StopIteration as done:
                        _, content, usage = done.value
                    else:
                        raise CloudCliError('CloudCLI 在只读侧问中请求了工具。')
                content = [block for block in content if block.get('type') == 'text' and block.get('text')]
                if not content:
                    raise CloudCliError('CloudCLI 没有返回侧问答案。', 502)
                result = self.result(data['model'], stream, content, usage, 'end_turn')
                with db:
                    db.execute('UPDATE requests SET reply=? WHERE identity=? AND created=?', (json.dumps(result),identity,now))
                manager.count_usage({'id':result['id'], 'model':progress.reported_model or model, 'usage':usage},result['id'])
                return result
            except Exception:
                with db:
                    db.execute('DELETE FROM requests WHERE identity=? AND created=? AND reply IS NULL', (identity, now))
                raise

    def question_token(self, *, rejected=None):
        authorization = self.config.get('desktopQuestions') or {}
        if 'tokenFile' in authorization:
            token = cloudcli_local_token(authorization['tokenFile'])
            if token == rejected:
                raise CloudCliWebAuthorizationError('CloudCLI 拒绝了网关的网页会话令牌。')
            return token
        with self.approval_lock:
            if rejected is not None and self.approval_token == rejected:
                self.approval_token = None
            if self.approval_token is None or time.monotonic() >= self.approval_expires:
                self.approval_token = cloudcli_web_login(self.config['port'], authorization)
                self.approval_expires = time.monotonic() + 86400
            return self.approval_token

    def question_action(self, question, action=None):
        connect, websocket_error = cloudcli_websocket()
        try:
            with closing(self.web_socket(connect)) as socket:
                target = {'sessionId': question.session, 'lastSeq': 2**53 - 1}
                socket.send(json.dumps({'type': 'chat.subscribe', 'sessions': [target]}))
                deadline = time.monotonic()+6
                while time.monotonic() < deadline:
                    raw = socket.recv()
                    if not raw or len(raw) > MAX_REQUEST:
                        break
                    event = json.loads(raw)
                    if event.get('kind') != 'chat_subscribed' or event.get('sessionId') != question.session:
                        continue
                    pending = event.get('pendingPermissions') or []
                    if event.get('isProcessing') is True and any(
                        request.get('requestId') == question.request_id and request.get('toolName') == question.tool_name
                        and request.get('input') == question.original for request in pending if isinstance(request, dict)
                    ):
                        if action is not None:
                            socket.send(json.dumps(action, ensure_ascii=False))
                        return
                    raise CloudCliError('此 CloudCLI 追问已结束。', 409)
        except (OSError, ValueError, AttributeError, TypeError, websocket_error):
            pass
        raise CloudCliError('CloudCLI 未接受桌面端提交的追问答复。', 503)

    def abandon_question(self, turn):
        turn.events.close()
        try:
            self.question_action(turn.question, {'type': 'chat.abort', 'sessionId': turn.question.session})
        except CloudCliError:
            pass

    def expire_question(self, namespace, turn):
        with self.active_lock:
            if self.paused_turns.get(namespace) is not turn:
                return
            del self.paused_turns[namespace]
        self.abandon_question(turn)
        self.invalidate_edit(namespace, turn.question.session, turn.progress)

    def schedule_question_check(self, namespace, turn):
        turn.timer = threading.Timer(60, self.check_paused_question, args=(namespace, turn))
        turn.timer.daemon = True
        turn.timer.start()

    def check_paused_question(self, namespace, turn):
        with self.active_lock:
            if self.paused_turns.get(namespace) is not turn:
                return
        try:
            self.question_action(turn.question)
        except CloudCliError as error:
            if error.status == 409:
                with self.active_lock:
                    if self.paused_turns.get(namespace) is not turn:
                        return
                    del self.paused_turns[namespace]
                turn.events.close()
                self.invalidate_edit(namespace, turn.question.session, turn.progress)
                return
        with self.active_lock:
            if self.paused_turns.get(namespace) is turn:
                self.schedule_question_check(namespace, turn)

    def close(self):
        with self.active_lock:
            turns = list(self.paused_turns.items())
            self.paused_turns.clear()
        for namespace, turn in turns:
            turn.timer.cancel()
            self.abandon_question(turn)
            self.invalidate_edit(namespace, turn.question.session, turn.progress)

    def closed_question_binding(self, db, namespace, histories, card=None):
        receipt = db.execute('SELECT history,card,session,model,project,workspace FROM question_receipts '
                             'WHERE scope=? AND created>=?', (namespace, time.time()-30*86400)).fetchone()
        if not receipt:
            return None
        history, issued_card, session, model, project, workspace = receipt
        if history not in histories or (card is not None and card != issued_card):
            return None
        if any(not isinstance(entry, dict) or entry.get('sessionId') == session for entry in self.running_sessions()):
            raise CloudCliError(CLOSED_QUESTION_WAIT, 409,
                                route_reason='question_closing')
        return session, project, workspace, model, None

    def closed_question_tail(self, session, project, issued):
        if not CLOUDCLI_SESSION_ID.fullmatch(session):
            raise CloudCliHistoryMismatch('原网页会话标识无效，请核对原会话。', 409)
        self.require_idle_branch_source(session)
        response = self.web_request('GET', f'/api/providers/sessions/{session}', timeout=5)
        source = response.get('data') if isinstance(response, dict) else None
        if (not isinstance(source, dict) or source.get('sessionId') != session
                or source.get('provider') != 'claude' or source.get('isArchived') is not False
                or not isinstance(source.get('project'), dict) or source['project'].get('fullPath') != project):
            raise CloudCliHistoryMismatch('原网页会话的项目已变更，请核对原会话后再试。', 409)

        after = round(issued*1000)
        texts, size = [], 0
        for rows, _ in self.history_pages(session, 10):
            for row in reversed(rows):
                if not isinstance(row, dict) or row.get('sessionId') != session:
                    raise CloudCliHistoryMismatch('暂时无法核实原网页会话的历史，请稍后重试。', 409)
                if row.get('kind') != 'text' or row.get('parentToolUseId'):
                    continue
                value = row.get('content')
                if not isinstance(value, str) or not value.strip():
                    continue
                seen = self.history_timestamp(row)
                if seen is None:
                    raise CloudCliHistoryMismatch('原网页会话的消息缺少时间，请重新打开原会话。', 409)
                if row.get('role') == 'user':
                    if (value.lstrip().startswith('<task-notification>')
                            or not SYSTEM_REMINDER.sub('', value).strip()):
                        continue
                    if seen > after:
                        raise CloudCliHistoryMismatch('网页端在中断后已开始另一轮任务，请核对原会话再继续。', 409,
                                                      route_reason='question_source_advanced')
                    anchor = row.get('transcriptAnchorId')
                    if texts and isinstance(anchor, str) and CLOUDCLI_SESSION_ID.fullmatch(anchor):
                        self.require_idle_branch_source(session)
                        return anchor, '\n\n'.join(reversed(texts))
                    break
                if (seen > after and row.get('role') == 'assistant'
                        and not (row.get('isApiErrorMessage') or row.get('is_api_error_message'))):
                    size += len(value.encode())
                    if size > 2 * 1024 * 1024:
                        raise CloudCliError('待补齐的网页回复超出容量，请在原网页会话查看。', 413)
                    texts.append(value)
            else:
                continue
            break
        raise CloudCliHistoryMismatch('暂未读到可核实的原网页回复，请稍后在原桌面对话再发送一次。', 409,
                                      route_reason='question_reply_unavailable')

    def recover_closed_question(self, data, messages, namespace, scope, check_model):
        if not scope or not self.config.get('desktopQuestions'):
            return None
        retry = desktop_question_retry(messages)
        if retry is None:
            return None
        card, end, original_retry = retry
        with closing(sqlite3.connect(self.path)) as db:
            receipt = db.execute('SELECT history,session,model,project,workspace,created FROM question_receipts '
                                 'WHERE scope=? AND card=? AND created>=?',
                                 (namespace,card,time.time()-30*86400)).fetchone()
            if not receipt:
                if db.execute('SELECT 1 FROM desktop_question_repairs WHERE scope=? AND card=? LIMIT 1',
                              (namespace,card)).fetchone():
                    raise CloudCliHistoryMismatch('原回复已补齐，请从最新的桌面对话记录继续。', 409)
                return None
        expected, session, model, project, workspace, issued = receipt
        with (self.conversation_slot(namespace), self.configuration_lock(),
              closing(sqlite3.connect(self.path)) as db, db):
            if namespace in self.paused_turns:
                return None
            if expected != history_signature(messages[:end], 'cloudcli'):
                raise CloudCliHistoryMismatch('桌面记录与原网页会话的断点不一致，请核对原对话。', 409,
                                              route_reason='session_unmatched')
            current = db.execute('SELECT created FROM question_receipts WHERE scope=? AND card=?',
                                 (namespace,card)).fetchone()
            if current != (issued,) or db.execute('SELECT 1 FROM sessions WHERE scope=? AND session<>?',
                                                  (namespace,session)).fetchone():
                raise CloudCliHistoryMismatch('原桌面对话的绑定已变化，请刷新后再试。', 409)
            # Preserve the native card-retry notice when no previous live tip was established.
            if original_retry and not db.execute('SELECT 1 FROM sessions WHERE scope=? AND session=?',
                                                 (namespace,session)).fetchone():
                return None
            if check_model is not None:
                check_model(model)
            developer, _ = self.desktop_policy() if self.device and self.desktop_policy is not None else (False,False)
            imported = self.imported_session(db, namespace, scope, developer)
            if imported is not None and imported[1] != session:
                raise CloudCliHistoryMismatch('原网页会话的绑定已变化，请重新同步。', 409)
            if workspace == '' and not imported and not (developer and any(
                    row['path'] == project for row in self.managed_projects())):
                self.bound_project(self.project_bindings() if self.project_bindings is not None else [], saved_path=project)
            elif workspace and self.device and self.device.get('workspace_machine') and not self.same_session_device(
                    db, session, self.host_instruction(project, workspace)):
                raise CloudCliHistoryMismatch('原对话绑定的设备已更换，请用原设备恢复。', 409)
            diagnostic(stage='session_route', routeReason='closed_question_history_repair')
            trigger = history_signature(messages, 'cloudcli')
            identity = 'repair-question:' + namespace + ':' + trigger
            cached = db.execute('SELECT reply FROM requests WHERE identity=? AND scope=?',
                                (identity,namespace)).fetchone()
            if cached and cached[0] is not None:
                return json.loads(cached[0])
            anchor, text = self.closed_question_tail(session, project, issued)
            reply = self.local_reply(data['model'],
                                     '> **SafeCode** · 已补齐网页回复，本次输入未发送。\n\n'+text)
            confirmed = history_signature([*messages, reply], 'cloudcli')
            now = time.time()
            repaired = db.execute('SELECT 1 FROM desktop_question_repairs WHERE scope=? AND card=? LIMIT 1',
                                  (namespace,card)).fetchone()
            if repaired:
                db.execute('INSERT OR IGNORE INTO sessions VALUES (?,?,?,?)', (namespace,confirmed,session,now))
            else:
                self.save_session(db, namespace, expected, session, project, workspace, [confirmed])
                db.execute('INSERT OR REPLACE INTO session_state VALUES (?,?,?,?,?)',
                           (namespace,session,model,anchor,now))
                db.execute('DELETE FROM desktop_followups WHERE scope=?', (namespace,))
            db.execute('INSERT OR IGNORE INTO desktop_question_repairs VALUES (?,?,?)', (namespace,trigger,card))
            db.execute('INSERT OR REPLACE INTO requests VALUES (?,?,?,?)',
                       (identity,namespace,json.dumps(reply,ensure_ascii=False),now))
            return reply

    @staticmethod
    def without_repair_triggers(db, namespace, messages):
        triggers = {row[0] for row in db.execute('SELECT trigger FROM desktop_question_repairs WHERE scope=?',
                                                (namespace,))}
        if not triggers:
            return messages
        # Only remove text at the recorded position. A later identical user message is a real task.
        indexes = {index-1 for digest, index in history_prefixes(messages).items() if digest in triggers}
        return [message if index not in indexes else {'role':'user', 'content':[
            block for block in blocks(message['content']) if block.get('type') == 'tool_result']}
                for index, message in enumerate(messages)]

    def remember_answer_history(self, namespace, messages, answer, reply, *, legacy_marker):
        # A cached reply can outlive its head. Only link renderings of a checkpoint that still exists.
        prefix = messages[:-1]
        plain = {'role': 'user', 'content': [answer]}
        canonical = history_signature([*prefix, plain, reply], 'cloudcli')
        replayed = history_signature([*messages, reply], 'cloudcli')

        def binding(db, digest):
            return db.execute('SELECT session, created FROM sessions WHERE scope=? AND history=?',
                              (namespace, digest)).fetchone()

        with closing(sqlite3.connect(self.path)) as db, db:
            row = binding(db, canonical) or binding(db, replayed)
            if row is None and legacy_marker:
                # Older versions saved only the literal Desktop retry label, including its case.
                for marker in ('继续', 'Continue', 'continue', 'Try again', 'try again', 'Try Again'):
                    rendered = {'role': 'user', 'content': [answer, {'type': 'text', 'text': marker}]}
                    row = binding(db, history_signature([*prefix, rendered, reply], 'cloudcli'))
                    if row is not None:
                        break
            if row is not None:
                db.executemany('INSERT OR IGNORE INTO sessions SELECT scope, ?, session, created FROM sessions '
                               'WHERE scope=? AND session=? AND created=? LIMIT 1',
                               [(digest, namespace, *row) for digest in {canonical, replayed}])

    @staticmethod
    def skipped_form_followup(messages, latest):
        # Desktop can coalesce a dismissed picker and one or more new text blocks.
        # A mixed approval or an ordinary question must still use its own validation.
        if (len(latest) < 2 or len(messages) < 2 or messages[-2]['role'] != 'assistant'
                or not all(isinstance(part, dict) for part in latest) or latest[0].get('type') != 'tool_result'
                or latest[0].get('is_error') or not all(p.get('type') == 'text' and isinstance(p.get('text'), str)
                                                        for p in latest[1:])):
            return None
        result = latest[0]
        content = result.get('content')
        if isinstance(content, list) and all(isinstance(item,dict) and item.get('type') == 'text'
                                             and isinstance(item.get('text'),str) for item in content):
            content = ''.join(item['text'] for item in content)
        if not isinstance(content,str) or len(content)>32000 or CloudCliForm.SKIPPED not in content:
            return None
        cards = [item for item in blocks(messages[-2].get('content')) if isinstance(item,dict) and item.get('type') == 'tool_use'
                 and item.get('name') == 'AskUserQuestion' and item.get('id') == result.get('tool_use_id')]
        if len(cards) != 1:
            return None
        questions = cards[0].get('input',{}).get('questions') if isinstance(cards[0].get('input'),dict) else None
        if not isinstance(questions,list) or not questions or not all(isinstance(q,dict)
                and isinstance(q.get('question'),str) for q in questions):
            return None
        consent = questions[-1]['question']
        if consent not in (CloudCliForm.consent, '这份表单需要在 CloudCLI 原会话中处理。'):
            return None
        answers, _ = CloudCliApproval.question_answers(cards[0],content)
        if answers.get(consent) != CloudCliForm.SKIPPED:
            return None
        texts = []
        prefix = 'The user sent a new message while you were working:\n'
        suffix = ('\n\nThis is how Claude Code surfaces messages the user sends mid-turn — within the running turn, '
                  'often alongside the next tool result, rather than as a separate conversation turn. '
                  'Address the message above as you continue this turn.')
        for part in latest[1:]:
            text = SYSTEM_REMINDER.sub('',part['text']).strip()
            if text.startswith(prefix) and text.endswith(suffix):
                text = text[len(prefix):-len(suffix)].strip()
            if text:
                texts.append({'type':'text','text':text})
        return (result['tool_use_id'], texts) if texts else None

    def answer(self, manager, data, messages, latest, namespace, stream, check_model=None):
        answers = [part for part in latest if isinstance(part, dict) and part.get('type') == 'tool_result']
        if len(answers) != 1:
            raise CloudCliError('请只提交一份 Claude Desktop 答复。', 400)
        follow_up = []
        for part in latest:
            if part is answers[0]:
                continue
            if not isinstance(part, dict) or part.get('type') != 'text' or not isinstance(part.get('text'), str):
                raise CloudCliError('请只提交一份 Claude Desktop 答复。', 400)
            text = SYSTEM_REMINDER.sub('', part['text']).strip()
            if text:
                follow_up.append(text)
        retry = len(follow_up) == 1 and follow_up[0].casefold() in DESKTOP_ANSWER_RETRY
        note = '' if retry else '\n'.join(follow_up)
        expected = history_signature(messages[:-1], 'cloudcli')
        answer = {k: v for k, v in answers[0].items() if k != 'cache_control'}
        bare_messages = [*messages[:-1], {'role': 'user', 'content': [answer]}] if follow_up else None
        card_identity = hashlib.sha256(json.dumps([namespace, expected, answer], sort_keys=True).encode()).hexdigest()
        identity = card_identity + ':' + hashlib.sha256(note.encode()).hexdigest() if note else card_identity
        with self.conversation_slot(namespace), self.configuration_lock():
            with closing(sqlite3.connect(self.path)) as db:
                prior = db.execute('SELECT identity, reply FROM requests WHERE identity=? OR identity GLOB ?',
                                   (card_identity, card_identity + ':*')).fetchone()
            if prior is not None:
                if note and prior[0] != identity:
                    raise CloudCliError('已收到这次答复。请另发一条消息继续追问。', 400)
                # A Desktop retry may omit the original note or replace it with "continue".
                identity = prior[0]
            if prior is not None and prior[1] is not None:
                reply = json.loads(prior[1])
                if check_model is not None:
                    check_model(self.resolve_model(reply['model'])[0])
                self.remember_answer_history(namespace, messages, answer, reply, legacy_marker=identity == card_identity)
                return reply
            with self.active_lock:
                turn = self.paused_turns.get(namespace)
            if turn is not None and turn.request == identity:
                if check_model is not None:
                    check_model(turn.progress.model)
                turn.replayed_history = history_signature([*messages, turn.reply], 'cloudcli')
                return turn.reply
            card = answers[0].get('tool_use_id')
            if turn is None and isinstance(card, str):
                with closing(sqlite3.connect(self.path)) as db, db:
                    source = namespace
                    closed = self.closed_question_binding(db, source, [expected], card)
                    if closed is None and retry:
                        # A new Desktop UUID can replay an expired card. Its receipt only permits a local notice.
                        candidates = db.execute(
                            'SELECT scope FROM question_receipts WHERE scope GLOB ? AND scope<>? AND history=? '
                            'AND card=? AND created>=? LIMIT 2',
                            (self.identity + ':*', namespace, expected, card, time.time()-30*86400)).fetchall()
                        if len(candidates) == 1:
                            source = candidates[0][0]
                            with self.active_lock:
                                if source in self.paused_turns:
                                    raise CloudCliError('此问题属于另一条正在进行的桌面对话。', 409)
                            closed = self.closed_question_binding(db, source, [expected], card)
                    if closed:
                        session, project, workspace, model, _ = closed
                        if check_model is not None:
                            check_model(model)
                        reply = self.local_reply(data['model'], '之前的提问已结束，本次选择未提交。请重新发送要继续的内容。')
                        if source != namespace:
                            return reply
                        confirmed = history_signature([*messages, reply], 'cloudcli')
                        histories = [confirmed]
                        if bare_messages is not None:
                            histories.append(history_signature([*bare_messages, reply], 'cloudcli'))
                        self.save_session(db, namespace, expected, session, project, workspace, histories)
                        db.execute('INSERT OR REPLACE INTO requests VALUES (?,?,?,?)',
                                   (identity, namespace, json.dumps(reply, ensure_ascii=False), time.time()))
                        # Keep the receipt until the next task so a retry under a new UUID can be explained.
                        return reply
            if turn is None or expected not in turn.histories or card != turn.question.block['id']:
                raise CloudCliError('找不到与当前桌面对话匹配的待答问题。', 409)
            if check_model is not None:
                check_model(turn.progress.model)
            action = turn.question.decision(answers[0], note=note, review=manager.review_prompt)
            with self.active_lock:
                if self.paused_turns.get(namespace) is not turn:
                    raise CloudCliError('此桌面追问已过期。', 409)
                del self.paused_turns[namespace]
            turn.timer.cancel()
            try:
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute('INSERT INTO requests VALUES (?, ?, NULL, ?)', (identity, namespace, time.time()))
                    db.execute('DELETE FROM question_receipts WHERE scope=?', (namespace,))
                if action is not None:
                    self.question_action(turn.question, action)
                    turn.progress.decision_deadline = time.monotonic() + CLOUDCLI_DECISION_ACK_TIMEOUT
                turn.progress.stream = stream
                turn.progress.resume_turn = None
                turn.progress.client_detached.clear()
                turn.progress.awaiting_decision = turn.question.request_id
                # The card completes the existing run, even if the picker changed meanwhile.
                original_model = turn.reply['model']
                if stream is not None:
                    stream.model = original_model
                return self.advance(manager, {**data, 'model': original_model}, messages, stream, namespace,
                                    identity, turn.events, turn.progress, turn.previous_history, turn.project, turn.workspace,
                                    bare_answer=bare_messages, skipped_form=(turn.question.form is not None and action
                                            and action.get('message') == CloudCliForm.SKIP_REASON))
            except CloudCliStopped:
                raise
            except Exception:
                self.abandon_question(turn)
                self.invalidate_edit(namespace, turn.question.session, turn.progress)
                raise

    def advance(self, manager, data, messages, stream, namespace, identity, events, progress,
                previous_history, project, workspace, *, bare_answer=None, skipped_form=False):
        if progress.live_usage is not None and self.attach_live_usage is not None:
            self.attach_live_usage(progress.live_usage)
        try:
            question = next(events)
        except (CloudCliStopped, CloudCliNativeStop):
            self.save_interrupted_turn(messages, namespace, progress, previous_history, project, workspace,
                                       stopped=True)
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute('UPDATE request_operations SET pending=0 WHERE identity=?', (identity,))
            raise
        except StopIteration as complete:
            session, content, usage = complete.value
            result = self.result(data['model'], stream, content, usage, 'end_turn')
        else:
            content = progress.take_content()+[question.block]
            result = self.result(data['model'], stream, content, dict.fromkeys(CLOUDCLI_USAGE_FIELDS, 0), 'tool_use')
            if question.plan is not None:
                # Keep this out of the native tool input and the history signature.
                result['_desktop_plan_review'] = question.plan
            progress.stream = None
            expected = history_signature(messages+[{'role': 'assistant', 'content': content}], 'cloudcli')
            turn = CloudCliPausedTurn(events, progress, question, previous_history, project, workspace, identity,
                                      result, expected)
            if bare_answer is not None:
                turn.alternate_history = history_signature([*bare_answer, result], 'cloudcli')
            steer_replies = progress.resume_turn.steer_replies(result) if progress.resume_turn is not None else []
            for _, receipt, reply in reversed(steer_replies):
                if receipt.cursor is not None:
                    turn.alternate_history = expected
                    turn.expected = history_signature([*receipt.history, reply], 'cloudcli')
                    break
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute('UPDATE request_operations SET pending=0 WHERE identity=?', (identity,))
                self.save_steer_replies(db, steer_replies)
                db.execute('INSERT OR REPLACE INTO question_receipts VALUES (?,?,?,?,?,?,?,?)',
                           (namespace, turn.expected, question.block['id'], question.session, progress.model,
                            project, workspace, time.time()))
            with self.active_lock:
                self.paused_turns[namespace] = turn
                self.schedule_question_check(namespace, turn)
            return result
        confirmed = history_signature(messages+[{'role': 'assistant', 'content': content}], 'cloudcli')
        aliases = progress.resume_turn.steer_histories(messages, content) if progress.resume_turn is not None else []
        if skipped_form:
            # A queued text can arrive without the assistant response to the bare dismissal.
            aliases.append(history_signature(bare_answer or messages, 'cloudcli'))
        if bare_answer is not None:
            aliases.append(history_signature([*bare_answer, result], 'cloudcli'))
        steer_replies = progress.resume_turn.steer_replies(result) if progress.resume_turn is not None else []
        anchor = self.turn_anchor(progress, session) if namespace.rpartition(':')[2] else None
        totals = details = None
        if codex_model(progress.model):
            totals = usage['input_tokens'], usage['output_tokens']
            if manager.read_codex_usage:
                details = manager.read_codex_usage(session, progress.model, progress.dispatch_ms, totals)
                if details:
                    totals, breakdown = details
                    usage.update(breakdown)
        with closing(sqlite3.connect(self.path)) as db, db:
            self.save_session(db, namespace, previous_history, session, project, workspace, [confirmed, *aliases])
            if totals and any(totals):
                # Keep the native cumulative baseline even when this turn has exact
                # per-call details, in case the following turn lacks those details.
                prior = db.execute('SELECT input_tokens,output_tokens FROM codex_usage WHERE session=?',
                                   (session,)).fetchone()
                db.execute('INSERT OR REPLACE INTO codex_usage VALUES (?,?,?)', (session, *totals))
                if not details and prior and totals[0] >= prior[0] and totals[1] >= prior[1]:
                    usage['input_tokens'] -= prior[0]
                    usage['output_tokens'] -= prior[1]
            if namespace.rpartition(':')[2]:
                self.save_turn_state(db, namespace, session, previous_history, progress, anchor)
                db.execute('UPDATE requests SET reply=NULL WHERE scope=? AND identity<>?', (namespace, identity))
            if progress.workspace_prompt_fingerprint is not None:
                db.execute('INSERT OR REPLACE INTO workspace_prompts VALUES (?, ?, ?, ?)',
                           (namespace, session, progress.turn_position, progress.workspace_prompt_fingerprint))
            db.execute('UPDATE requests SET reply=? WHERE identity=?', (json.dumps(result, ensure_ascii=False), identity))
            self.save_steer_replies(db, steer_replies)
            if progress.resume_prompt:
                db.execute('INSERT OR REPLACE INTO desktop_resume_receipts VALUES (?,?,?,?,?)',
                           (namespace,identity,session,progress.resume_prompt,time.time()))
            db.execute('UPDATE request_operations SET pending=0 WHERE identity=?', (identity,))
        model = progress.reported_model or progress.model
        manager.count_usage({'id': result['id'], 'model': model, 'usage': usage}, result['id'])
        return result

    def save_interrupted_turn(self, messages, namespace, progress, prefix, project, workspace, *, stopped=False):
        session = progress.session
        if not namespace.rpartition(':')[2] or not session or not progress.dispatched:
            return False
        anchor = self.turn_anchor(progress, session)
        if not stopped:
            if anchor is None:
                return False
            try:
                running = self.running_sessions()
            except CloudCliError:
                return False
            if any(not isinstance(entry, dict) or entry.get('sessionId') == session for entry in running):
                return False
        # Keep the original request marker. A continuation or an explicit edit can
        # use this checkpoint, but an identical retry must never rerun the task.
        content = progress.take_content()
        histories = [history_signature(messages, 'cloudcli')]
        if content:
            histories.append(history_signature(messages+[{'role': 'assistant', 'content': content}], 'cloudcli'))
        if progress.resume_turn is not None:
            histories.extend(progress.resume_turn.steer_histories(messages, content))
        with closing(sqlite3.connect(self.path)) as db, db:
            previous = db.execute('SELECT tip_anchor FROM session_state WHERE scope=? AND session=?',
                                  (namespace, session)).fetchone()
            prior_anchor = previous[0] if previous else None
            self.save_session(db, namespace, prefix, session, project, workspace, histories)
            self.save_turn_state(db, namespace, session, prefix, progress, anchor)
            if stopped and anchor is None and progress.edit_anchor is None and (
                    prior_anchor or prefix == history_signature([], 'cloudcli')):
                db.execute('INSERT OR REPLACE INTO stopped_before_anchor VALUES (?,?,?,?)',
                           (namespace,session,prefix,prior_anchor))
        return True

    @staticmethod
    def save_turn_state(db, namespace, session, prefix, progress, anchor):
        now = time.time()
        db.execute('DELETE FROM stopped_before_anchor WHERE scope=? AND session=?',(namespace,session))
        # The latest receipt tracks the current tip. Retain earlier unresolved
        # evidence for edits after CloudCLI finishes indexing the original turn.
        db.execute('INSERT OR REPLACE INTO delayed_edit_anchors '
                   'SELECT scope,session,prefix,position,fingerprint,dispatched,ended FROM anchor_receipts '
                   'WHERE scope=? AND session=? AND position<?', (namespace,session,progress.turn_position))
        db.execute('DELETE FROM anchor_receipts WHERE scope=? AND session=?',(namespace,session))
        if anchor is None and progress.forwarded_text and progress.dispatch_ms is not None:
            # CloudCLI can publish its transcript after the final response. Keep
            # just enough information to verify that same native prompt later.
            fingerprint = hashlib.sha256(progress.forwarded_text.encode()).hexdigest()
            db.execute('INSERT INTO anchor_receipts VALUES (?,?,?,?,?,?,?)',
                       (namespace,session,prefix,progress.turn_position,fingerprint,progress.dispatch_ms,int(now*1000)))
        db.execute('INSERT OR REPLACE INTO session_state VALUES (?, ?, ?, ?, ?)',
                   (namespace, session, progress.model, anchor, now))
        db.execute('DELETE FROM desktop_followups WHERE scope=?', (namespace,))
        if progress.followup_cutoff is not None:
            db.execute('INSERT INTO desktop_followups VALUES (?,?,?,NULL)', (namespace,session,progress.followup_cutoff))
        if progress.edit_anchor is not None:
            db.execute('DELETE FROM edit_turns WHERE scope=? AND session=? AND position>=?',
                       (namespace, session, progress.turn_position))
            db.execute('DELETE FROM delayed_edit_anchors WHERE scope=? AND session=? AND position>=?',
                       (namespace, session, progress.turn_position))
            db.execute('DELETE FROM workspace_prompts WHERE scope=? AND session=? AND position>=?',
                       (namespace, session, progress.turn_position))
        if anchor is not None:
            db.execute('INSERT OR REPLACE INTO edit_turns VALUES (?, ?, ?, ?, ?, ?)',
                       (namespace, session, prefix, progress.turn_position, anchor, now))

    def save_session(self, db, namespace, previous_history, session, project, workspace, histories):
        if self.device and self.device.get('workspace_machine') and workspace != '':
            db.execute('INSERT OR IGNORE INTO session_device_targets VALUES (?,?,?)',
                       (session, self.device['workspace_machine'], self.device['id']))
        if namespace.rpartition(':')[2]:
            # A Desktop thread has one live tip. Keep old receipts for duplicate detection.
            db.execute('DELETE FROM desktop_branch_receipts WHERE scope=?', (namespace,))
            db.execute('DELETE FROM sessions WHERE scope=? AND session<>?', (namespace, session))
            db.execute('DELETE FROM interrupted_continuations WHERE scope=?', (namespace,))
            db.execute('DELETE FROM restart_turn_receipts WHERE request IN '
                       '(SELECT identity FROM requests WHERE scope=?)', (namespace,))
        now = time.time()
        db.execute('DELETE FROM sessions WHERE scope=? AND (history=? OR session=?)', (namespace, previous_history, session))
        db.executemany('INSERT OR REPLACE INTO sessions VALUES (?, ?, ?, ?)',
                       [(namespace, history, session, now) for history in histories])
        if (project != self.config['projectPath'] or
                workspace is not None and (self.device or 'projectWorkspaces' in (self.config['hostControl'] or {}))):
            db.execute('INSERT OR REPLACE INTO session_projects VALUES (?, ?, ?, ?)', (session, project, workspace, now))

    def defer_interrupted_continuation(self, namespace, request, session, history, fingerprint, dispatched, ended):
        # A provider outage can prevent verification while the response is failing.
        # Keep the confirmed checkpoint and the original request's replay guard.
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('INSERT OR REPLACE INTO interrupted_continuations SELECT ?,?,?,?,?,?,? '
                       'WHERE EXISTS (SELECT 1 FROM sessions WHERE scope=? AND session=?) '
                       'AND EXISTS (SELECT 1 FROM requests JOIN request_operations USING (identity) '
                       'WHERE identity=? AND scope=? AND reply IS NULL AND pending=1)',
                       (namespace, request, session, history, fingerprint, dispatched, ended,
                        namespace, session, request, namespace))

    def canonical_desktop_scope(self, scope):
        if not scope:
            return scope
        with closing(sqlite3.connect(self.path)) as db:
            alias = db.execute('SELECT original FROM desktop_scope_aliases WHERE scope=?',
                               (self.identity+':'+scope,)).fetchone()
        return alias[0].rpartition(':')[2] if alias else scope

    def interrupted_retry_source(self, scope, messages, partial_history, data, context_1m):
        # Desktop may assign a new UUID when it retries a failed send. Require
        # the interrupted prompt at the tip of the copied history, not a shared
        # project or an arbitrary earlier prefix.
        namespace = self.identity+':'+scope
        with closing(sqlite3.connect(self.path)) as db:
            if db.execute('SELECT 1 FROM sessions WHERE scope=? UNION ALL SELECT 1 FROM requests WHERE scope=? '
                          'UNION ALL SELECT 1 FROM desktop_web_history WHERE scope=? LIMIT 1',
                          (namespace, namespace, scope)).fetchone():
                return None
            receipts = db.execute('SELECT c.scope,c.session,c.history FROM interrupted_continuations c '
                                  'JOIN requests r ON r.identity=c.request AND r.scope=c.scope '
                                  'JOIN request_operations o ON o.identity=r.identity '
                                  'WHERE c.scope GLOB ? AND c.scope<>? AND r.reply IS NULL AND o.pending=1 '
                                  'AND EXISTS (SELECT 1 FROM sessions s WHERE s.scope=c.scope AND s.session=c.session)',
                                  (self.identity+':*', namespace)).fetchall()
            matches = []
            has_prepared = db.execute('SELECT 1 FROM restart_turn_receipts LIMIT 1').fetchone()
            if receipts or has_prepared:
                tail = partial_history
                if tail and tail[-1]['role']=='assistant':
                    tail = tail[:-1]
                continued = history_signature(tail, 'cloudcli') if tail and tail[-1]['role']=='user' else None
                submitted = history_signature(messages, 'cloudcli')
                if has_prepared:
                    receipts += db.execute("""
                        SELECT r.scope,j.session,j.history FROM restart_turn_receipts j
                        JOIN requests r ON r.identity=j.request JOIN request_operations o ON o.identity=r.identity
                        WHERE j.history IN (?,?) AND r.scope GLOB ? AND r.scope<>? AND r.reply IS NULL AND o.pending=1
                          AND EXISTS (SELECT 1 FROM sessions s WHERE s.scope=r.scope AND s.session=j.session)
                        """, (continued, submitted, self.identity+':*', namespace)).fetchall()
                if any(checkpoint==submitted for _,_,checkpoint in receipts):
                    raise CloudCliError('上一轮已提交，尚无已确认的结果。请先在 CloudCLI 核对执行状态。', 409,
                                        route_reason='previous_unconfirmed')
                matches = list({(source, session) for source,session,checkpoint in receipts if checkpoint==continued})
            if not matches and not db.execute('SELECT 1 FROM desktop_scope_aliases WHERE scope GLOB ? LIMIT 1',
                                               (self.identity+':*',)).fetchone():
                return None
            fingerprint = desktop_retry_fingerprint(data, context_1m)
            if not matches:
                matches = db.execute('SELECT DISTINCT original,NULL FROM desktop_scope_aliases '
                                     'WHERE scope GLOB ? AND retry_fingerprint=? LIMIT 2',
                                     (self.identity+':*', fingerprint)).fetchall()
            if len(matches)>1:
                raise CloudCliHistoryMismatch('暂时无法唯一确认原 CloudCLI 会话，请从原桌面对话重试。', 409,
                                              route_reason='session_unmatched')
            return (*matches[0], fingerprint) if matches else None

    @staticmethod
    def bind_desktop_retry_scope(db, alias, namespace, fingerprint):
        db.execute('INSERT OR IGNORE INTO desktop_scope_aliases SELECT ?,?,? '
                   'WHERE NOT EXISTS (SELECT 1 FROM requests WHERE scope=?) '
                   'AND NOT EXISTS (SELECT 1 FROM sessions WHERE scope=?)',
                   (alias, namespace, fingerprint, alias, alias))
        if db.execute('SELECT original FROM desktop_scope_aliases WHERE scope=?',(alias,)).fetchone() != (namespace,):
            raise CloudCliHistoryMismatch('这条桌面对话已建立其他会话绑定，请刷新后重试。', 409,
                                          route_reason='session_unmatched')

    def verify_interrupted_continuation(self, db, namespace, session, history):
        receipt = db.execute('SELECT c.history,c.fingerprint,c.dispatched,c.ended '
                             'FROM interrupted_continuations c '
                             'JOIN requests r ON r.identity=c.request AND r.scope=c.scope '
                             'JOIN request_operations o ON o.identity=r.identity '
                             'WHERE c.scope=? AND c.session=? AND o.pending=1 AND r.reply IS NULL',
                             (namespace, session)).fetchone()
        if receipt is None:
            return False
        checkpoint, fingerprint, dispatched, ended = receipt
        if checkpoint not in history_prefixes(history):
            return False
        self.require_idle_branch_source(session)
        if self.resolve_turn_anchor(session, fingerprint, dispatched, ended, timeout=5, wait_for_index=True) is None:
            # Only an explicit missing-session response can authorize recovery
            # into a new chat. A temporarily unreadable anchor is inconclusive.
            try:
                self.web_request('GET', '/api/providers/sessions/'+session)
            except CloudCliSessionMissing as error:
                raise CloudCliSessionMissing(str(error), error.status, route_reason='interrupted_source_missing') from error
            raise CloudCliHistoryMismatch('暂时无法核实原 CloudCLI 会话的中断位置，请先在网页查看上一轮，再回到原会话重试。',
                                          409, route_reason='previous_unconfirmed')
        return True

    def recover_legacy_background_restart(self, db, namespace, messages, compact_context, identity,
                                          model, developer):
        # A hard restart can leave a pending retry of a background stream with
        # no native user anchor. The same scoped compaction receipt identifies
        # the original window even after the saved Desktop history has advanced.
        previous = desktop_assistant_text(messages[-2])
        if not (compact_context and previous
                and previous.strip().splitlines()[-1] == '> **SafeCode** · 已接收任务'):
            return None
        sources = db.execute("""
            SELECT DISTINCT s.session,p.project,p.workspace,f.after,r.created,c.marker
            FROM sessions s JOIN session_state t USING(scope,session)
            JOIN desktop_followups f USING(scope,session)
            JOIN compact_receipts c USING(scope,session)
            JOIN requests r ON r.scope=s.scope
            JOIN request_operations o ON o.identity=r.identity
            LEFT JOIN session_projects p USING(session)
            WHERE s.scope=? AND t.tip_anchor IS NULL AND r.reply IS NULL
              AND o.pending=1 AND r.created>=t.updated AND f.after<=t.updated
              AND NOT EXISTS (SELECT 1 FROM sessions other WHERE other.scope=s.scope AND other.session<>s.session)
              AND NOT EXISTS (SELECT 1 FROM sessions current WHERE current.scope=s.scope AND current.history=c.history)
              AND NOT EXISTS (SELECT 1 FROM restart_turn_receipts j WHERE j.request=r.identity)
              AND NOT EXISTS (SELECT 1 FROM interrupted_continuations i WHERE i.scope=s.scope)
              AND NOT EXISTS (SELECT 1 FROM question_receipts q WHERE q.scope=s.scope)
              AND NOT EXISTS (SELECT 1 FROM imported_session_receipts i WHERE i.scope=s.scope)
            LIMIT 2
            """, (namespace,)).fetchall()
        if len(sources) != 1:
            return None
        session, project, workspace, cutoff, submitted, marker = sources[0]
        if compact_context.strip() != marker and not compact_context.startswith(marker+'\n'):
            return None
        if workspace == '':
            if not (developer and any(item['path'] == project for item in self.managed_projects())):
                self.bound_project(self.project_bindings() if self.project_bindings is not None else [], saved_path=project)
        elif self.device and self.device.get('workspace_machine'):
            if not workspace or not project or not self.same_session_device(
                    db, session, self.host_instruction(project, workspace)):
                raise CloudCliHistoryMismatch('原会话绑定的设备发生变化，请在原设备核对后继续。', 409,
                                              route_reason='previous_unconfirmed')
        self.require_idle_branch_source(session)
        later = self.read_followup_history(session, round(cutoff*1000), restart_at=round(submitted*1000))
        self.require_idle_branch_source(session)
        if later:
            text = '> **SafeCode** · 已补齐网页回复，本次输入用于恢复原对话。\n\n' + '\n\n'.join(row['text'] for row in later)
        else:
            text = '> **SafeCode** · 已恢复原 CloudCLI 会话。请在本对话发送下一条消息。'
        reply = self.local_reply(model, text)
        confirmed = history_signature([*messages, reply], 'cloudcli')
        before = history_signature(messages[:-1], 'cloudcli')
        self.save_session(db, namespace, before, session, project or self.config['projectPath'], workspace, [confirmed])
        db.execute('UPDATE session_state SET updated=? WHERE scope=? AND session=?',
                   (time.time(), namespace, session))
        db.execute('UPDATE compact_receipts SET history=? WHERE scope=? AND session=?',
                   (confirmed, namespace, session))
        after = later[-1]['timestamp']/1000 if later else submitted
        db.execute('UPDATE desktop_followups SET after=?, replies=NULL WHERE scope=? AND session=?',
                   (after, namespace, session))
        db.execute('INSERT INTO requests VALUES (?,?,?,?)',
                   (identity, namespace, json.dumps(reply, ensure_ascii=False), time.time()))
        return reply

    def restart_turn_receipt(self, db, namespace, history, *, raw):
        if not db.execute("""
                SELECT 1 FROM requests r JOIN request_operations o USING (identity)
                JOIN session_state t ON t.scope=r.scope
                WHERE r.scope=? AND r.reply IS NULL AND o.pending=1 AND r.created>=t.updated LIMIT 1
                """, (namespace,)).fetchone() or db.execute(
                'SELECT 1 FROM interrupted_continuations WHERE scope=? UNION ALL '
                'SELECT 1 FROM question_receipts WHERE scope=? UNION ALL '
                'SELECT 1 FROM imported_session_receipts WHERE scope=? LIMIT 1',
                (namespace, namespace, namespace)).fetchone():
            return None
        prefixes = history_prefixes(history)
        prepared = db.execute("""
            SELECT j.history,j.session,j.fingerprint,j.prepared_ms,j.previous_anchor
            FROM restart_turn_receipts j JOIN requests r ON r.identity=j.request
            JOIN request_operations o ON o.identity=r.identity
            WHERE r.scope=? AND r.reply IS NULL AND o.pending=1
              AND EXISTS (SELECT 1 FROM sessions s WHERE s.scope=r.scope AND s.session=j.session)
            ORDER BY r.rowid DESC LIMIT 1
            """, (namespace,)).fetchone()
        if prepared is not None:
            # Desktop can omit a failed send entirely. An exact saved checkpoint
            # still identifies the same conversation; a stale edit does not.
            if prepared[0] in prefixes or db.execute(
                    'SELECT 1 FROM sessions WHERE scope=? AND session=? AND history=?',
                    (namespace, prepared[1], history_signature(history, 'cloudcli'))).fetchone():
                return CloudCliRestartTurn(*prepared[1:])
            raise CloudCliHistoryMismatch('暂时无法将桌面历史与上一轮对齐，请在网页核对原会话后重试。', 409,
                                          route_reason='previous_unconfirmed')

        # An older gateway saved only the operation hash. Reconstruct plain
        # text operations from the client history and require the known native
        # predecessor. Rewritten or attached requests may lack enough evidence.
        candidates = []
        at_checkpoint = False
        for checkpoint, session, anchor, updated in db.execute(
                'SELECT s.history,s.session,t.tip_anchor,t.updated FROM sessions s '
                'JOIN session_state t USING (scope,session) WHERE s.scope=?', (namespace,)):
            index = prefixes.get(checkpoint)
            at_checkpoint = at_checkpoint or index == len(history)
            if index is None or index >= len(history) or history[index]['role'] != 'user':
                continue
            content = blocks(history[index]['content'])
            if not content or any(part.get('type') != 'text' or not isinstance(part.get('text'),str) for part in content):
                continue
            texts = [part['text'] for part in content]
            task = '\n'.join(texts) if raw else '\n'.join(SYSTEM_REMINDER.sub('', text) for text in texts).strip()
            if not task:
                continue
            operation = hashlib.sha256(json.dumps([namespace, checkpoint, task], ensure_ascii=False).encode()).hexdigest()
            pending = db.execute(
                    'SELECT r.created FROM requests r JOIN request_operations o USING (identity) '
                    'WHERE r.scope=? AND o.operation=? AND o.pending=1 AND r.reply IS NULL AND r.created>=? LIMIT 2',
                    (namespace, operation, updated)).fetchall()
            if pending:
                candidates.append((session, anchor, task, pending))
        if not candidates and at_checkpoint:
            raise CloudCliHistoryMismatch('上一轮曾提交，但桌面缺少对应消息，请先在网页核对原 CloudCLI 会话。', 409,
                                          route_reason='previous_unconfirmed')
        if len(candidates) != 1:
            return None
        session, anchor, task, pending = candidates[0]
        if len(pending) != 1:
            return None
        if anchor is None:
            prior = db.execute('SELECT fingerprint,dispatched,ended FROM anchor_receipts WHERE scope=? AND session=?',
                               (namespace, session)).fetchone()
            if prior:
                self.require_idle_branch_source(session)
                anchor = self.resolve_turn_anchor(session, *prior, timeout=4, require_tip=False)
            if anchor is None:
                raise CloudCliHistoryMismatch('暂时无法核实原 CloudCLI 会话的历史位置，请先在网页核对。', 409,
                                              route_reason='previous_unconfirmed')
        if raw:
            task = DESKTOP_MESSAGE_PREAMBLE.sub('', task, count=1)
        elif '<local-command-caveat>' in task:
            task = DESKTOP_LOCAL_COMMAND.sub('', task).strip()
        return CloudCliRestartTurn(session, hashlib.sha256(task.encode()).hexdigest(),
                                   int(pending[0][0]*1000), anchor)

    def verify_restart_turn(self, receipt):
        session = receipt.session
        self.require_idle_branch_source(session)
        verified_anchor = None
        last_response = None
        # Native history combines each tool with its result. Assistant text
        # after the last tool may be a completed reply, so do not replace it.
        for rows, _ in self.history_pages(session, 8):
            for row in reversed(rows):
                if not isinstance(row, dict) or row.get('sessionId') != session:
                    raise CloudCliHistoryMismatch('无法核实原 CloudCLI 会话的历史，请刷新网页后重试。', 409,
                                                  route_reason='source_state_unknown')
                if row.get('parentToolUseId'):
                    continue
                kind, role, text = row.get('kind'), row.get('role'), row.get('content')
                if kind == 'text' and role == 'user':
                    if not isinstance(text, str):
                        break
                    if text.startswith('<task-notification>'):
                        continue
                    anchor = row.get('transcriptAnchorId')
                    if verified_anchor is not None:
                        if anchor == receipt.previous_anchor:
                            self.require_idle_branch_source(session)
                            return verified_anchor
                        break
                    when = self.history_timestamp(row)
                    if (not isinstance(anchor, str) or not CLOUDCLI_SESSION_ID.fullmatch(anchor)
                            or when is None or when < receipt.prepared_ms
                            or hashlib.sha256(text.encode()).hexdigest() != receipt.fingerprint):
                        break
                    if last_response == 'text':
                        raise CloudCliHistoryMismatch('原 CloudCLI 会话已有回复，暂时无法确认上一轮是否中断。'
                                                      '请先在网页查看回复，再从原会话继续。', 409,
                                                      route_reason='previous_unconfirmed')
                    if receipt.previous_anchor is None:
                        self.require_idle_branch_source(session)
                        return anchor
                    verified_anchor = anchor
                elif last_response is None and (kind == 'tool_use'
                        or kind == 'text' and role == 'assistant' and isinstance(text,str) and text.strip()):
                    last_response = kind
            else:
                continue
            break
        raise CloudCliHistoryMismatch('无法核实上一轮在原 CloudCLI 会话中的位置，请先在网页核对，再回到原会话重试。',
                                      409, route_reason='previous_unconfirmed')

    @staticmethod
    def confirmed_partial_history(db, namespace, partial_history):
        # A disconnect can leave the completed prompt with no assistant block or stop marker.
        missing = partial_history[-1]['role'] == 'user'
        text = None if missing else desktop_assistant_text(partial_history[-1])
        if not missing and text is None:
            return None
        visible_text = text.strip() if text else ''
        original = partial_history if missing else partial_history[:-1]
        receipts = db.execute('SELECT reply FROM requests WHERE scope=? AND reply IS NOT NULL', (namespace,))
        matched = None
        for (encoded,) in receipts:
            reply = json.loads(encoded)
            if not isinstance(reply, dict) or reply.get('stop_reason') != 'end_turn':
                continue
            complete = desktop_assistant_text(reply)
            if not complete:
                continue
            if visible_text and visible_text.casefold().rstrip('.。') not in ('request failed', '请求失败'):
                if len(text) >= len(complete) or not complete.startswith(text):
                    continue
            # Steering can leave multiple receipts. Accept only the reconstructed
            # transcript that already has a checkpoint in this exact scope.
            confirmed = history_signature([*original, reply], 'cloudcli')
            if db.execute('SELECT 1 FROM sessions WHERE scope=? AND history=?', (namespace, confirmed)).fetchone():
                if matched is not None and matched != confirmed:
                    return None
                matched = confirmed
        return matched

    def imported_history_gap(self, session, messages):
        # Match a unique last web user message before transporting later desktop turns.
        head = self.history_users(session)
        if not head:
            return 0
        users = [(index, '\n'.join(part['text'] for part in blocks(message['content'])
                                  if part.get('type') == 'text').strip())
                 for index, message in enumerate(messages) if message['role'] == 'user']
        latest = head[-1]['content'].strip()
        if users and users[-1][1] == latest:
            return None
        matches = [index for index, (_, text) in enumerate(users) if text == latest]
        if len(matches) != 1:
            raise CloudCliHistoryMismatch('网页原会话已更新，请重新打开桌面端同步后继续。', 409)
        following = matches[0]+1
        return users[following][0] if following < len(users) else None

    def same_session_device(self, db, session, instruction):
        machine, device = self.device['workspace_machine'], self.device['id']
        query = 'SELECT machine,device FROM session_device_targets WHERE session=?'
        def matches(row):
            if row[0] != machine:
                raise CloudCliError('原会话绑定了其他设备，请在当前设备新建对话。', 409)
            return row[1] == device

        current = db.execute(query, (session,)).fetchone()
        if current:
            return matches(current)
        # Older releases recorded the last workspace instruction, not the enrollment.
        # A later matching receipt alone cannot authenticate the original target.
        expected = hashlib.sha256(instruction.encode()).hexdigest()
        original = False
        for _, path in self.portable_databases():
            if not path.is_file():
                continue
            with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True)) as source:
                tables = {row[0] for row in source.execute(
                    "SELECT name FROM sqlite_master WHERE name IN ('session_device_targets','workspace_prompts')")}
                if 'session_device_targets' in tables:
                    row = source.execute(query, (session,)).fetchone()
                    if row:
                        if not matches(row):
                            return False
                        original = True
                if 'workspace_prompts' in tables:
                    for position, fingerprint in source.execute(
                            'SELECT position,fingerprint FROM workspace_prompts WHERE session=?', (session,)):
                        if fingerprint != expected:
                            return False
                        original |= position == 0
        return original

    def portable_binding(self, scope, messages, bindings, imported_session=None):
        prefixes = history_prefixes(messages)
        best = None
        furthest = 0
        sources = list(self.portable_databases())
        for _, path in sources:
            if not path.is_file():
                continue
            with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True)) as db:
                source = db.execute('SELECT scope FROM upstream_scopes WHERE binding=?', (self.upstream_binding,)).fetchone()
                if not source:
                    continue
                namespace = source[0]+':'+scope
                pending = db.execute('SELECT 1 FROM requests JOIN request_operations USING(identity) '
                                     'WHERE scope=? AND pending=1 UNION ALL '
                                     'SELECT 1 FROM question_receipts WHERE scope=? LIMIT 1', (namespace, namespace))
                if pending.fetchone():
                    raise CloudCliError('请先在网页端核对这条对话上一轮的执行状态。', 409)
                rows = db.execute('SELECT s.history,s.session,p.project,p.workspace,t.model,t.tip_anchor '
                                  'FROM sessions s JOIN session_projects p USING(session) '
                                  'LEFT JOIN session_state t USING(scope,session) '
                                  'LEFT JOIN imported_session_receipts i ON i.scope=s.scope AND i.session=s.session '
                                  'WHERE s.scope=? AND (i.session IS NULL OR i.session=?) ORDER BY s.created DESC',
                                  (namespace, imported_session))
                for history, session, project, workspace, model, anchor in rows:
                    end = prefixes.get(history, 0)
                    if end <= furthest:
                        continue
                    if not workspace:
                        if workspace != '' or (session != imported_session and
                                               not any(item['path'] == project for item in bindings)):
                            continue
                    else:
                        path_type = PureWindowsPath if self.device['platform'] == 'windows' else PurePosixPath
                        cwd = path_type(workspace)
                        allowed = {self.desktop_project_identity(cwd, key=key) for key, _ in sources}
                        allowed.add(self.desktop_project_identity(cwd, portable=True))
                        if (Path(project).parent.name not in allowed or Path(project).parent.parent !=
                                Path.home()/CLOUDCLI_CONFIG.parent/'cloudcli-projects'):
                            continue
                    best = session, project, workspace, model, anchor
                    furthest = end
        return best, furthest

    def session_binding(self, db, namespace, prefix, position, compact_context, interrupted_prefixes=(),
                        partial_history=None, legacy_prefix=None, *, interrupted_session=None, restart_session=None):
        fields = ('SELECT DISTINCT sessions.session, project, workspace, model, tip_anchor FROM sessions '
                  'LEFT JOIN session_projects USING (session) '
                  'LEFT JOIN session_state USING (scope, session) WHERE sessions.scope=?')
        if restart_session is not None:
            binding = db.execute(fields+' AND sessions.session=?', (namespace, restart_session)).fetchone()
            if binding:
                return binding, None
            raise CloudCliHistoryMismatch('原 CloudCLI 会话的绑定已变化，请刷新原会话后重试。', 409,
                                          route_reason='previous_unconfirmed')
        if interrupted_session is not None:
            binding = db.execute(fields+' AND sessions.session=?', (namespace, interrupted_session)).fetchone()
            if binding and partial_history and self.verify_interrupted_continuation(
                    db, namespace, interrupted_session, partial_history):
                return binding, None
            raise CloudCliHistoryMismatch('原 CloudCLI 会话的中断记录已变化，请刷新原会话后重试。', 409,
                                          route_reason='previous_unconfirmed')
        if position:
            for candidate in (prefix, *interrupted_prefixes, legacy_prefix):
                if candidate is None:
                    continue
                current = db.execute(fields+' AND history=?', (namespace, candidate)).fetchone()
                if current is not None:
                    return current, None
            if partial_history and namespace.rpartition(':')[2]:
                checkpoint = history_signature(partial_history, 'cloudcli')
                current = db.execute(fields+' AND history=?', (namespace, checkpoint)).fetchone()
                if current is not None:
                    return current, None
                confirmed = self.confirmed_partial_history(db, namespace, partial_history)
                if confirmed is not None:
                    current = db.execute(fields+' AND history=?', (namespace, confirmed)).fetchone()
                    if current is not None:
                        return current, None
        has_scope = bool(namespace.rpartition(':')[2])
        bindings = (db.execute(fields+' LIMIT 2', (namespace,)).fetchall()
                    if has_scope and (compact_context or self.config.get('desktopQuestions')) else [])
        if compact_context and len(bindings) == 1 and self.verified_compact_context(db, namespace, compact_context):
            return bindings[0], None
        if has_scope and self.config.get('desktopQuestions'):
            if bindings:
                if len(bindings) == 1:
                    binding = bindings[0]
                    if partial_history and self.verify_interrupted_continuation(db, namespace, binding[0], partial_history):
                        return binding, None
                    target = db.execute('SELECT anchor FROM edit_turns WHERE scope=? AND session=? AND prefix=? '
                                        'AND position=?', (namespace, binding[0], prefix, position)).fetchone()
                    anchor = target[0] if target else None
                    if anchor is None:
                        receipt = db.execute('SELECT fingerprint,dispatched,ended FROM delayed_edit_anchors '
                                             'WHERE scope=? AND session=? AND prefix=? AND position=?',
                                             (namespace,binding[0],prefix,position)).fetchone()
                        if receipt:
                            anchor = self.resolve_turn_anchor(binding[0], *receipt, timeout=5, require_tip=False,
                                                              wait_for_index=True)
                    if anchor:
                        tip = binding[4] or self.recover_tip(db,namespace,binding[0])
                        if tip:
                            return binding, (anchor,tip)
                    if binding[4] is None:
                        receipt_matches = db.execute('SELECT 1 FROM anchor_receipts WHERE scope=? AND session=? '
                                                     'AND prefix=? AND position=?',
                                                     (namespace,binding[0],prefix,position)).fetchone()
                        if receipt_matches:
                            tip = self.recover_tip(db,namespace,binding[0])
                            if tip:
                                return binding, (tip,tip)
                        anchor = self.stopped_edit_anchor(db, namespace, prefix, binding[0])
                        if anchor is not None:
                            return binding, (anchor, anchor)
                        if self.stopped_before_user_message(db,namespace,prefix,binding[0]):
                            return binding, None
                raise CloudCliHistoryMismatch('无法在 CloudCLI 中确认此次编辑对应的原消息。', 409)
            if position:
                alternatives = tuple(interrupted_prefixes) + ((legacy_prefix,) if legacy_prefix else ())
                branch = self.desktop_branch_source(db, namespace, prefix, alternatives)
                if branch is None and partial_history:
                    # A fork may copy a truncated final answer from the Desktop
                    # window. Match the original prompt receipt, then verify the
                    # entire transcript and native fork anchors before dispatch.
                    previous = partial_history if partial_history[-1]['role'] == 'user' else partial_history[:-1]
                    if previous and previous[-1]['role'] == 'user':
                        prompt = '\n'.join(SYSTEM_REMINDER.sub('', part['text']) for part in
                                          blocks(previous[-1]['content']) if part.get('type') == 'text').strip()
                        fingerprint = hashlib.sha256(prompt.encode()).hexdigest()
                        sources = db.execute('SELECT scope FROM desktop_resume_receipts '
                                             'WHERE scope LIKE ? AND scope!=? AND prompt=?',
                                             (namespace.rsplit(':',1)[0]+':%', namespace, fingerprint))
                        matches = set()
                        for (source,) in sources:
                            recovered = self.confirmed_partial_history(db, source, partial_history)
                            if recovered:
                                matches.add(recovered)
                        if len(matches) == 1:
                            branch = self.desktop_branch_source(db, namespace, matches.pop(), ())
                            if branch is not None:
                                return self.fork_desktop_branch(branch, namespace)
                if branch is not None:
                    if self.legacy_tail_matches(db, branch, prefix, partial_history):
                        return branch[1:6], None
                    return self.fork_desktop_branch(branch, namespace)
        if position and history_signature([], 'cloudcli') not in interrupted_prefixes:
            raise CloudCliHistoryMismatch('找不到匹配的 CloudCLI 会话，请在桌面端新建对话。', 409,
                                          route_reason='session_unmatched')
        return None, None

    def legacy_tail_matches(self, db, branch, prefix, history):
        # A Desktop rewind at the last reply can assign a fresh scope even
        # though it has retained the complete conversation. Older CloudCLI
        # records may hide the user row containing an attribution reminder.
        scope, session, project, workspace, model, tip, edit = branch
        if workspace != '' or tip is not None or edit is not None or not history:
            return False
        reply = desktop_assistant_text(history[-1])
        if not reply:
            return False
        receipt = db.execute("""
            SELECT r.dispatched, r.ended FROM sessions s
            JOIN anchor_receipts r USING (scope, session)
            WHERE s.scope=? AND s.session=? AND s.history=?
            """, (scope, session, prefix)).fetchone()
        if not receipt:
            return False
        self.require_idle_branch_source(session)
        # The provider may acknowledge the turn before its transcript index is visible.
        deadline = time.monotonic() + 5
        while True:
            rows, _ = next(self.history_pages(session, max(.1, deadline-time.monotonic())))
            remaining = deadline-time.monotonic()
            if rows or remaining <= 0:
                break
            time.sleep(min(.25,remaining))
        if not rows:
            return False
        last = rows[-1]
        if not isinstance(last, dict) or last.get('sessionId') != session:
            return False
        seen = self.history_timestamp(last)
        content = last.get('content')
        return (last.get('role') == 'assistant' and last.get('kind') == 'text'
                and seen is not None and receipt[0] <= seen <= receipt[1]
                and isinstance(content, str) and bool(content.strip()) and content in reply)

    def stopped_before_user_message(self, db, namespace, prefix, session):
        checkpoint = db.execute('SELECT prior_anchor FROM stopped_before_anchor WHERE scope=? AND session=? AND prefix=?',
                                (namespace,session,prefix)).fetchone()
        if checkpoint is None:
            return False
        if any(not isinstance(row,dict) or row.get('sessionId') == session for row in self.running_sessions()):
            raise CloudCliError('CloudCLI 正在停止上一轮对话，请稍后重试。',409)
        users = self.history_users(session)
        # The provider can stop before appending the old prompt. In that case
        # a verified unchanged transcript accepts the edit as a normal send.
        return (users[-1].get('transcriptAnchorId') if users else None) == checkpoint[0]

    def recover_tip(self, db, namespace, session, *, timeout=2):
        receipt = db.execute('SELECT fingerprint,dispatched,ended FROM anchor_receipts WHERE scope=? AND session=?',
                             (namespace,session)).fetchone()
        if receipt is None:
            return None
        # The terminal event can arrive just before CloudCLI publishes the user
        # record. Re-read history briefly without submitting the prompt again.
        deadline = time.monotonic() + timeout
        while (remaining := deadline-time.monotonic()) > 0:
            anchor = self.resolve_turn_anchor(session, *receipt, timeout=remaining)
            if anchor:
                return anchor
            time.sleep(min(.2,max(0,deadline-time.monotonic())))
        return None

    def desktop_branch_source(self, db, namespace, prefix, interrupted_prefixes):
        # A local rewind may have a new Desktop UUID. Only branch a verified
        # prefix from this same gateway binding (the database is per device).
        same_binding = namespace.rsplit(':',1)[0]+':%'
        for candidate in (prefix,*interrupted_prefixes):
            if candidate == history_signature([], 'cloudcli'):
                continue
            candidates = db.execute("""
                SELECT s.scope,s.session,p.project,p.workspace,t.model,t.tip_anchor,NULL
                FROM sessions s JOIN session_state t USING (scope,session)
                LEFT JOIN session_projects p USING (session)
                WHERE s.scope LIKE ? AND s.scope<>? AND s.history=?
                  AND (t.tip_anchor IS NOT NULL OR EXISTS (SELECT 1 FROM anchor_receipts r
                       WHERE r.scope=s.scope AND r.session=s.session)) LIMIT 2
                """,(same_binding,namespace,candidate)).fetchall()
            if not candidates:
                candidates = db.execute("""
                    SELECT e.scope,e.session,p.project,p.workspace,t.model,t.tip_anchor,e.anchor
                    FROM edit_turns e JOIN session_state t USING (scope,session)
                    LEFT JOIN session_projects p USING (session)
                    WHERE e.scope LIKE ? AND e.scope<>? AND e.prefix=?
                      AND (t.tip_anchor IS NOT NULL OR EXISTS (SELECT 1 FROM anchor_receipts r
                           WHERE r.scope=e.scope AND r.session=e.session))
                    ORDER BY e.updated, e.session
                    """,(same_binding,namespace,candidate)).fetchall()
                if len(candidates) > 1:
                    return self.common_rewind_source(candidates)
            if not candidates:
                candidates = db.execute("""
                    SELECT r.scope,r.session,p.project,p.workspace,t.model,t.tip_anchor,''
                    FROM anchor_receipts r JOIN session_state t USING (scope,session)
                    LEFT JOIN session_projects p USING (session)
                    WHERE r.scope LIKE ? AND r.scope<>? AND r.prefix=? LIMIT 2
                    """,(same_binding,namespace,candidate)).fetchall()
            if len(candidates) == 1:
                return candidates[0]
            if candidates:
                raise CloudCliHistoryMismatch('多个 CloudCLI 会话与此分支匹配，无法确定原会话。', 409)
        return None

    def common_rewind_source(self, candidates):
        # Repeated saves create new Desktop UUIDs for the same rewind point.
        # Identify the unmodified prefix before choosing which native chat to fork.
        error = '多个 CloudCLI 会话与此分支匹配，无法确定原会话。'
        if any(candidate[2:4] != candidates[0][2:4] for candidate in candidates):
            raise CloudCliHistoryMismatch(error, 409)
        deadline = time.monotonic() + 12
        histories = [self.history_before_edit(candidate[1], candidate[6], deadline-time.monotonic())
                     for candidate in candidates]
        index = min(range(len(histories)), key=lambda i: len(histories[i][0]))
        prefix, original_prompt = histories[index]
        if not prefix or not isinstance(original_prompt, str) or self.history_timestamp(prefix[0]) is None:
            raise CloudCliHistoryMismatch(error, 409)
        for history, _ in histories:
            if history[:len(prefix)] != prefix:
                raise CloudCliHistoryMismatch(error, 409)
            # CloudCLI can retain a regenerated copy of the old user prompt
            # between the common prefix and the replacement. Fork the clean
            # source so that this extra prompt is never carried forward again.
            if any(row.get('role') != 'user' or row.get('kind') != 'text'
                   or row.get('content') != original_prompt for row in history[len(prefix):]):
                raise CloudCliHistoryMismatch(error, 409)
        return candidates[index]

    def branch_device(self, db, source, project, workspace):
        if workspace == '' or not self.device or not self.device.get('workspace_machine'):
            return None
        if not project:
            raise CloudCliError('已配对的会话缺少对应的设备项目。', 409)
        if not self.same_session_device(db, source, self.host_instruction(project, workspace)):
            raise CloudCliError('无法确认原会话的设备配对，请在原设备核对会话后再编辑。', 409)
        return self.device['workspace_machine'], self.device['id']

    def prepare_desktop_fork(self, db, namespace, branch, tip, anchor, device):
        # CloudCLI allocates a session before we can verify its transcript. Persist
        # the reservation and then the returned ID independently of turn dispatch.
        source = branch[1]
        fingerprint = hashlib.sha256(json.dumps([*branch[:4], tip, anchor, device]).encode()).hexdigest()
        with db:
            inserted = db.execute('INSERT OR IGNORE INTO desktop_branch_receipts VALUES (?,?,NULL,?)',
                                  (namespace, fingerprint, time.time())).rowcount
            if not inserted:
                prior, fork = db.execute('SELECT fingerprint,session FROM desktop_branch_receipts WHERE scope=?',
                                         (namespace,)).fetchone()
                if prior != fingerprint or not fork:
                    raise CloudCliError('上次创建分支的结果尚未确认，请先在 CloudCLI 核对原会话。', 409)
                if db.execute('SELECT 1 FROM requests WHERE scope=? AND reply IS NULL LIMIT 1', (namespace,)).fetchone():
                    raise CloudCliError('上一轮已提交，尚无已确认的结果。请先在 CloudCLI 核对执行状态。', 409)
        if not inserted:
            self.require_idle_branch_source(fork)
            return fork

        options = {'upToAnchorId': anchor} if anchor else {}
        try:
            result = self.web_request('POST', f'/api/providers/sessions/{source}/fork', json.dumps(options).encode())
        except CloudCliError as error:
            # Only an explicit rejection is safe to retry. A timeout can hide a successful POST.
            if isinstance(error, CloudCliWebAuthorizationError) or error.status in (400, 404, 409, 413, 429):
                with db:
                    db.execute('DELETE FROM desktop_branch_receipts WHERE scope=? AND fingerprint=? AND session IS NULL',
                               (namespace, fingerprint))
            raise
        data = result.get('data') if isinstance(result, dict) else None
        fork = data.get('sessionId') if isinstance(data, dict) else None
        if not isinstance(fork, str) or fork == source or not CLOUDCLI_SESSION_ID.fullmatch(fork):
            raise CloudCliError('CloudCLI 未返回有效的对话分支。')
        with db:
            updated = db.execute('UPDATE OR IGNORE desktop_branch_receipts SET session=? '
                                 'WHERE scope=? AND fingerprint=? AND session IS NULL '
                                 'AND NOT EXISTS (SELECT 1 FROM sessions WHERE session=?) '
                                 'AND NOT EXISTS (SELECT 1 FROM session_device_targets WHERE session=?)',
                                 (fork, namespace, fingerprint, fork, fork)).rowcount
            if not updated:
                raise CloudCliError('CloudCLI 返回的分支与已有会话冲突，请核对原会话后重试。', 409)
        return fork

    def fork_desktop_branch(self, branch, namespace):
        source_scope, source, project, workspace, model, tip, anchor = branch
        with self.conversation_slot(source_scope), closing(sqlite3.connect(self.path)) as db:
            device = self.branch_device(db, source, project, workspace)
            self.require_idle_branch_source(source)
            if tip is None:
                # The native web index can lag the completed turn by several seconds.
                tip = self.recover_tip(db,source_scope,source,timeout=12)
                if tip is None:
                    raise CloudCliError('CloudCLI 尚未提供已核实的原消息位置，请稍后重试。',409)
            if anchor == '':
                anchor = tip
            users = self.history_users(source)
            if not users or users[-1].get('transcriptAnchorId') != tip:
                raise CloudCliHistoryMismatch('上一轮结束后原会话已有更新，请刷新历史后重试。', 409)
            previous = None
            if anchor:
                # Read through the target and its preceding user prompt.
                users = self.history_users(source,anchor=anchor)
                matches = [index for index,row in enumerate(users) if row.get('transcriptAnchorId') == anchor]
                if len(matches) != 1 or users[-1].get('transcriptAnchorId') != tip:
                    raise CloudCliHistoryMismatch('无法在 CloudCLI 中确认此次分叉对应的原消息。', 409)
                index = matches[0]
                original = users[index]
                previous = users[index-1] if index else None
                preceding = users[:index]
            else:
                original = users[-1]
                preceding = users[:-1]
            fork = self.prepare_desktop_fork(db, namespace, branch, tip, anchor, device)
            minimum = 2 if previous is not None else 1
            deadline = time.monotonic() + 12
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CloudCliError('分叉或编辑前的历史与已核实的原对话不一致。',409)
                try:
                    fork_users = self.history_users(fork,minimum=minimum,timeout=remaining)
                except CloudCliError as error:
                    if error.status != 404:
                        raise
                    fork_users = []
                if len(fork_users) >= minimum:
                    head = fork_users[-1]
                    fork_anchor = head.get('transcriptAnchorId')
                    timestamp = self.history_timestamp(head)
                    if previous is not None:
                        # Native bounded forks recreate the target prompt with a new timestamp.
                        prior = fork_users[-2]
                        preserved = (prior.get('content') == previous.get('content')
                                     and self.history_timestamp(prior) == self.history_timestamp(previous))
                    else:
                        preserved = bool(anchor) or timestamp == self.history_timestamp(original)
                    if (preserved and head.get('content') == original.get('content')
                            and isinstance(fork_anchor,str) and CLOUDCLI_SESSION_ID.fullmatch(fork_anchor)):
                        break
                    # A populated index can still end at a known earlier prompt. Wait for
                    # the same fork to catch up. Reject unrelated history immediately.
                    if timestamp is None or not any(row.get('content') == head.get('content')
                                                    and self.history_timestamp(row) == timestamp for row in preceding):
                        raise CloudCliError('分叉或编辑前的历史与已核实的原对话不一致。',409)
                time.sleep(min(.25,max(0,deadline-time.monotonic())))
            if device:
                # Only a verified copy inherits the source enrollment. Do not publish
                # the Desktop history binding until a real turn has been recorded.
                with db:
                    db.execute('INSERT OR IGNORE INTO session_device_targets VALUES (?,?,?)', (fork, *device))
                    if (self.branch_device(db, source, project, workspace) != device or
                            db.execute('SELECT machine,device FROM session_device_targets WHERE session=?',
                                       (fork,)).fetchone() != device):
                        raise CloudCliError('分支的设备配对已变化，请核对原设备后重试。', 409)
        return (fork,project,workspace,model,fork_anchor), (fork_anchor,fork_anchor) if anchor else None

    def compact_checkpoint(self, db, namespace, history, model):
        # Desktop trims its local history. CloudCLI already owns the native
        # conversation and will compact its own context when necessary.
        bindings = db.execute('SELECT DISTINCT session FROM sessions WHERE scope=? LIMIT 2', (namespace,)).fetchall()
        if len(bindings) != 1 or not db.execute('SELECT 1 FROM sessions WHERE scope=? AND history=?',
                                                (namespace, history)).fetchone():
            raise CloudCliHistoryMismatch('无法核实用于桌面对话压缩的历史记录。', 409)
        session = bindings[0][0]
        row = db.execute('SELECT marker FROM compact_receipts WHERE scope=? AND history=? AND session=?',
                         (namespace, history, session)).fetchone()
        if row:
            marker = row[0]
        else:
            marker = 'Continue the existing CloudCLI conversation. SafeCode checkpoint '+uuid.uuid4().hex+'.'
            db.execute('INSERT OR REPLACE INTO compact_receipts VALUES (?, ?, ?, ?)', (namespace, history, session, marker))
        return self.local_reply(model, '<summary>'+marker+'</summary>')

    @staticmethod
    def verified_compact_context(db, namespace, context):
        # The local CLI replaces its history after a compaction request. Only
        # accept a replacement anchored in this scope's latest confirmed reply.
        marker = db.execute('SELECT marker FROM compact_receipts JOIN sessions USING (scope, session, history) '
                            'WHERE scope=?', (namespace,)).fetchone()
        if marker and (context.strip() == marker[0] or context.startswith(marker[0]+'\n')):
            return True
        row = db.execute('SELECT reply FROM requests WHERE scope=? ORDER BY created DESC LIMIT 1',
                         (namespace,)).fetchone()
        if not row or row[0] is None:
            return False
        reply = json.loads(row[0])
        if reply.get('stop_reason') != 'end_turn':
            return False
        text = ''.join(item['text'] for item in reply['content'] if item.get('type') == 'text')
        summaries = re.findall(r'<summary>(.*?)</summary>', text, re.S)
        if len(summaries) != 1:
            return False
        summary = summaries[0].strip()
        # The native compact renderer collapses runs of blank lines before
        # inserting the summary into the next request. Match either rendering.
        return any(value and (context.strip() == value or context.startswith(value+'\n'))
                   for value in (summary, re.sub(r'\n{3,}', '\n\n', summary)))

    def stopped_edit_anchor(self, db, namespace, prefix, session):
        # Older gateways saved interrupted history hashes without the edit
        # anchor. An incoming edit may prove its original prefix against the
        # pending dispatch marker and the latest native user message.
        checkpoint = db.execute('SELECT updated FROM session_state WHERE scope=? AND session=?',
                                (namespace, session)).fetchone()
        pending = db.execute('SELECT COALESCE(operation, identity), created, reply FROM requests '
                             'LEFT JOIN request_operations USING (identity) WHERE scope=? '
                             'ORDER BY created DESC LIMIT 1', (namespace,)).fetchone()
        if checkpoint is None or pending is None or pending[2] is not None or pending[1] > checkpoint[0]:
            return None
        dispatched = int(pending[1]*1000)
        try:
            users = self.history_users(session, since=dispatched)
        except CloudCliError:
            return None
        if not users:
            return None
        last = users[-1]
        anchor, task = last.get('transcriptAnchorId'), last.get('content')
        seen = self.history_timestamp(last)
        if (not isinstance(anchor, str) or not CLOUDCLI_SESSION_ID.fullmatch(anchor)
                or not isinstance(task, str) or seen is None
                or not dispatched <= seen <= int(checkpoint[0]*1000)):
            return None
        identity = hashlib.sha256(json.dumps([namespace, prefix, task], ensure_ascii=False).encode()).hexdigest()
        if identity != pending[0]:
            return None
        if any(row.get('content') == task and row.get('transcriptAnchorId') != anchor
               and (timestamp := self.history_timestamp(row)) is not None and timestamp >= dispatched
               for row in users):
            return None
        return anchor

    def invalidate_edit(self, namespace, session, progress):
        if progress.edit_anchor is None or not progress.dispatched:
            return
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('DELETE FROM sessions WHERE scope=? AND session=?', (namespace, session))
            db.execute('DELETE FROM edit_turns WHERE scope=? AND session=?', (namespace, session))
            db.execute('DELETE FROM session_state WHERE scope=? AND session=?', (namespace, session))
            db.execute('DELETE FROM workspace_prompts WHERE scope=? AND session=?', (namespace, session))
            db.execute('DELETE FROM stopped_before_anchor WHERE scope=? AND session=?', (namespace, session))
            db.execute('DELETE FROM anchor_receipts WHERE scope=? AND session=?', (namespace, session))
            db.execute('DELETE FROM delayed_edit_anchors WHERE scope=? AND session=?', (namespace, session))

    @contextmanager
    def conversation_slot(self, conversation, history=None, stopped_requests=(), stream=None):
        turn = ActiveCloudCliTurn(history)
        turn.desktop_turn_id = getattr(stream, 'desktop_turn_id', None)
        with self.active_lock:
            active = self.active_conversations.get(conversation)
            if active is None:
                self.active_conversations[conversation] = turn
            elif not self.config.get('desktopQuestions') and (active.client_detached.is_set()
                                                              or active.history in stopped_requests):
                raise CloudCliError(API_ONLY_TURN_RUNNING, 400)
            elif active.history not in stopped_requests:
                raise CloudCliError('此 CloudCLI 对话已有另一轮任务正在运行。', 409)
        if active is not None:
            # Desktop may send the next message before the relay closes the old
            # stream. Only a stop marker for that exact request can cancel it.
            active.stop_requested.set()
            if not active.finished.wait(15):
                raise CloudCliError('CloudCLI 正在停止上一轮对话，请稍后重试。', 409)
            if stream is not None and stream.disconnected():
                raise ConnectionAbortedError('停止上一轮对话时桌面客户端已断开。')
            with self.active_lock:
                if conversation in self.active_conversations:
                    raise CloudCliError('此 CloudCLI 对话已有另一轮任务正在运行。', 409)
                self.active_conversations[conversation] = turn
        try:
            yield turn
        finally:
            with self.active_lock:
                del self.active_conversations[conversation]
                turn.finished.set()
            with turn.changed:
                turn.changed.notify_all()

    def resume_active(self, data, *, session_header=None, stream=None, context_1m=False, authorize=None, permission_mode=None, **_):
        if stream is None or not isinstance(data, dict):
            return None
        scope = self.canonical_desktop_scope(conversation_scope(data, session_header))
        if not scope:
            return None
        with self.active_lock:
            turn = self.active_conversations.get(self.identity+':'+scope)
        if turn is None or turn.progress is None or not turn.progress.dispatched or turn.stop_requested.is_set():
            return None
        original = turn.progress.stream
        if not turn.client_detached.is_set() and (original is None or not original.disconnected()):
            return None
        if turn.fingerprint != desktop_retry_fingerprint(data, context_1m):
            return None
        mode = desktop_permission_mode(data, permission_mode)
        if mode is not None and mode != turn.progress.permission_mode:
            raise CloudCliError('原任务仍以之前的权限模式运行。请先结束原任务，再使用新模式发送。', 409,
                                route_reason='permission_mode_in_flight')
        if authorize is not None:
            authorize(turn.progress.model)
        diagnostic(stage='session_route')
        return turn.resume(stream)

    def stop_desktop_turn(self, turn_id):
        with self.active_lock:
            matches = [turn for turn in self.active_conversations.values() if turn.desktop_turn_id == turn_id]
            if len(matches) != 1:
                return False
            matches[0].stop_requested.set()
            return True

    @staticmethod
    def save_steer_replies(db, replies):
        db.executemany('UPDATE requests SET reply=? WHERE identity=?',
                       [(json.dumps(reply, ensure_ascii=False), key) for key, _, reply in replies])

    def replay_steer(self, namespace, message_id, model, context_1m, authorize):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute('SELECT reply FROM requests WHERE identity=? AND scope=?',
                             ('steer:'+message_id, namespace)).fetchone()
        if row is None:
            return None
        if authorize is not None:
            authorize(self.resolve_model(model, context_1m)[0])
        if row[0] is None:
            diagnostic(stage='cloudcli_response')
            raise CloudCliError(DESKTOP_STEER_UNCONFIRMED, 400, route_reason='cloudcli_steer_unconfirmed')
        reply = json.loads(row[0])
        if reply['model'] != model:
            raise CloudCliError('请使用原任务的模型重试这条引导。', 409)
        return reply

    def steer_active(self, manager, data, *, session_header=None, stream=None, context_1m=False,
                     authorize=None, permission_mode=None):
        if not getattr(stream, 'desktop_turn_id', None) or not stream.send_events:
            return None
        scope = self.canonical_desktop_scope(conversation_scope(data, session_header))
        messages = data.get('messages')
        if (not scope or not isinstance(messages, list) or len(messages) < 2
                or any(not isinstance(item, dict) or item.get('role') not in ('user', 'assistant', 'system')
                       for item in messages)):
            return None
        visible = without_desktop_model_commands([item for item in messages if item['role'] != 'system'])
        if len(visible) < 2 or visible[-1]['role'] != 'user' or desktop_suggestion(visible):
            return None
        model = data.get('model')
        if not isinstance(model, str) or codex_model(model):
            return None
        content = blocks(visible[-1].get('content'))
        if not content or any(part.get('type') != 'text' or not isinstance(part.get('text'), str)
                              for part in content):
            return None
        texts = [part['text'] for part in content]
        if any(text.strip() in DESKTOP_INTERRUPTIONS or PLAN_MODE_REMINDER.search(text) for text in texts):
            return None
        text = '\n'.join(SYSTEM_REMINDER.sub('', item) for item in texts).strip()
        if not text or '<local-command-caveat>' in text:
            return None
        message_id = str(uuid.uuid5(IMPORTED_SESSION_NAMESPACE, scope+':'+history_signature(visible, 'cloudcli')))
        namespace = self.identity+':'+scope
        with self.active_lock:
            turn = self.active_conversations.get(namespace)
        if turn is None or turn.progress is None or turn.progress.turn_watch is None:
            return self.replay_steer(namespace, message_id, model, context_1m, authorize)
        progress = turn.progress
        observer = progress.turn_watch
        with turn.steer_lock:
            if message_id not in turn.steers:
                prior = self.replay_steer(namespace, message_id, model, context_1m, authorize)
                if prior is not None:
                    return prior
                prefix = visible[:-1]
                candidate = history_signature(prefix, 'cloudcli')
                if prefix[-1]['role'] == 'assistant':
                    prefix = prefix[:-1]
                if (not prefix or not progress.session or progress.followup_cutoff is not None
                        or turn.stop_requested.is_set() or self.resolve_model(model, context_1m)[0] != progress.model):
                    return None
                start = history_signature(prefix, 'cloudcli')
                verified = turn.history == start or any(
                    candidate == history_signature([*receipt.history, receipt.reply], 'cloudcli')
                    or (receipt.cursor is not None and start == history_signature(receipt.history, 'cloudcli'))
                    for receipt in turn.steers.values() if receipt is not None)
                if not verified:
                    return None
                mode = desktop_permission_mode(data, permission_mode)
                if (mode is None and permission_mode == 'native') or (mode is not None and mode != progress.permission_mode):
                    raise CloudCliError('原任务仍以之前的权限模式运行。请先结束原任务，再使用新模式发送。', 409,
                                        route_reason='permission_mode_in_flight')
                if authorize is not None:
                    authorize(progress.model)
                if manager.review_prompt is not None:
                    text = manager.review_prompt(text)
                reply = self.local_reply(model, '> **SafeCode** · 引导消息已交给当前任务。\n\n')
                receipt = DesktopSteerReceipt(visible, reply, turn.steer_cursor(observer))
                if not self.send_steer(turn, observer, namespace, message_id, text):
                    return None
                turn.steers[message_id] = receipt
            else:
                if authorize is not None:
                    authorize(progress.model)
                receipt = turn.steers[message_id]
                if receipt is not None and receipt.reply['model'] != model:
                    raise CloudCliError('请使用原任务的模型重试这条引导。', 409)
            if receipt is None:
                diagnostic(stage='cloudcli_response')
                raise CloudCliError(DESKTOP_STEER_UNCONFIRMED, 400, route_reason='cloudcli_steer_unconfirmed')
        return turn.resume(stream, receipt) if receipt.cursor is not None else receipt.reply

    def send_steer(self, turn, observer, namespace, message_id, text):
        started = observer.started_at or observer.find_run()
        if started is None or observer.finished.is_set() or turn.stop_requested.is_set():
            return False
        session = turn.progress.session
        identity = 'steer:'+message_id
        connect, websocket_error = cloudcli_websocket()
        pending = False
        diagnostic(stage='cloudcli_connect')
        try:
            with closing(self.web_socket(connect, timeout=4)) as ws:
                if (observer.finished.is_set() or turn.stop_requested.is_set()
                        or self.running_since(session) != started):
                    return False
                with closing(sqlite3.connect(self.path)) as db, db:
                    if not db.execute('INSERT OR IGNORE INTO requests VALUES (?,?,NULL,?)',
                                      (identity, namespace, time.time())).rowcount:
                        raise CloudCliError(DESKTOP_STEER_UNCONFIRMED, 400, route_reason='cloudcli_steer_unconfirmed')
                turn.steers[message_id] = None
                pending = True
                ws.send(json.dumps({'type': 'chat.steer', 'sessionId': session, 'messageId': message_id,
                                    'content': text}, ensure_ascii=False))
                diagnostic(stage='cloudcli_response')
                deadline = time.monotonic()+4
                while time.monotonic() < deadline:
                    ws.settimeout(max(.01, deadline-time.monotonic()))
                    event = json.loads(ws.recv())
                    if not isinstance(event, dict):
                        continue
                    kind = event.get('kind')
                    # This socket sends just one command. Older CloudCLI rejects unknown
                    # commands before it parses the session or the message identifier.
                    unsupported = (kind == 'protocol_error' and event.get('code') == 'UNKNOWN_MESSAGE_TYPE'
                                   and event.get('sessionId') is None and event.get('messageId') is None)
                    if not unsupported and (event.get('sessionId') != session or event.get('messageId') != message_id):
                        continue
                    if kind == 'chat_steer_accepted':
                        return True
                    if kind == 'protocol_error':
                        with closing(sqlite3.connect(self.path)) as db, db:
                            db.execute('DELETE FROM requests WHERE identity=? AND scope=?', (identity, namespace))
                        del turn.steers[message_id]
                        if unsupported:
                            raise CloudCliError('当前 CloudCLI 版本不支持对话中途插话。请等本轮结束后在原会话发送，或请管理员更新 CloudCLI。',
                                                400, route_reason='cloudcli_steer_unsupported')
                        return False
        except (OSError, ValueError, AttributeError, websocket_error):
            pass
        if pending:
            diagnostic(stage='cloudcli_response')
            raise CloudCliError(DESKTOP_STEER_UNCONFIRMED, 400, route_reason='cloudcli_steer_unconfirmed')
        raise CloudCliError('暂时无法连接 CloudCLI 提交引导，请稍后重试。', 503,
                            route_reason='cloudcli_steer_connection')

    @contextmanager
    def configuration_lock(self):
        lockfile = Path.home()/CLOUDCLI_CONFIG.parent/'cloudcli-gateway.lock'
        lockfile.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(lockfile, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, 'rb') as serial:
            lock_info = os.fstat(serial.fileno())
            if (not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.geteuid()
                or lock_info.st_mode & 0o077):
                raise CloudCliError('CloudCLI 任务锁的访问权限过宽，应仅允许工作账号访问。', 503)
            try:
                mode = fcntl.LOCK_SH if self.parallel else fcntl.LOCK_EX
                fcntl.flock(serial, mode | fcntl.LOCK_NB)
            except BlockingIOError:
                raise CloudCliError('CloudCLI 正忙，请等待当前操作完成。', 409) from None
            yield

    def request_previous_stop(self, data, session_header):
        scope = self.canonical_desktop_scope(conversation_scope(data, session_header))
        messages = data.get('messages')
        if (not scope or not isinstance(messages, list) or not messages
                or any(not isinstance(item, dict) or item.get('role') not in ('user', 'assistant', 'system')
                       for item in messages)
                or messages[-1]['role'] != 'user'):
            return
        visible = without_desktop_model_commands([item for item in messages if item['role'] != 'system'])
        _, _, _, stopped = split_desktop_interruptions(visible)
        with self.active_lock:
            active = self.active_conversations.get(self.identity+':'+scope)
            if active is None:
                return
            marked = active.history in stopped
            if not self.config.get('desktopQuestions'):
                if marked or active.client_detached.is_set():
                    raise CloudCliError(API_ONLY_TURN_RUNNING, 400)
            elif marked:
                active.stop_requested.set()

    def run(self, manager, data, context_1m, session_header, stream=None, *, check_model=None, permission_mode=None):
        if not isinstance(data, dict) or not isinstance(data.get('model'), str):
            raise CloudCliError('请指定已在 CloudCLI 配置的模型。', 400)
        effort = data.get('output_config', {})
        effort = effort.get('effort') if isinstance(effort, dict) else None
        if effort not in (None, 'default') and (not isinstance(effort, str) or (
                effort not in CLOUDCLI_EFFORTS and not (effort == 'ultra' and codex_model(data['model'])))):
            raise CloudCliError('Claude 不支持所选的推理强度。', 400)
        model, effort = self.resolve_model(data['model'], context_1m, effort)
        codex = codex_model(model)
        if check_model is not None:
            check_model(model)
        original = data.get('messages')
        if not isinstance(original, list) or any(not isinstance(m, dict) or m.get('role') not in ('system', 'user', 'assistant')
                                                  for m in original):
            raise CloudCliError('CloudCLI 消息格式无效。', 400)
        messages = [m for m in original if m['role'] != 'system']
        if not messages or messages[-1]['role'] != 'user':
            raise CloudCliError('最后一条 CloudCLI 消息必须是用户任务。', 400)
        requested_scope = conversation_scope(data, session_header)
        scope = self.canonical_desktop_scope(requested_scope)
        side = desktop_side_question(data)
        if side is not None:
            if codex:
                raise CloudCliError('GPT 暂不支持桌面侧问。请在单独的 Code 对话中提问。', 400)
            return self.side_answer(manager, data, messages, scope, *side, model, effort, stream)
        portable = bool(not codex and scope and self.portable_sources and self.config.get('desktopQuestions')
                        and data.get('_safeCodePortableHistory') is True)
        interrupted_prefixes = []
        partial_history = None
        stopped_requests = ()
        legacy_prefix = None
        if scope:
            visible = without_desktop_model_commands(split_compact_followup(messages))
            if visible is not messages:
                legacy_prefix = history_signature(messages[:-1], 'cloudcli')
            messages, interrupted_prefixes, partial_history, stopped_requests = split_desktop_interruptions(visible)
            if partial_history is None and len(messages) >= 2:
                partial_history = messages[:-1]
        if not messages or messages[-1]['role'] != 'user':
            raise CloudCliError('上一轮已停止，请发送新的任务。', 400)
        latest = blocks(messages[-1].get('content'))
        retry_session = alias_fingerprint = None
        if (scope and scope==requested_scope and self.config.get('desktopQuestions') and
                not any(part.get('type')=='tool_result' for part in latest)):
            retry = self.interrupted_retry_source(scope, messages, partial_history, data, context_1m)
            if retry is not None:
                source, retry_session, alias_fingerprint = retry
                scope = source.rpartition(':')[2]
                stopped_requests = ()
        namespace = self.identity+':'+scope
        if scope:
            with closing(sqlite3.connect(self.path)) as db:
                previous = db.execute('SELECT model FROM session_state WHERE scope=? ORDER BY updated DESC LIMIT 1',
                                      (namespace,)).fetchone()
            if previous and codex_model(previous[0]) != codex:
                raise CloudCliError('Claude 和 GPT 使用独立会话。请新建 Code 对话再切换，原对话会保留。', 409)
        skipped_card = skip_checkpoint = None
        if any(isinstance(part, dict) and part.get('type') == 'tool_result' for part in latest):
            if codex:
                raise CloudCliError('GPT 会话无法续接 Claude 工具答复。请新建 Code 对话。', 409)
            diagnostic(stage='session_route')
            if not scope or self.config.get('desktopQuestions') is None:
                raise CloudCliError('找不到与当前桌面对话匹配的待答问题。', 409)
            skip = self.skipped_form_followup(messages, latest)
            if skip is None:
                repaired = self.recover_closed_question(data, messages, namespace, scope, check_model)
                if repaired is not None:
                    return repaired
                return self.answer(manager, data, messages, latest, namespace, stream, check_model)
            skip_checkpoint = history_signature([*messages[:-1], {'role':'user','content':[latest[0]]}], 'cloudcli')
            skipped_card, latest = skip
        texts, attachments = [], []
        for part in latest:
            if isinstance(part, dict) and part.get('type') == 'text' and isinstance(part.get('text'), str):
                texts.append(part['text'])
            elif isinstance(part, dict) and part.get('type') in ('image', 'document'):
                if len(attachments) == 10:
                    raise CloudCliError('每轮最多可发送 10 个附件。', 413)
                attachments.append(cloudcli_attachment(part, len(attachments)+1))
            else:
                raise CloudCliError('CloudCLI 不支持此桌面消息内容类型。', 400)
        desktop_mode = desktop_permission_mode(data, permission_mode)
        if any(PLAN_MODE_REMINDER.search(text) for text in texts):
            desktop_mode = 'plan'
        plan_mode = desktop_mode == 'plan'
        developer, raw = self.desktop_policy() if self.device and self.desktop_policy is not None else (False, False)
        visible_task = '\n'.join(SYSTEM_REMINDER.sub('', text) for text in texts).strip()
        task = '\n'.join(texts) if raw else visible_task
        attachment_previews = set()
        if scope:
            files, attachment_previews = desktop_read_attachments(messages, visible_task, len(attachments)+1)
            attachments.extend(files)
        if len(attachments) > 10:
            raise CloudCliError('每轮最多可发送 10 个附件。', 413)
        # The composer can include an already executed /compact command in
        # the next message. Keep its raw text only for request identity.
        dispatch_task = (DESKTOP_LOCAL_COMMAND.sub('', task).strip()
                         if not raw and '<local-command-caveat>' in task else task)
        if raw and scope:
            # Matched Read frames are carried by the uploaded attachments.
            if attachment_previews:
                dispatch_task = '\n'.join(text for text in texts if text not in attachment_previews)
            # CloudCLI hides rows starting with the native attribution reminder.
            dispatch_task = DESKTOP_MESSAGE_PREAMBLE.sub('', dispatch_task, count=1)
        chat_mode = codex or bool(attachments) or plan_mode
        web_account = self.config.get('desktopQuestions')
        if desktop_mode is None and permission_mode != 'native' and manager.default_cloudcli_auto and scope:
            desktop_mode = 'auto'
        tool_approvals = self.config.get('desktopToolApprovals', False)
        if not dispatch_task and not attachments:
            raise CloudCliError('请为本轮 CloudCLI 任务输入文字。', 400)
        # Model checks can carry the current Desktop conversation ID. Reply
        # before opening a conversation slot or considering a history edit.
        if not attachments and desktop_model_probe(data, original, latest):
            return self.local_reply(data['model'], 'OK')
        if (not attachments and len(original) == 1 and not scope
                and not data.get('tools') and not data.get('system') and task == '.'):
            # Older Desktop builds send an unscoped connectivity probe without
            # the one-token limit. It must not start a CloudCLI turn.
            return self.local_reply(data['model'], 'OK')
        if not attachments and len(messages) == 1 and not data.get('tools'):
            title_task = ''.join(SYSTEM_REMINDER.sub('', part) for part in texts).strip()
            title = cloudcli_title_response(title_task, data)
            if title is not None:
                return self.local_reply(data['model'], title)
        if not attachments and desktop_suggestion(messages):
            return self.local_reply(data['model'], '')
        if not attachments and webfetch_summary_request({**data, 'messages': messages}):
            raise CloudCliError('桌面网页读取请求没有对应的 CloudCLI 工具。', 400)
        if scope and len(messages) > 1 and not attachments and desktop_compaction_request(data.get('system', ''), task):
            before = history_signature(messages[:-1], 'cloudcli')
            with (self.conversation_slot(namespace), self.configuration_lock(),
                  closing(sqlite3.connect(self.path)) as db, db):
                if namespace in self.paused_turns:
                    raise CloudCliError('此 CloudCLI 会话正在等待桌面端答复。', 409)
                try:
                    receipt = self.compact_checkpoint(db, namespace, before, data['model'])
                    if manager.restore_desktop_history:
                        clean = self.without_repair_triggers(db, namespace, messages[:-1])
                        extract = portable_history(recovery_transcript(clean),12000).replace('<',r'\u003c')
                        block = receipt['content'][0]
                        block['text'] = block['text'].removesuffix('</summary>')+'\n'+extract+'</summary>'
                    return receipt
                except CloudCliHistoryMismatch:
                    # No remote checkpoint exists. Give Desktop a portable extract
                    # instead of a UUID which only the lost binding could resolve.
                    if not manager.restore_desktop_history:
                        raise
                    transcript = recovery_transcript(self.without_repair_triggers(db, namespace, messages[:-1]))
                    if not transcript:
                        raise
                    excerpt = portable_history(transcript, 24000).replace('<',r'\u003c')
                    return self.local_reply(data['model'], '<summary>'+excerpt+'</summary>')
        if permission_mode == 'native' and desktop_mode is None:
            raise CloudCliError('暂时无法确认这条桌面会话当前的权限模式，请重新选择模式后再发送。', 409,
                                route_reason='permission_mode_missing')
        if codex:
            if not scope or permission_mode == 'cowork':
                raise CloudCliError('请在 Claude Desktop 的 Code 中新建对话并选择 GPT 模型。', 400)
            if desktop_mode not in ('auto', 'default'):
                raise CloudCliError('Codex 不支持此权限模式。请切换到自动或手动模式再发送。', 400)
        if chat_mode and not web_account:
            raise CloudCliError('此网关尚未配置 CloudCLI 网页账户授权，无法使用截图、附件或计划模式。请让签发这把 Key 的管理员在 Safe Code「公网网关 → 网关设置」中选择「补录 CloudCLI 网页授权」，完成后回到原对话重试。', 400)
        if retry_session is None and not stopped_requests:
            repaired = self.recover_closed_question(data, messages, namespace, scope, check_model)
            if repaired is not None:
                return repaired
        payload = {'provider': 'codex' if codex else 'claude', 'model': model, 'stream': True}
        family = cloudcli_model_family(model)
        diagnostic(stage='session_route', **({'modelFamily': family} if family else {}))
        if effort not in (None, 'default'):
            payload['effort'] = effort
        # Scope is only used as a local lookup key. Never use a Desktop ID as a
        # CloudCLI session ID. Per-key gateway directories isolate these tables.
        before = history_signature(messages[:-1], 'cloudcli')
        now = time.time()
        legacy_identity = None
        if scope or len(messages)>1:
            request_identity = [namespace, before, task]
            if chat_mode:
                request_identity += [plan_mode, [(name, media, hashlib.sha256(raw).hexdigest())
                                                for name, media, raw in attachments]]
            legacy_identity = hashlib.sha256(json.dumps(request_identity, ensure_ascii=False).encode()).hexdigest()
            request_identity.append([model, effort if effort != 'default' else None])
            identity = hashlib.sha256(json.dumps(request_identity, ensure_ascii=False).encode()).hexdigest()
        else:
            identity = uuid.uuid4().hex
        conversation = namespace if scope else before if len(messages) > 1 else identity
        history = history_signature(messages, 'cloudcli') if scope and stream is not None else None
        with (self.conversation_slot(conversation, history, stopped_requests, stream) as active_turn,
              self.portable_slot(scope) if portable else nullcontext(), self.configuration_lock()):
            paused = self.paused_turns.get(namespace)
            if paused is not None:
                if paused.request == identity:
                    return paused.reply
                if skipped_card:
                    if (paused.question.form is None or paused.question.block['id'] != skipped_card
                            or before not in paused.histories):
                        raise CloudCliError('当前桌面对话没有匹配的待填 MCP 表单。', 409)
                    if check_model is not None:
                        check_model(paused.progress.model)
                    interrupted_prefixes = [paused.expected]
                if not set(interrupted_prefixes).intersection(paused.histories):
                    raise CloudCliError('此 CloudCLI 会话正在等待桌面端答复。', 409)
                # Desktop explicitly stopped this exact card before sending a new task.
                paused.timer.cancel()
                self.expire_question(namespace, paused)
            native_tools = set()
            tool_choice = data.get('tool_choice')
            tool_choice = tool_choice if isinstance(tool_choice, dict) else {}
            offered = data.get('tools')
            if scope and self.config.get('desktopQuestions') and isinstance(offered, list):
                for tool in offered:
                    name = tool.get('name') if isinstance(tool, dict) else None
                    if name == 'AskUserQuestion' or (plan_mode and name == 'ExitPlanMode'):
                        if (tool_choice.get('type') in (None, 'auto', 'any')
                                or (tool_choice.get('type') == 'tool' and tool_choice.get('name') == name)):
                            native_tools.add(name)
            position = 0 if before == history_signature([], 'cloudcli') else len(messages)-1
            workspace_prompt_fingerprint = None
            with closing(sqlite3.connect(self.path)) as db, db:
                with db:
                    db.execute('DELETE FROM requests WHERE created<? AND NOT EXISTS '
                               '(SELECT 1 FROM request_operations o WHERE o.identity=requests.identity AND o.pending=1)',
                               (now-30*86400,))
                    db.execute('DELETE FROM desktop_branch_receipts WHERE created<? AND NOT EXISTS '
                               '(SELECT 1 FROM requests WHERE scope=desktop_branch_receipts.scope AND reply IS NULL)',
                               (now-30*86400,))
                    db.execute('DELETE FROM request_operations WHERE NOT EXISTS '
                               '(SELECT 1 FROM requests WHERE requests.identity=request_operations.identity)')
                    db.execute('DELETE FROM restart_turn_receipts WHERE NOT EXISTS '
                               '(SELECT 1 FROM request_operations WHERE identity=restart_turn_receipts.request AND pending=1)')
                    db.execute('DELETE FROM desktop_resume_receipts WHERE NOT EXISTS '
                               '(SELECT 1 FROM requests WHERE requests.identity=desktop_resume_receipts.request)')
                    db.execute('DELETE FROM workspace_prompts WHERE NOT EXISTS '
                               '(SELECT 1 FROM sessions WHERE sessions.scope=workspace_prompts.scope '
                               'AND sessions.session=workspace_prompts.session)')
                    db.execute('DELETE FROM stopped_before_anchor WHERE NOT EXISTS '
                               '(SELECT 1 FROM sessions WHERE sessions.scope=stopped_before_anchor.scope '
                               'AND sessions.session=stopped_before_anchor.session)')
                    db.execute('DELETE FROM anchor_receipts WHERE NOT EXISTS '
                               '(SELECT 1 FROM sessions WHERE sessions.scope=anchor_receipts.scope '
                               'AND sessions.session=anchor_receipts.session)')
                    db.execute('DELETE FROM delayed_edit_anchors WHERE NOT EXISTS '
                               '(SELECT 1 FROM sessions WHERE sessions.scope=delayed_edit_anchors.scope '
                               'AND sessions.session=delayed_edit_anchors.session)')
                prior = db.execute('SELECT reply FROM requests WHERE identity=?', (identity,)).fetchone()
                if prior is None and legacy_identity is not None:
                    legacy = db.execute('SELECT reply FROM requests WHERE identity=?', (legacy_identity,)).fetchone()
                    # Older receipts did not record effort. Preserve uncertain
                    # submissions and replay completed receipts only for their model.
                    if legacy is not None and (legacy[0] is None or json.loads(legacy[0]).get('model') == data['model']):
                        prior = legacy
                    elif db.execute('SELECT 1 FROM request_operations WHERE operation=? AND pending=1',
                                    (legacy_identity,)).fetchone():
                        prior = (None,)
                if prior is not None:
                    if prior[0] is None:
                        if (scope and not self.config.get('desktopQuestions') and
                                db.execute('SELECT 1 FROM sessions WHERE scope=? AND history=?',
                                           (namespace, history_signature(messages, 'cloudcli'))).fetchone()):
                            raise CloudCliError('本轮已中断。请在原对话发送下一条消息。', 400)
                        raise CloudCliError('上一轮已提交，尚无已确认的结果。请先在 CloudCLI 核对执行状态。', 409,
                                            route_reason='previous_unconfirmed')
                    if alias_fingerprint is not None:
                        self.bind_desktop_retry_scope(db, self.identity+':'+requested_scope, namespace, alias_fingerprint)
                    return json.loads(prior[0])
                if alias_fingerprint is not None and retry_session is None:
                    raise CloudCliError('这条重试消息此前已提交，暂时无法恢复结果，请从原对话核对。', 409,
                                        route_reason='previous_unconfirmed')
                if desktop_mode == 'auto' and not web_account:
                    raise CloudCliError('此网关尚未配置 Auto 权限检查所需的 CloudCLI 网页授权。请让签发这把 Key 的管理员在 Safe Code「公网网关 → 网关设置」中选择「补录 CloudCLI 网页授权」，完成后回到原对话重试。', 400)
                if desktop_mode in ('default', 'acceptEdits', 'dontAsk') and not web_account:
                    raise CloudCliError('此权限模式需要 CloudCLI 网页授权。请让管理员在「网关设置」中补录授权，再回到原会话重试。', 400)
                restart_turn = recovered_anchor = None
                compact_context = desktop_compact_context(messages[:-1]) if scope else None
                if scope and web_account and partial_history and skipped_card is None:
                    repaired = self.recover_legacy_background_restart(
                        db, namespace, messages, compact_context, identity, data['model'], developer)
                    if repaired is not None:
                        return repaired
                    restart_turn = self.restart_turn_receipt(db, namespace, partial_history, raw=raw)
                    if restart_turn is not None:
                        if retry_session is not None and restart_turn.session != retry_session:
                            raise CloudCliHistoryMismatch('原 CloudCLI 会话的绑定已变化，请刷新原会话后重试。', 409,
                                                          route_reason='previous_unconfirmed')
                        recovered_anchor = self.verify_restart_turn(restart_turn)
                forwarded_task = (manager.review_prompt(dispatch_task)
                                  if dispatch_task and manager.review_prompt is not None else dispatch_task)
                payload['message'] = forwarded_task if raw else forwarded_task or 'Please review the attached files.'
                diagnostic(stage='session_route')
                saved = None
                question_histories = interrupted_prefixes or ([before] if skipped_card else [])
                if question_histories:
                    # CloudCLI can still report the dismissed question as running when the next message arrives.
                    end = time.monotonic()+5
                    while True:
                        try:
                            saved = self.closed_question_binding(db, namespace, question_histories, skipped_card)
                            break
                        except CloudCliError as error:
                            if error.route_reason != 'question_closing' or time.monotonic() >= end:
                                raise
                            time.sleep(.15)
                if skipped_card and saved is None:
                    # A bare dismissal that already finished has its own checkpoint. Do not pass
                    # an old or foreign card through generic history recovery.
                    if not db.execute('SELECT 1 FROM sessions WHERE scope=? AND history=?',
                                      (namespace,skip_checkpoint)).fetchone():
                        raise CloudCliError('当前桌面对话没有匹配的已跳过 MCP 表单。', 409)
                    saved, _ = self.session_binding(db, namespace, skip_checkpoint, position, None)
                edit = None
                restore_from = None
                imported = self.imported_session(db, namespace, scope, developer) if not portable or developer else None
                if codex and imported is not None:
                    raise CloudCliError('无法用 GPT 续接已同步的 Claude 历史。请新建 Code 对话。', 409)
                bindings = self.project_bindings() if self.project_bindings is not None else []
                synced_import = False
                if imported is not None:
                    project_id, imported_id, imported_path = imported
                    synced_import = imported_path is not None
                    if imported_path is None:
                        imported_path = self.bound_project(bindings, project_id=project_id)
                    if saved is None and db.execute('SELECT 1 FROM sessions WHERE scope=?', (namespace,)).fetchone() is None:
                        if not position:
                            raise CloudCliHistoryMismatch('请从桌面打开已导入的网页历史再发送。', 409)
                        saved = (imported_id, imported_path, '', None, None)
                    self.verify_imported_session(project_id, imported_path, imported_id)
                    if portable and saved is not None and synced_import:
                        restore_from = self.imported_history_gap(imported_id, messages[:-1])
                    if any(item.get('sessionId') == imported_id and item.get('background') is not True
                           for item in self.running_sessions() if isinstance(item, dict)):
                        raise CloudCliError('网页原会话正在执行，请等当前回复结束再发送。', 409)
                restore_allowed = (not codex and imported is None and (portable or not raw) and manager.restore_desktop_history and position
                            and not db.execute('SELECT 1 FROM question_receipts WHERE scope=?', (namespace,)).fetchone())
                may_restore = (restore_allowed and retry_session is None
                            and not db.execute('SELECT 1 FROM requests JOIN request_operations USING(identity) '
                                               'WHERE scope=? AND pending=1 LIMIT 1', (namespace,)).fetchone())

                if saved is None:
                    try:
                        followup_prefixes = self.desktop_followup_prefixes(db, namespace, messages[:-1])
                        saved, edit = self.session_binding(db, namespace, before, position, compact_context,
                                                           (*interrupted_prefixes,*followup_prefixes), partial_history,
                                                           legacy_prefix, interrupted_session=retry_session,
                                                           restart_session=restart_turn.session if restart_turn else None)
                    except (CloudCliHistoryMismatch, CloudCliSessionMissing) as error:
                        if synced_import and position and portable:
                            saved, matched = self.portable_binding(scope, messages[:-1], bindings, imported_id)
                            if saved and saved[0] == imported_id:
                                restore_from = matched if matched < position else None
                            else:
                                restore_from = self.imported_history_gap(imported_id, messages[:-1])
                                saved = (imported_id, imported_path, '', None, None)
                        elif synced_import and position:
                            visible_users = [row for row in messages[:-1] if row.get('role') == 'user']
                            visible_tip = ('\n'.join(part['text'] for part in blocks(visible_users[-1]['content'])
                                                     if part.get('type') == 'text') if visible_users else None)
                            head = self.history_users(imported_id)
                            if visible_tip is None or not head or visible_tip != head[-1].get('content'):
                                raise CloudCliHistoryMismatch('网页原会话已更新，请重新打开桌面端同步后继续。', 409)
                            saved = (imported_id, imported_path, '', None, None)
                        elif (isinstance(error,CloudCliSessionMissing) and
                              error.route_reason=='interrupted_source_missing' and restore_allowed):
                            restore_from = 0
                        elif not may_restore:
                            raise
                        else:
                            restore_from = 0
                            if portable:
                                saved, matched = self.portable_binding(scope, messages[:-1], bindings)
                                if saved:
                                    if any(row.get('sessionId') == saved[0] and row.get('background') is not True
                                           for row in self.running_sessions() if isinstance(row, dict)):
                                        raise CloudCliError('网页原会话正在执行，请等当前回复结束再发送。', 409)
                                    restore_from = matched if matched < position else None
                if portable and not developer and saved and saved[2] == '':
                    imported_original = db.execute(
                        'SELECT 1 FROM desktop_web_history WHERE scope=? AND session=? UNION ALL '
                        'SELECT 1 FROM imported_session_receipts WHERE scope=? AND session=? LIMIT 1',
                        (scope, saved[0], namespace, saved[0])).fetchone()
                    if imported_original or not any(item['path'] == saved[1] for item in bindings):
                        saved, edit, restore_from = None, None, 0
                if imported is not None and (saved is None or saved[:3] != (imported_id, imported_path, '') or edit is not None):
                    raise CloudCliHistoryMismatch('已导入的网页会话只支持在末尾继续发送。', 409)
                if saved and codex_model(saved[3]) != codex:
                    raise CloudCliError('无法跨 Claude 和 GPT 续接同一个会话。请新建 Code 对话。', 409)
                existing_project = bool(saved and saved[2] == '')
                if existing_project:
                    payload['sessionId'], project, workspace, _, _ = saved
                    if imported is None and not (developer and any(
                            entry['path'] == project for entry in self.managed_projects())):
                        self.bound_project(bindings, saved_path=project)
                elif saved:
                    payload['sessionId'], project, workspace, previous_model, _ = saved
                    if scope and self.config.get('desktopQuestions') and previous_model != model:
                        chat_mode = True
                    default, default_workspace = self.default_project()
                    host = self.config['hostControl']
                    if self.device:
                        if not project:
                            raise CloudCliError('已配对的会话缺少对应的设备项目。', 409)
                        if workspace is None:
                            workspace = self.allowed_workspace(self.desktop_directory(data, scope))
                    elif not host or 'projectWorkspaces' not in host:
                        if project is None:
                            project, workspace = default, default_workspace
                    elif project is None or project == default:
                        cwd = self.desktop_directory(data, scope) if workspace != default_workspace else desktop_working_directory(data)
                        if cwd != PurePosixPath(default_workspace) and not (cwd is None and workspace == default_workspace):
                            raise CloudCliError('原 CloudCLI 会话使用了其他工作目录，请在桌面端新建对话。', 409)
                        project, workspace = self.default_project()
                    else:
                        workspace = self.allowed_workspace(PurePosixPath(workspace)) if workspace else None
                        cwd = None if workspace else self.desktop_directory(data, scope)
                        if workspace is None and self.allowed_workspace(cwd):
                            routed_project, routed_workspace = self.project_for_directory(cwd)
                            if routed_project == project:
                                workspace = routed_workspace
                else:
                    cwd = self.desktop_directory(data, scope)
                    bound = self.bound_project(bindings, cwd=cwd) if scope else None
                    if bound is None and developer and scope and isinstance(cwd, PurePosixPath) and len(cwd.parts) >= 5:
                        if cwd.parts[-4] == 'CloudCLI Projects' and all(
                                re.fullmatch(r'[a-f0-9-]{36}', part) for part in cwd.parts[-3:-1]):
                            catalog = self.managed_projects()
                            bound = next((entry['path'] for entry in catalog if entry['project_id'] == cwd.parts[-2]), None)
                            if bound is None and not portable:
                                raise CloudCliError('网页项目已移除，请重新同步。', 409)

                    if bound is None:
                        project, workspace = self.project_for_directory(cwd, portable=portable)
                    else:
                        project, workspace = bound, ''
                        existing_project = True
                # Native Auto and interactive approvals require the chat WebSocket.
                # HTTP Agent modes differ from the interactive WebSocket modes.
                workspace_path = (PureWindowsPath if self.device and self.device['platform'] == 'windows'
                                  else PurePosixPath)(workspace) if workspace else None
                automatic = self.desktop_project_identity(workspace_path)
                desktop_project = bool(automatic and (portable or Path(project).parent.name == automatic))
                chat_mode = (chat_mode or bool(native_tools) or edit is not None or tool_approvals
                             or desktop_mode is not None or existing_project or desktop_project
                             or bool(self.requires_budget_abort and self.config.get('desktopQuestions')
                                     and self.requires_budget_abort())
                             or bool(scope and self.desktop_key and self.config.get('desktopQuestions')))
                if chat_mode:
                    cloudcli_websocket()
                    self.question_token()
                payload['projectPath'] = project
                host_instruction = (
                    f'The CloudCLI working directory for this project is `{project}` on the VPS. Use that directory for project files.'
                    if existing_project else self.host_instruction(project, workspace)
                )
                pairing_changed = (scope and saved and not existing_project and self.device
                                   and self.device.get('workspace_machine')
                                   and not self.same_session_device(db, saved[0], host_instruction))
                if pairing_changed:
                    if (not position or skipped_card or interrupted_prefixes or edit or not visible_task
                            or not may_restore):
                        raise CloudCliError('设备配对已更换。请先核对原任务的状态，再在当前设备发送新消息。', 409)
                    self.require_idle_branch_source(saved[0])
                    del payload['sessionId']
                    restore_from = 0
                if host_instruction and imported is None and not raw:
                    fingerprint = hashlib.sha256(host_instruction.encode()).hexdigest()
                    known = db.execute('SELECT 1 FROM workspace_prompts '
                                       'WHERE scope=? AND session=? AND position<? AND fingerprint=?',
                                       (namespace, payload.get('sessionId'), position, fingerprint)).fetchone()
                    if known is None:
                        # Keep the user's opening words available for the CloudCLI title.
                        payload['message'] += '\n\n'+host_instruction
                        workspace_prompt_fingerprint = fingerprint
                if attachments and not raw:
                    payload['message'] += ('\n\nRead the files uploaded with this message through the CloudCLI attachments. '
                                           'Local paths identify the original files. Use the authorized device to access local project files.')
                label = desktop_session_label(data.get('_safeCodeLabels'), messages, scope or identity)
                base_message = payload['message']
                recovery_note = '已从当前窗口的历史记录恢复，在新的 CloudCLI 会话中继续'
                if pairing_changed:
                    recovery_note = '设备配对已更换，已在当前设备连接上接续桌面历史'
                if restore_from and saved:
                    recovery_note = '已将另一网关的后续内容带入当前 CloudCLI 原会话'
                portable_messages = self.without_repair_triggers(db, namespace, messages[:-1])
                def prepare_message(start):
                    nonlocal recovery_note
                    user_task = forwarded_task
                    if start is not None:
                        archive = attachments if self.config.get('desktopQuestions') else None
                        transcript, source = recovery_context(portable_messages[start:], archive, context_1m)
                        if source:
                            recovery_note += '。'+RECOVERY_STATUS[source]
                        if compact_context and re.fullmatch(r'Continue the existing CloudCLI conversation\. SafeCode checkpoint [a-f0-9]{32}\.',compact_context.strip()):
                            recovery_note = '原窗口仅保留了旧版压缩标记。已开启新会话，较早的上下文未能恢复'
                        user_task = ('The following JSON lines are conversation history. Do not repeat past tasks or tool calls.'
                                     +(' '+source if source else '')+'\n'
                                     +transcript+'\n\nCurrent user message:\n'+(forwarded_task or 'Please review the attached files.'))
                    suffix = base_message[len(forwarded_task):] if forwarded_task else base_message
                    payload['message'] = (user_task or '')+suffix
                    if label and not raw and 'sessionId' not in payload and not self.config.get('desktopQuestions'):
                        # Agent-only CloudCLI derives its title from exactly four words.
                        user, gateway_name, topic = label.split('·')
                        payload['message'] = f'{user} · {gateway_name} ·{topic}\n\n'+payload['message']
                base_attachments = tuple(attachments)
                prepare_message(restore_from)
                if not existing_project:
                    self.prepare_project(project, workspace)
                # Commit before POST. A lost connection or process exit cannot
                # cause an automatic second dispatch of this scoped task.
                if alias_fingerprint is not None:
                    self.bind_desktop_retry_scope(db, self.identity+':'+requested_scope, namespace, alias_fingerprint)
                db.execute('DELETE FROM question_receipts WHERE scope=? OR created<?', (namespace, now-30*86400))
                db.execute('INSERT INTO requests VALUES (?, ?, NULL, ?)', (identity, namespace, now))
                if imported is not None:
                    db.execute('INSERT OR IGNORE INTO imported_session_receipts VALUES (?, ?)', (namespace, imported_id))
                if legacy_identity is not None:
                    db.execute('INSERT INTO request_operations VALUES (?, ?, 1)', (identity, legacy_identity))
                session = payload.get('sessionId')
                if (scope and web_account and session and edit is None and imported is None
                        and restore_from is None and skipped_card is None):
                    db.execute('INSERT INTO restart_turn_receipts SELECT ?,?,?,?,?,? '
                               'WHERE EXISTS (SELECT 1 FROM sessions WHERE scope=? AND session=?)',
                               (identity, session, history_signature(messages, 'cloudcli'),
                                hashlib.sha256(payload['message'].encode()).hexdigest(), int(time.time()*1000),
                                recovered_anchor or saved[4], namespace, session))
            with manager.lock:
                manager.started += 1
            progress = CloudCliProgress(stream, self.config.get('webOrigin'), native_tools, model,
                                        tool_approvals,
                                        None if existing_project else self.device,
                                        translate_answer=manager.answer_translator() if manager.answer_translator else None,
                                        translate_question=manager.question_translator() if manager.question_translator else None)
            progress.permission_mode = desktop_mode or ('auto' if existing_project or manager.default_cloudcli_auto else 'default')
            progress.account_footer = None if codex else manager.account_footer
            progress.stop_requested = active_turn.stop_requested
            progress.client_detached = active_turn.client_detached
            progress.forwarded_text = payload['message']
            progress.workspace_prompt_fingerprint = workspace_prompt_fingerprint
            progress.turn_position = position
            progress.edit_anchor = edit[0] if edit is not None else None
            if scope and stream is not None:
                if visible_task:
                    progress.resume_prompt = hashlib.sha256(visible_task.encode()).hexdigest()
                active_turn.fingerprint = desktop_retry_fingerprint(data, context_1m)
                active_turn.parts = progress.parts
                progress.resume_turn = active_turn
                active_turn.progress = progress
            dispatch_options = {}
            if restart_turn is not None:
                def recheck_restart():
                    diagnostic(stage='session_route')
                    if self.verify_restart_turn(restart_turn) != recovered_anchor:
                        raise CloudCliHistoryMismatch('原 CloudCLI 会话已更新，请先刷新网页再重试。', 409,
                                                      route_reason='previous_unconfirmed')
                dispatch_options['before_send'] = recheck_restart
            def dispatch():
                if chat_mode:
                    return self.call_chat(payload, progress, attachments, progress.permission_mode, edit, title_text=label or task,
                                          existing_project=existing_project,
                                          desktop_project=desktop_project, **dispatch_options)
                capabilities = self.agent_capabilities()
                if capabilities:
                    modes = capabilities['permissionModes'].get('claude')
                    if not isinstance(modes, list) or progress.permission_mode not in modes:
                        raise CloudCliError('当前 CloudCLI 接口无法执行所选权限模式，请检查网页授权和权限设置。', 400)
                    payload['permissionMode'] = progress.permission_mode
                    if payload.get('sessionId'):
                        self.check_session_status(payload['sessionId'], 'claude')
                return self.call(payload, progress, **dispatch_options)
            def native_events():
                nonlocal edit
                if restore_from is not None:
                    progress.notice(recovery_note)
                try:
                    if not codex and chat_mode and manager.restore_desktop_history and payload.get('sessionId') and position:
                        self.web_request('GET', '/api/providers/sessions/'+payload['sessionId'])
                    return (yield from dispatch())
                except (CloudCliSessionMissing, CloudCliHistoryMismatch):
                    if not may_restore or progress.dispatched:
                        raise
                    # Native returned a definitive rejection before starting. The
                    # original request receipt remains held across this one retry.
                    edit = None
                    progress.edit_anchor = None
                    del payload['sessionId']
                    attachments[:] = base_attachments
                    prepare_message(0)
                    progress.forwarded_text = payload['message']
                    progress.notice(recovery_note)
                    return (yield from dispatch())
            events = native_events()
            try:
                result = self.advance(manager, data, messages, stream, namespace, identity, events, progress,
                                      before, project, workspace)
                active_turn.complete(response=result)
                if label and self.config.get('desktopQuestions') and 'sessionId' not in payload and progress.session:
                    with suppress(CloudCliError):
                        self.web_request('PUT', f'/api/providers/sessions/{progress.session}',
                                         json.dumps({'summary':label}).encode(), timeout=3)
                return result
            except (CloudCliStopped, CloudCliNativeStop) as error:
                active_turn.complete(error=error if isinstance(error, CloudCliBalanceStop)
                                     else CloudCliError('原任务已停止。', 409))
                raise
            except Exception as error:
                if isinstance(error, GatewayError):
                    active_turn.complete(error=error)
                events.close()
                rejected = isinstance(error, CloudCliRejected)
                if not progress.dispatched or rejected:
                    with closing(sqlite3.connect(self.path)) as db, db:
                        db.execute('DELETE FROM requests WHERE identity=? AND reply IS NULL', (identity,))
                        db.execute('DELETE FROM request_operations WHERE identity=?', (identity,))
                        db.execute('DELETE FROM restart_turn_receipts WHERE request=?', (identity,))
                elif not (isinstance(error, (CloudCliError, ConnectionAbortedError))
                          and self.save_interrupted_turn(messages, namespace, progress, before, project, workspace)):
                    session = payload.get('sessionId')
                    if (scope and session and progress.session in (None, session) and progress.edit_anchor is None
                            and progress.forwarded_text and progress.dispatch_ms is not None
                            and isinstance(error, (CloudCliError, ConnectionAbortedError))):
                        self.defer_interrupted_continuation(
                            namespace, identity, session, history_signature(messages, 'cloudcli'),
                            hashlib.sha256(progress.forwarded_text.encode()).hexdigest(),
                            progress.dispatch_ms, int(time.time()*1000))
                    self.invalidate_edit(namespace, payload.get('sessionId'), progress)
                raise

    @staticmethod
    def result(model, stream, content, usage, stop_reason):
        return {'id': stream.message_id if stream is not None else 'msg_'+uuid.uuid4().hex,
                'type': 'message', 'role': 'assistant', 'model': model, 'content': content,
                'stop_reason': stop_reason, 'stop_sequence': None, 'usage': usage}

    @staticmethod
    def local_reply(model, text):
        return CloudCliBackend.result(model, None, [{'type': 'text', 'text': text}] if text else [],
                                      dict.fromkeys(CLOUDCLI_USAGE_FIELDS, 0), 'end_turn')


# TODO: Remove the legacy direct Claude Code backend (DESKTOP_LAUNCHER, Channel, and Conversation).
# SafeCode API requests must go through CloudCliBackend so CloudCLI owns Claude Code execution.
class Channel:
    """复用现有协议；新 clientId 保证不会接管 Codex 的连接或取消其任务。"""
    def __init__(self, manager, data, directory=None, client_id=None):
        # Unix socket 路径有约 108 字节上限；客户端 UUID 的完整状态路径过长。
        self.directory = Path(directory) if directory else Path.home()/'.local/state/scd'/hashlib.sha256(
            str(manager.directory).encode()).hexdigest()[:12]/client_id.removeprefix('desktop_')[:20]
        directory = self.directory.resolve()
        home = Path.home().resolve()
        if directory != home and home not in directory.parents:raise GatewayError('CLI 通道目录无效。')
        self.directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.maximum = data['max_tokens']
        project = desktop_project()
        project.mkdir(mode=0o700, parents=True, exist_ok=True)
        launcher = self.directory/'desktop-cli'
        launcher.write_text(DESKTOP_LAUNCHER)
        launcher.chmod(0o700)
        (self.directory/'policy.json').write_text(json.dumps({'claudePath': str(launcher),
            'allowedNativeTools': ['none'], 'maxConcurrentTurns': 1, 'detachGraceMs': 5000, 'idleExitMs': 10000}))
        env = {k:v for k,v in os.environ.items() if not k.startswith(('SSH_', 'SSH2_', 'SUDO_'))}
        env.update(CODEX_CLAUDE_WIN_HOME=str(self.directory), CLAUDE_CODE_MAX_OUTPUT_TOKENS=str(self.maximum),
                   SAFECODE_DESKTOP_PROJECT=str(project), SAFECODE_DESKTOP_TITLE=data['_desktop_title'] or '',
                   SAFECODE_DESKTOP_TRANSIENT='1' if data['_desktop_transient'] else '0')
        self.process = subprocess.Popen([manager.config['node'], str(Path(manager.config['library'])/'src/vps/connect.mjs')],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, cwd=str(self.directory),
                                        stderr=subprocess.DEVNULL, start_new_session=True)
        self.events = queue.Queue(maxsize=4096)
        self.lock = threading.Lock()
        self.closed = False
        threading.Thread(target=self.reader, daemon=True).start()
        self.send({'op': 'hello', 'v': 1, 'role': 'client', 'clientId': client_id or 'desktop_'+uuid.uuid4().hex, 'resume': []})
        hello = self.next(25)
        if hello.get('op') != 'hello.ok':
            self.close()
            raise GatewayError('VPS 的 CLI 通道握手失败，请检查连接。')

    def send(self, header):
        encoded = json.dumps(header, ensure_ascii=False).encode()
        if len(encoded) > 16 * 1024 * 1024:
            raise GatewayError('CLI 通道请求超过大小限制。', 413)
        with self.lock:
            try:
                self.process.stdin.write(struct.pack('>II', len(encoded), 0) + encoded)
                self.process.stdin.flush()
            except (OSError, ValueError):
                raise GatewayError('VPS 的 CLI 通道已断开。')

    def reader(self):
        def read_n(n):
            result = bytearray()
            while len(result) < n:
                value = self.process.stdout.read(n-len(result))
                if not value:
                    raise EOFError()
                result.extend(value)
            return result
        try:
            while not self.closed:
                head, body = struct.unpack('>II', read_n(8))
                if head > 16 * 1024 * 1024 or body > 4 * 1024 * 1024:
                    raise ValueError()
                header = json.loads(read_n(head))
                read_n(body)
                self.events.put(header, timeout=2)
        except (OSError, EOFError, ValueError, queue.Full):
            try:self.events.put_nowait({'op': 'channel.error'})
            except queue.Full:pass

    def next(self, timeout=180):
        try:event = self.events.get(timeout=timeout)
        except queue.Empty:raise GatewayError('等待 VPS 上的 Claude Code 响应超时。', 504)
        if event.get('op') == 'channel.error':
            raise GatewayError('VPS 的 CLI 通道已断开。')
        return event

    def close(self):
        self.closed = True
        try:self.process.stdin.close()
        except (OSError, ValueError):pass
        try:self.process.wait(2)
        except subprocess.TimeoutExpired:self.process.terminate()
        # 仅关闭本通道自己的守护进程；Codex 的共享 daemon 完全独立。
        pidfile = self.directory/'run/daemon.pid'
        try:
            pid = int(pidfile.read_text())
            args = Path('/proc/'+str(pid)+'/cmdline').read_bytes().split(b'\0')
            if any(str(self.directory/'run/daemon.sock').encode() == arg for arg in args):
                os.killpg(pid, signal.SIGTERM)
                deadline=time.monotonic()+2
                while pidfile.exists() and time.monotonic()<deadline:time.sleep(.02)
        except (OSError, ValueError):pass


class Conversation:
    def __init__(self, manager, slots):
        self.manager = manager
        self.slots = slots
        self.channel = None
        self.channel_dir = None
        self.client_id = 'desktop_'+uuid.uuid4().hex
        self.scope = ''
        self.transient = False
        self.checkpoint = None
        self.incoming = None
        self.handling = False
        self.has_slot = False
        self.lock = threading.Lock()
        self.session_id = None
        self.turn_id = None
        self.pending = {}
        self.expected = None
        self.last_used = time.monotonic()
        self.turn_count = 0

    def close(self):
        if self.turn_id and self.channel:
            try:self.channel.send({'op': 'turn.cancel', 'turnId': self.turn_id, 'reason': 'desktop-gateway-stop'})
            except GatewayError:pass
        if self.channel:self.channel.close();self.channel=None
        if self.has_slot:self.slots.release();self.has_slot=False

    def run(self, data):
        if not self.lock.acquire(blocking=False):
            raise GatewayError('当前对话已有请求正在运行，请等待完成。', 409)
        try:
            self.last_used = time.monotonic()
            messages = data['messages']
            if self.pending:
                if data['max_tokens']!=self.channel.maximum or data['model']!=self.turn_model:
                    raise GatewayError('工具调用尚未完成，暂时无法更改模型或输出上限。',409)
                supplied = {b.get('tool_use_id'): b for b in blocks(messages[-1]['content']) if b.get('type') == 'tool_result'}
                if set(supplied) != set(self.pending):
                    raise GatewayError('请提交所有待处理的工具结果。', 400)
                for external_id, call in self.pending.items():
                    result = supplied[external_id]
                    self.channel.send({'op': 'turn.toolresult', 'turnId': self.turn_id, 'callId': call['callId'],
                                       'content': blocks(result.get('content', '')), 'isError': bool(result.get('is_error'))})
                self.pending = {}
            else:
                content = blocks(messages[-1]['content'])
                if any(b.get('type') == 'tool_result' for b in content):
                    raise GatewayError('工具会话已过期，请新建对话。', 409)
                if not self.slots.acquire(blocking=False):raise GatewayError('原生 CLI 的并发名额已满，请稍后重试。',429)
                self.has_slot=True
                channel_data = {**data, '_desktop_title': None if self.session_id else desktop_title(messages),
                                '_desktop_transient': self.transient}
                self.channel=Channel(self.manager,channel_data,self.channel_dir,self.client_id)
                self.channel_dir=self.channel.directory
                self.turn_model=data['model']
                if not self.session_id and len(messages) > 1:
                    # 迁移旧会话时保留角色结构；不会伪造 CLI transcript 或登录状态。
                    content.insert(0, {'type': 'text', 'text': 'Previous conversation (JSON, preserve roles and tool results):\n'+json.dumps(messages[:-1], ensure_ascii=False)})
                system = '\n'.join(b.get('text', '') for b in blocks(data.get('system', '')) if b.get('type') == 'text')
                if data.get('thinking', {}).get('type') == 'disabled':
                    raise GatewayError('原生 CLI 无法为单次请求保证关闭思考模式。', 400)
                tools = [] if data.get('tool_choice', {}).get('type') == 'none' else data.get('tools', [])
                if tools:
                    system = (system+'\n\n'+DESKTOP_WORKSPACE).strip()
                spec = {'model': data['model'], 'workspaceKey': hashlib.sha256(str(self.manager.directory).encode()).hexdigest()[:32],
                        'nativeTools': 'none', 'permissionMode': 'dontAsk', 'systemPrompt': system,
                        'tools': [{'name': t['name'], 'description': t.get('description', ''), 'inputSchema': t['input_schema']} for t in tools],
                        'userMessage': {'type': 'user', 'message': {'role': 'user', 'content': content}}, 'disallowAskUserQuestion': True}
                if self.session_id:spec['resume'] = self.session_id
                if data.get('output_config', {}).get('effort'):spec['effort'] = data['output_config']['effort']
                self.turn_id = 'desktop_'+uuid.uuid4().hex
                if self.session_id:
                    self.manager.history.consume(self)
                self.channel.send({'op': 'turn.start', 'turnId': self.turn_id, 'spec': spec})
                self.turn_count += 1
                self.manager.started += 1
            content, usage = [], {}
            message_id=None
            usage_model=None
            stream_message=StreamMessage();native_error=None;truncated=False
            provider_status = None
            calls = {}
            tool_batch_deadline = None
            deadline = time.monotonic() + 600
            while True:
                remaining = min(deadline, tool_batch_deadline or deadline) - time.monotonic()
                try:
                    if remaining <= 0:
                        raise GatewayError('等待 VPS 上的 Claude Code 响应超时。', 504)
                    event = self.channel.next(remaining)
                except GatewayError as error:
                    if error.status == 504 and tool_batch_deadline is not None:
                        raise GatewayError('VPS 上的 Claude Code 未完整返回本批工具调用。', 502) from error
                    raise
                if event.get('turnId') != self.turn_id:continue
                op = event.get('op')
                if op == 'turn.error':raise GatewayError('VPS 上的 Claude Code 拒绝了本次请求。')
                if op == 'turn.event':
                    try:line = json.loads(event['line'])
                    except (KeyError, ValueError):continue
                    if line.get('session_id'):self.session_id = line['session_id']
                    if line.get('type') == 'stream_event':
                        stream=line.get('event',{})
                        stream_message.feed(stream)
                        if stream.get('type')=='message_start':
                            message_id=stream.get('message',{}).get('id')
                            usage_model=stream.get('message',{}).get('model')
                            usage=stream.get('message',{}).get('usage',{}).copy()
                        elif stream.get('type')=='message_delta':
                            for key,value in stream.get('usage',{}).items():
                                if isinstance(value,int):usage[key]=max(usage.get(key,0),value)
                                elif key=='cache_creation' and isinstance(value,dict):usage[key]=value
                        if message_id:self.manager.count_usage({'id':message_id,'usage':usage,'model':usage_model},self.turn_id)
                    elif line.get('type') == 'assistant':
                        if line.get('isApiErrorMessage') or line.get('error'):
                            native_error=line.get('error')
                            provider_status = anthropic_error(line) or provider_status
                            for block in blocks(line.get('message', {}).get('content', [])):
                                if isinstance(block, dict) and block.get('type') == 'text':
                                    provider_status = anthropic_error(line, block.get('text')) or provider_status
                            continue
                        message = line.get('message', {})
                        content = message.get('content', [])
                        if message_id!=message.get('id'):usage={};message_id=message.get('id')
                        for key,value in message.get('usage',{}).items():
                            if isinstance(value,int):usage[key]=max(usage.get(key,0),value)
                            elif key=='cache_creation' and isinstance(value,dict):usage[key]=value
                        self.manager.count_usage({'id':message_id,'usage':usage,'model':message.get('model')},self.turn_id)
                    elif line.get('type') == 'result':
                        self.manager.record_result(self.turn_id,line.get('usage',{}))
                        if line.get('is_error'):
                            status = anthropic_error(line) or provider_status
                            if native_error=='max_output_tokens' or (native_error is None and status is None and (stream_message.stop=='max_tokens' or line.get('stop_reason')=='max_tokens')):
                                truncated=True;content=stream_message.partial()
                            else:
                                raise GatewayError('VPS 上的 Claude Code 未能完成模型请求。', status or 502)
                elif op == 'turn.toolcall':
                    calls[event['callId']] = event
                elif op == 'turn.exit':
                    if (event.get('code') != 0 or event.get('spawnError')) and not truncated:
                        raise GatewayError('VPS 上的 Claude Code 异常退出，请检查其运行状态。')
                    if not truncated and (calls or stream_message.stop == 'tool_use'):
                        raise GatewayError('VPS 上的 Claude Code 在完整返回本批工具调用前已退出。', 502)
                    self.turn_id = None
                    stop = 'max_tokens' if truncated else 'end_turn'
                    if not truncated:content=stream_message.partial() or content
                    self.channel.close();self.channel=None
                    if self.has_slot:self.slots.release();self.has_slot=False
                    if truncated:self.session_id=None
                    break
                # Assistant frames can each contain only one block of the same message.
                # The completed Claude stream supplies the full tool-use set independently
                # of the order in which the MCP calls arrive.
                streamed_tools = stream_message.stop == 'tool_use'
                if (calls or streamed_tools) and tool_batch_deadline is None:
                    tool_batch_deadline = time.monotonic() + 15
                if not calls:
                    continue
                legacy_batch = not stream_message.started and not any(call.get('toolUseId') for call in calls.values())
                if not streamed_tools and not legacy_batch:
                    continue
                source = stream_message.partial() if streamed_tools else content
                tool_blocks = stream_message.content.values() if streamed_tools else source
                expected = [block['id'] for block in tool_blocks if block.get('type') == 'tool_use']
                if not expected or len(calls) < len(expected):
                    continue
                by_native_id = {call['toolUseId']: call for call in calls.values() if call.get('toolUseId')}
                if by_native_id and all(identity in by_native_id for identity in expected):
                    batch = [by_native_id[identity] for identity in expected]
                elif not by_native_id and len(calls) == len(expected):
                    batch = list(calls.values())
                else:
                    continue
                content = [block for block in source if block.get('type') != 'tool_use']
                for call in batch:
                    external_id = call['callId']
                    if targets_chat_storage(call):
                        self.channel.send({'op': 'turn.toolresult', 'turnId': self.turn_id, 'callId': external_id,
                                           'isError': True, 'content': [{'type': 'text', 'text': DESKTOP_WORKSPACE}]})
                        continue
                    self.pending[external_id] = call
                    content.append({'type': 'tool_use', 'id': external_id, 'name': call['name'],
                                    'input': desktop_tool_input(call, self.manager.config.get('clientPlatform', 'windows'))})
                if self.pending:
                    stop = 'tool_use'
                    break
                content = []
                calls.clear()
                tool_batch_deadline = None
                stream_message = StreamMessage()
            if not content and stop!='max_tokens':raise GatewayError('VPS 上的 Claude Code 未返回回复内容。')
            response = {'id': 'msg_'+uuid.uuid4().hex, 'type': 'message', 'role': 'assistant', 'model': data['model'],
                        'content': content, 'stop_reason': stop, 'stop_sequence': None,
                        'usage': {**usage, **{k: int(usage.get(k, 0)) for k in ('input_tokens', 'output_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens')}}}
            self.expected = history_signature(messages+[{'role': 'assistant', 'content': content}], self.scope)
            self.last_used = time.monotonic()
            return response
        except Exception:
            if self.channel or self.has_slot:
                self.close();self.pending.clear();self.expected = None
            raise
        finally:self.lock.release()


class Manager:
    account_footer = None
    read_codex_usage = None
    restore_desktop_history = False
    default_cloudcli_auto = False

    def __init__(self, directory, config, *, require_cloudcli=False, review_prompt=None):
        self.directory, self.config = Path(directory), config
        self.review_prompt = review_prompt
        self.answer_translator = None
        self.question_translator = None
        settings = config['cloudcli'] if 'cloudcli' in config else load_cloudcli_config()
        if settings is not None:
            settings = cloudcli_config(settings)
        if require_cloudcli and settings is None:
            raise GatewayError(CLOUDCLI_REQUIRED, 503)
        self.cloudcli = CloudCliBackend(self.directory, settings, config.get('pairedDevice')) if settings is not None else None
        self.conversations = []
        self.history = DesktopHistory(self.directory/'desktop-history.sqlite3')
        self.lock = threading.Lock()
        self.last_lease = time.monotonic()
        self.started = 0
        self.usage = {}
        self.turn_messages = {}
        self.completed_usage = {}
        self.capacity = threading.BoundedSemaphore(4)
        self.live_slots = threading.BoundedSemaphore(2)
        self.webfetch_slots = threading.BoundedSemaphore(1)
        self.models_lock = threading.Lock()
        self.models = None

    def catalog(self, *, web_desktop=False):
        if self.cloudcli is not None:
            return self.cloudcli.catalog(web_desktop=web_desktop)
        with self.models_lock:
            if self.models is None:
                self.models = native_model_catalog()
            return self.models

    def count_usage(self, message, turn_id='unbound'):
        identity = message.get('id')
        if not identity:return
        with self.lock:
            self.turn_messages.setdefault(turn_id,set()).add(identity)
            previous = self.usage.setdefault(identity, {})
            for key in ('input_tokens', 'output_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens'):
                value = message.get('usage', {}).get(key, 0)
                if isinstance(value, int) and value >= 0:previous[key] = max(previous.get(key, 0), value)

    def record_result(self,turn_id,usage):
        if not isinstance(usage,dict) or not usage:return
        with self.lock:
            self.completed_usage[turn_id]={k:v for k,v in usage.items() if k in ('input_tokens','output_tokens','cache_creation_input_tokens','cache_read_input_tokens') and isinstance(v,int) and v>=0}

    def status(self):
        self.last_lease = time.monotonic()
        with self.lock:
            usage={k:0 for k in ('input_tokens','output_tokens','cache_creation_input_tokens','cache_read_input_tokens')}
            for turn_id in self.turn_messages.keys()|self.completed_usage.keys():
                parts=[self.completed_usage[turn_id]] if turn_id in self.completed_usage else [self.usage[i] for i in self.turn_messages[turn_id]]
                for key in usage:usage[key]+=sum(v.get(key,0) for v in parts)
        return {'ok': True, 'bridge': 'vps-claude-code', 'backend': 'cloudcli' if self.cloudcli else 'claude_code',
                'instance': self.config['instance'], 'pid': os.getpid(),
                'turnsStarted': self.started, 'usageAvailable': bool(self.usage or self.completed_usage), 'usage': usage}

    def finish_conversation_request(self, conversation):
        """Finalize request accounting before this conversation accepts another request."""

    def pending_tool(self, scope, name):
        if not scope:
            return None
        return next((
            c for c in self.conversations
            if c.scope == scope and not c.handling and not c.transient
            and any(call['name'].rsplit('__', 1)[-1] == name for call in c.pending.values())
        ), None)

    def run(self, data, context_1m=False, session_header=None, stream=None, *, check_model=None, permission_mode=None):
        if self.cloudcli is not None:
            return self.cloudcli.run(self, data, context_1m, session_header, stream,
                                     check_model=check_model, permission_mode=permission_mode)
        # TODO: Delete this legacy branch. The API requires CloudCLI and returns an error if it is unavailable.
        requested_model = data.get('model') if isinstance(data, dict) else None
        data=validate_request(data)
        diagnostic(stage='cli_turn')
        if context_1m and not data['model'].endswith('[1m]'):
            data = {**data, 'model': data['model']+'[1m]'}
        scope = conversation_scope(data, session_header)
        prefix = history_signature(data['messages'][:-1], scope)
        results = {b.get('tool_use_id') for b in blocks(data['messages'][-1]['content']) if b.get('type') == 'tool_result'}
        messages = data['messages']
        suggestion = desktop_suggestion(messages)
        transient = suggestion or auxiliary_request(data, scope)
        webfetch_summary = bool(scope) and webfetch_summary_request(data)
        if suggestion:
            data = {**data, 'tools': []}
        tail = history_signature(messages[-3:-1], scope) if len(messages) == 3 else None
        request_id = hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode()).hexdigest() if scope else ''

        with self.lock:
            if results:
                candidates = [c for c in self.conversations if c.scope == scope and results == set(c.pending)]
                if len(candidates) != 1:
                    raise GatewayError('工具会话已过期，请重新开始对话。', 409)
                conversation = candidates[0]
                if conversation.handling:
                    raise GatewayError('当前对话已有请求正在运行，请等待完成。', 409)
            else:
                # WebFetch summarizes the page before returning its tool result.
                # Tie the helper to a pending WebFetch in this same client session.
                webfetch_parent = self.pending_tool(scope, 'WebFetch') if webfetch_summary else None
                if webfetch_parent:
                    webfetch_parent.last_used = time.monotonic()
                    transient = True
                if not transient and any(not c.transient and c.scope == scope and (scope or (len(messages) > 1 and c.incoming == prefix))
                                         for c in self.conversations):
                    raise GatewayError('当前对话已有请求正在运行，请等待完成。', 409)
                conversation = Conversation(self, self.webfetch_slots if webfetch_parent else self.live_slots)
                conversation.scope = scope
                conversation.transient = transient
                conversation.incoming = prefix
                if not transient:
                    previous, cached = self.history.previous(scope, prefix if len(messages) > 1 else None, tail, request_id)
                    if cached is not None:
                        return cached
                    if previous:
                        conversation.client_id, conversation.session_id, conversation.checkpoint = previous
                self.conversations.append(conversation)
            conversation.handling = True
        try:
            response = conversation.run(data)
            response['model'] = requested_model
            if not conversation.pending and conversation.session_id and not transient:
                last_exchange = [messages[-1], {'role':'assistant', 'content':response['content']}]
                self.history.save(conversation, history_signature(last_exchange, scope), request_id, response)
        finally:
            with self.lock:
                try:
                    self.finish_conversation_request(conversation)
                finally:
                    conversation.handling = False
                    if not conversation.pending:
                        self.conversations.remove(conversation)
        return response

    def close(self):
        if self.cloudcli is not None:
            self.cloudcli.close()
        for c in list(self.conversations):c.close()


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, manager):
        self.manager = manager
        super().__init__(('127.0.0.1', manager.config.get('listenPort', 0)), Handler)


class CloudCliMessagesStream:
    def __init__(self, handler, model, *, send_events=True):
        self.send_events = send_events
        self.handler = handler
        self.model = model
        self.message_id = 'msg_'+uuid.uuid4().hex
        self.started = False
        self.queued = False
        self.index = 0
        self.open_kind = None
        self.wire_lock = threading.Lock()
        self.last_output = time.monotonic()
        turn_id = getattr(handler, 'headers', {}).get(DESKTOP_TURN_HEADER, '')
        self.desktop_turn_id = turn_id if isinstance(turn_id, str) and re.fullmatch(r'[0-9a-f]{32}', turn_id) else None

    def ping_if_idle(self, finished):
        with self.wire_lock:
            if finished.is_set() or not (self.started or self.queued) or time.monotonic()-self.last_output < CLOUDCLI_SSE_PING_INTERVAL:
                return True
            try:
                self.handler.send_sse('ping', {'type': 'ping'})
                self.last_output = time.monotonic()
                return True
            except OSError:
                return False

    def queue_ping(self):
        if self.send_events and time.monotonic()-self.last_output >= 5:
            self.handler.start_sse()
            self.handler.send_sse('ping', {'type': 'ping'})
            self.queued = True
            self.last_output = time.monotonic()

    def disconnected(self):
        connection = self.handler.connection
        try:
            if hasattr(select, 'POLLRDHUP'):
                events = select.POLLRDHUP | select.POLLHUP | select.POLLERR | select.POLLNVAL
                poll = select.poll()
                poll.register(connection, events)
                return any(flags & events for _, flags in poll.poll(0))
            if not select.select([connection], [], [], 0)[0]:
                return False
            with socket.socket(fileno=os.dup(connection.fileno())) as tcp:
                return not tcp.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
        except BlockingIOError:
            return False
        except (OSError, ValueError):
            return True

    def text(self, part):
        self.write('text', part)

    def thinking(self, part):
        self.write('thinking', part)

    def write(self, kind, part):
        if not self.send_events or not part:
            return
        with self.wire_lock:
            self.write_part(kind, part)

    def start_message(self):
        if not self.started:
            self.started = True
            self.handler.start_sse()
            self.handler.send_sse('message_start', {'type': 'message_start', 'message': {
                'id': self.message_id, 'type': 'message', 'role': 'assistant', 'model': self.model,
                'content': [], 'stop_reason': None, 'stop_sequence': None,
                'usage': dict.fromkeys(CLOUDCLI_USAGE_FIELDS, 0),
            }})

    def write_part(self, kind, part):
        try:
            self.start_message()
            if self.open_kind != kind:
                self.close_block()
                block = {'type': kind, kind: ''}
                if kind == 'thinking':
                    block['signature'] = ''
                self.handler.send_sse('content_block_start', {
                    'type': 'content_block_start', 'index': self.index, 'content_block': block,
                })
                self.open_kind = kind
            self.handler.send_sse('content_block_delta', {
                'type': 'content_block_delta', 'index': self.index, 'delta': {'type': kind+'_delta', kind: part},
            })
            self.last_output = time.monotonic()
        except OSError:
            raise ConnectionAbortedError('接收 CloudCLI 流式回复时桌面客户端已断开。') from None

    def close_block(self):
        if self.open_kind is not None:
            self.handler.send_sse('content_block_stop', {'type': 'content_block_stop', 'index': self.index})
            self.index += 1
            self.open_kind = None

    def finish(self, response, plan_review=None):
        with self.wire_lock:
            if plan_review is not None:
                self.handler.send_plan_review(plan_review)
            self.close_block()
            for index, block in enumerate(response['content'][self.index:], self.index):
                for event, payload in sse_content_block(block, index):
                    self.handler.send_sse(event, payload)
            for event, payload in sse_tail(response):
                self.handler.send_sse(event, payload)


class Handler(BaseHTTPRequestHandler):
    sse_started = False
    def log_message(self, *args):pass

    @property
    def manager(self):
        return self.server.manager

    def authorized(self):
        token = self.headers.get('Authorization', '')
        token = token[7:] if token.startswith('Bearer ') else self.headers.get('x-api-key', '')
        return hmac.compare_digest(token.encode(), self.manager.config['token'].encode())

    def diagnostic_result(self, code, error_type):
        trace = REQUEST_DIAGNOSTIC.get()
        if trace is None:
            return None
        elapsed = min(900000, round((time.monotonic() - self.diagnostic_started) * 1000))
        return {**trace, 'gatewayStatus': code,
                'errorType': error_type if error_type in REJECTION_TYPES else 'api_error',
                'gatewayMs': elapsed}

    @contextmanager
    def request_diagnostic(self, backend, **state):
        requested = self.headers.get('X-SafeCode-Diagnostics') == '1'
        self.diagnostic_started = time.monotonic()
        initial = dict(id=str(uuid.uuid4()), protocol=1, backend=backend, stage='gateway_auth', **state) if requested else None
        context = REQUEST_DIAGNOSTIC.set(initial)
        try:
            yield
        finally:
            REQUEST_DIAGNOSTIC.reset(context)

    def reply(self, code, data):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code);self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        if code == 200 and isinstance(data, dict) and 'safeCodePlanReview' in data:
            self.send_header('X-SafeCode-Plan-Review', '1')
        if code >= 400 and (report := self.diagnostic_result(code, data.get('error', {}).get('type', 'api_error'))):
            self.send_header(DIAGNOSTIC_HEADER, json.dumps(report, separators=(',', ':')))
        # This handler closes the socket after a JSON reply. Tell pooled HTTP clients before they reuse it.
        if self.close_connection:
            self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)

    def start_sse(self):
        if self.sse_started:
            return
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('X-Accel-Buffering', 'no')
        self.end_headers()
        self.sse_started = True

    def send_plan_review(self, plan):
        # SSE comments pass transparently through older SDKs. The opted-in local relay
        # consumes this one before Desktop receives the native ExitPlanMode tool call.
        self.wfile.write(b': safecode-plan-v1 ' + base64.b64encode(plan.encode()) + b'\n\n')

    def send_sse(self, event, payload):
        self.wfile.write(('event: '+event+'\ndata: '+json.dumps(payload, ensure_ascii=False)+'\n\n').encode())
        self.wfile.flush()

    def message_error(self, stream, code, error_type, message, *, error_code=None):
        payload = {'type': 'error', 'error': {'type': error_type, 'message': gateway_error_text(message, code)}}
        if error_code is not None:
            payload['error']['code'] = error_code
        try:
            if stream is not None and self.sse_started:
                report = self.diagnostic_result(code, error_type)
                if report is not None:
                    payload['safeCodeDiagnostic'] = report
                self.send_sse('error', payload)
            else:
                self.reply(code, payload)
        except OSError:
            pass

    def do_GET(self):
        if not self.authorized():return self.reply(401, {'error': {'type': 'authentication_error', 'message': '请提供本机桥接的访问凭据。'}})
        if self.path == '/health':return self.reply(200, self.manager.status())
        if self.path.split('?')[0] == '/v1/models':
            try:return self.reply(200, self.manager.catalog(web_desktop=self.path.partition('?')[2] == 'catalog=web'))
            except (GatewayError, OSError, ValueError, TypeError, AttributeError):
                return self.reply(503, {'error': {'type': 'api_error', 'message': '暂时无法读取原生 Claude Code 的模型列表。'}})
        self.reply(404, {'error': {'type': 'not_found_error', 'message': '找不到请求的 CLI 桥接接口。'}})

    def execute_message(self, data, **options):
        if self.manager.cloudcli is not None and desktop_side_question(data) is None:
            response = self.manager.cloudcli.resume_active(data, **options)
            if response is not None:
                return response
            if isinstance(data, dict):
                response = self.manager.cloudcli.steer_active(self.manager, data, **options)
                if response is not None:
                    return response
        if not self.manager.capacity.acquire(blocking=False):
            raise GatewayError('桌面端同时运行的请求过多，请稍后重试。', 429)
        try:
            return self.manager.run(data, **options)
        finally:
            self.manager.capacity.release()

    def do_POST(self):
        backend = 'cloudcli' if self.manager.cloudcli is not None else 'claude_code'
        with self.request_diagnostic(backend):
            self.handle_messages()

    def desktop_stop(self, manager):
        turn_id = self.headers.get(DESKTOP_TURN_HEADER, '')
        if not re.fullmatch(r'[0-9a-f]{32}', turn_id):
            return self.message_error(None, 400, 'invalid_request_error', '桌面对话轮次标识无效。')
        backend = manager.cloudcli if manager is not None else None
        return self.reply(200, {'stopping': bool(backend and backend.stop_desktop_turn(turn_id))})

    def handle_messages(self):
        self.close_connection = True
        if not self.authorized():return self.reply(401, {'error': {'type': 'authentication_error', 'message': '请提供本机桥接的访问凭据。'}})
        if self.path == '/shutdown':
            self.reply(200, {'ok': True})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        path = self.path.partition('?')[0]
        if path == DESKTOP_STOP_PATH:
            return self.desktop_stop(self.manager)
        if path not in (MESSAGES_PATH, COUNT_TOKENS_PATH):
            return self.reply(501, {'error': {'type': 'api_error', 'message': 'VPS 的 CLI 桥接不支持该接口。'}})
        stream = None
        try:
            diagnostic(stage='request_decode')
            if self.headers.get('Transfer-Encoding'):raise GatewayError('请求缺少 Content-Length。', 400)
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= MAX_MESSAGES_REQUEST:
                raise GatewayError('消息请求为空或超过 64 MiB 限制。', 413)
            self.connection.settimeout(30)
            diagnostic(requestBytes=length)
            data = json.loads(self.rfile.read(length))
            diagnostic(stage='gateway_validation')
            if isinstance(data, dict):
                for field, name in (('messages', 'messageCount'), ('tools', 'toolCount')):
                    if isinstance(data.get(field), list):
                        diagnostic(**{name: min(1000000, len(data[field]))})
            if path == COUNT_TOKENS_PATH:
                return self.message_error(None, 404, 'not_found_error', '当前 CLI 桥接不支持 Token 计数。',
                                          error_code='token_count_unsupported')
            if isinstance(data, dict) and self.manager.cloudcli is not None:
                stream = CloudCliMessagesStream(self, data.get('model'), send_events=bool(data.get('stream')))
            response = self.execute_message(data, stream=stream, session_header=self.headers.get('x-claude-code-session-id'),
                context_1m='context-1m-2025-08-07' in {v.strip() for v in self.headers.get('anthropic-beta', '').split(',')})
            plan = response.get('_desktop_plan_review')
            if plan is not None:
                response = {k: v for k, v in response.items() if k != '_desktop_plan_review'}
            if self.headers.get('X-SafeCode-Plan-Review') != '1':
                plan = None
            if stream is not None and stream.started:
                stream.finish(response, plan)
            elif data.get('stream'):
                self.start_sse()
                if plan is not None:
                    self.send_plan_review(plan)
                for event, payload in sse_response(response):
                    self.send_sse(event, payload)
            else:
                if plan is not None:
                    response = {**response, 'safeCodePlanReview': plan}
                self.reply(200, response)
        except GatewayError as error:
            self.route_conflict = getattr(error, 'route_reason', None)
            self.message_error(stream, error.status, getattr(error, 'error_type', 'api_error'), str(error))
        except (ValueError, TypeError, KeyError, AttributeError):
            self.message_error(stream, 400, 'invalid_request_error', '消息请求格式无效。')
        except sqlite3.Error:
            self.message_error(stream, 503, 'api_error', '桌面对话历史暂不可用，请稍后重试。')
        except (OSError, BrokenPipeError):pass


def sse_response(response):
    start = {**response, 'content': [], 'stop_reason': None}
    start['usage'] = {**response['usage'], 'output_tokens': 0}
    yield 'message_start', {'type': 'message_start', 'message': start}
    for index, block in enumerate(response['content']):
        yield from sse_content_block(block, index)
    yield from sse_tail(response)


def sse_content_block(block, index):
    kind=block.get('type')
    initial=copy.deepcopy(block)
    if kind=='text':initial['text']=''
    elif kind=='thinking':initial.update(thinking='',signature='')
    elif kind in ('tool_use','server_tool_use'):initial['input']={}
    yield 'content_block_start', {'type': 'content_block_start', 'index': index, 'content_block': initial}
    if kind=='text':
        yield 'content_block_delta', {'type':'content_block_delta','index':index,'delta':{'type':'text_delta','text':block.get('text','')}}
    elif kind=='thinking':
        yield 'content_block_delta', {'type':'content_block_delta','index':index,'delta':{'type':'thinking_delta','thinking':block.get('thinking','')}}
        if block.get('signature'):
            yield 'content_block_delta', {'type':'content_block_delta','index':index,'delta':{'type':'signature_delta','signature':block['signature']}}
    elif kind in ('tool_use','server_tool_use'):
        yield 'content_block_delta', {'type':'content_block_delta','index':index,'delta':{'type':'input_json_delta','partial_json':json.dumps(block.get('input',{}),ensure_ascii=False)}}
    yield 'content_block_stop', {'type': 'content_block_stop', 'index': index}


def sse_tail(response):
    yield 'message_delta', {'type': 'message_delta', 'delta': {'stop_reason': response['stop_reason'], 'stop_sequence': response.get('stop_sequence')}, 'usage': response['usage']}
    yield 'message_stop', {'type': 'message_stop'}


def serve(directory):
    directory = Path(directory)
    config = json.loads((directory/'config.json').read_text())
    manager = Manager(directory, {**config, 'cloudcli': require_cloudcli_config()}, require_cloudcli=True)
    server = Server(manager)
    (directory/'running.json').write_text(json.dumps({'managedBy': 'safe-code-desktop-vps', 'pid': os.getpid(), 'port': server.server_port, 'instance': config['instance']}))
    def shutdown(*args):threading.Thread(target=server.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, shutdown);signal.signal(signal.SIGINT, shutdown)
    def lease():
        while True:
            time.sleep(10)
            if time.monotonic()-manager.last_lease > 90:
                shutdown();return
    threading.Thread(target=lease, daemon=True).start()
    try:server.serve_forever()
    finally:
        manager.close();server.server_close();(directory/'running.json').unlink(missing_ok=True)


def manage(directory, request):
    """控制请求只通过本机回环 HTTP，不接触模型 API 或 Claude 登录凭据。"""
    import urllib.request
    directory = Path(directory)
    marker = directory/'component.json'
    if directory.is_symlink() or (directory.exists() and any(directory.iterdir()) and not marker.is_file()):
        raise GatewayError('无法识别现有网关目录，已停止写入。')
    if marker.exists() and (marker.is_symlink() or json.loads(marker.read_text()).get('managedBy') != 'safe-code-desktop-vps'):
        raise GatewayError('无法确认网关所属账号。')
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    for name in ('config.json', 'running.json'):
        if (directory/name).is_symlink():raise GatewayError('网关状态目录不能是符号链接。')
    marker.write_text(json.dumps({'managedBy': 'safe-code-desktop-vps'}))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    running = directory/'running.json'
    configpath = directory/'config.json'
    if request['action']=='stop' and configpath.exists() and json.loads(configpath.read_text()).get('instance')!=request.get('instance'):
        return {'ready':False,'port':0,'instance':'','warning':None}
    if running.exists():
        state = json.loads(running.read_text())
        if state.get('managedBy') != 'safe-code-desktop-vps':raise GatewayError('无法识别网关状态。')
        config = json.loads(configpath.read_text())
        headers = {'Authorization': 'Bearer '+config['token']}
        try:
            with opener.open(urllib.request.Request('http://127.0.0.1:'+str(state['port'])+'/health', headers=headers), timeout=3) as response:
                health = json.load(response)
            if health.get('instance') != config['instance']:raise GatewayError('网关实例已变更，请重新连接。')
            with opener.open(urllib.request.Request('http://127.0.0.1:'+str(state['port'])+'/shutdown', data=b'', headers=headers), timeout=3):pass
            for _ in range(100):
                if not running.exists():break
                time.sleep(.1)
            if running.exists():raise GatewayError('上一个网关实例仍在停止，请稍后重试。')
        except (OSError, ValueError):
            # 从未向不确定身份的 PID 发信号；过期监听文件本身不等于可杀的进程。
            if Path('/proc/'+str(state.get('pid', -1))).exists():raise GatewayError('无法确认网关已停止，请检查服务状态。')
            running.unlink(missing_ok=True)
    if request['action'] == 'stop':
        configpath.unlink(missing_ok=True)
        return {'ready': False, 'port': 0, 'instance': '', 'warning': None}
    if request['action'] != 'start':raise GatewayError('无法识别网关操作。', 400)
    try:
        verify_cloudcli_agent(require_cloudcli_config())
    except GatewayError as error:
        return {'ready': False, 'port': 0, 'instance': '', 'warning': str(error)}
    config = {'token': request['token'], 'instance': request['instance']}
    configpath.write_text(json.dumps(config));configpath.chmod(0o600)
    subprocess.Popen([sys.executable, '-B', str(Path(__file__).resolve()), '--serve', str(directory)],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=str(directory), start_new_session=True)
    for _ in range(100):
        if running.exists():
            state = json.loads(running.read_text())
            if state.get('instance') == config['instance']:
                return {'ready': True, 'port': state['port'], 'instance': config['instance'], 'warning': None}
        time.sleep(.1)
    raise GatewayError('VPS 网关未能启动，请检查服务状态。')


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser();group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--serve');group.add_argument('--manage')
    args=parser.parse_args()
    if args.serve:serve(args.serve)
    else:print(json.dumps(manage(args.manage, json.load(sys.stdin))))
