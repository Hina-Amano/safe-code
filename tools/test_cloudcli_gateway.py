"""Run the Desktop Messages gateway against CloudCLI-compatible loopback fixtures."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
import base64
import copy
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
from itertools import product
import json
from pathlib import Path
import re
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
import uuid

ROOT = Path(__file__).resolve().parents[1]
REMOTE = ROOT / 'src/SafeCode.Core/Remote'
PUBLIC = ROOT / 'tools/desktop-api'
sys.path[:0] = [str(REMOTE), str(PUBLIC)]
import desktop_gateway as gateway
import configure_cloudcli as setup_cloudcli
import prompt_review as review_module

public_spec = importlib.util.spec_from_file_location('public_gateway_fixture', PUBLIC / 'server.py')
public_gateway = importlib.util.module_from_spec(public_spec)
public_spec.loader.exec_module(public_gateway)

API_KEY = 'cloudcli-private-fixture-key'
DESKTOP_TOKEN = 'desktop-local-fixture-token'
MODEL = 'claude-haiku-5-5'
CLIENT_ID = 'a' * 20
CLOUD_SESSION = 'app-cloudcli-fixture-session'


def shown(parts):
    """Everything a reply shows, in order: answer text and folded SafeCode activity alike."""
    return ''.join(part.get('text') or part.get('thinking') or '' for part in parts)


def conversation(prompt, **overrides):
    return {
        'model': MODEL,
        'messages': [{'role': 'user', 'content': prompt}],
        'max_tokens': 128000,
        'output_config': {'effort': 'medium'},
        **overrides,
    }


def desktop_environment(directory):
    return (
        '# Environment\nYou have been invoked in the following environment:\n'
        f'- Primary working directory: {directory}'
    )


def cloud_turn(text='Fixture reply', *, deltas=False, session_id=CLOUD_SESSION):
    frames = [{'type': 'status', 'message': 'Session started'},
              {'type': 'session-id', 'sessionId': session_id}]
    if deltas:
        frames.extend([
            {'kind': 'stream_delta', 'content': 'Fixture '},
            {'kind': 'stream_delta', 'content': 'reply'},
            {'kind': 'stream_end'},
        ])
    frames.extend([
        {'kind': 'text', 'role': 'user', 'content': 'User event, not an assistant answer'},
        {'kind': 'text', 'role': 'assistant', 'content': text},
        {'kind': 'status', 'text': 'token_budget', 'tokenBudget': {
            'inputTokens': 100, 'outputTokens': 20, 'cacheReadTokens': 17, 'cacheCreationTokens': 8,
        }},
        {'kind': 'complete', 'exitCode': 0},
        {'type': 'done'},
    ])
    return frames


class CloudAgentFixture(BaseHTTPRequestHandler):
    def send_json(self, data, status=200):
        payload = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path.startswith('/api/agent/') and hasattr(self.server, 'agent_caps'):
            if self.headers.get('x-api-key') != API_KEY:
                self.send_json({}, 403)
            elif self.path == '/api/agent/capabilities':
                self.send_json(self.server.agent_caps)
            elif self.path == '/api/agent/sessions/'+CLOUD_SESSION:
                self.send_json(self.server.agent_status)
            else:
                self.send_json({}, 404)
            return
        if (self.path.startswith('/api/projects') and getattr(self.server, 'reject_web_token', None)
                and self.headers.get('Authorization') == 'Bearer '+self.server.reject_web_token):
            return self.send_json({'error':'Invalid or expired token'},401)
        if self.path.startswith('/api/projects/') and '/sessions?' in self.path:
            self.send_json({'sessions': self.server.history_index_rows, 'sessionMeta': {'hasMore': False}})
            return
        if self.path in ('/api/projects?skipSync=1&sessionsLimit=1','/api/projects?sessionsLimit=0'):
            self.send_json(getattr(self.server, 'projects', []))
            return
        existing = getattr(self.server, 'existing_session', {'sessionId': CLOUD_SESSION})
        if self.path == f'/api/providers/sessions/{existing["sessionId"]}':
            self.send_json({'data': existing})
            return
        if self.path.split('?')[0] == f'/api/providers/sessions/{CLOUD_SESSION}/messages':
            query = parse_qs(urlsplit(self.path).query)
            limit = int(query.get('limit', ['64'])[0])
            offset = int(query.get('offset', ['0'])[0])
            history = self.server.history
            end = max(0, len(history) - offset)
            self.send_json({'data': {'messages': history[max(0, end - limit):end],
                                     'offset': offset, 'total': len(history), 'hasMore': end > limit}})
            return
        if self.path == '/api/providers/sessions/running':
            started = self.server.running_since
            running = [{'sessionId': existing['sessionId'], 'provider': 'claude', 'startedAt': started}] if started is not None else []
            self.send_json({'data': {'sessions': running}})
            return
        if self.path == '/api/providers/codex/auth/status':
            self.send_json({'data': {'provider': 'codex', 'installed': True,
                                    'authenticated': getattr(self.server, 'codex_login', False)}})
            return
        if self.path == '/api/providers/codex/models':
            self.send_json({'data': {'provider': 'codex', 'models': {'OPTIONS': self.server.codex_models}}})
            return
        if self.path != '/api/providers/claude/models':
            self.send_error(404)
            return
        self.server.model_requests.append(self.headers.get('Authorization'))
        payload = json.dumps({'data': {'models': {'OPTIONS': self.server.model_options,
                    'CUSTOM_MODELS_ONLY': self.server.custom_models_only}}}).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        server = self.server
        raw = self.rfile.read(int(self.headers['Content-Length']))
        if self.path == '/api/assets/files':
            content_type = self.headers['Content-Type']
            form = BytesParser(policy=policy.default).parsebytes(f'Content-Type: {content_type}\r\n\r\n'.encode()+raw)
            uploads = [(part.get_filename(), part.get_content_type(), part.get_payload(decode=True))
                       for part in form.iter_parts()]
            server.uploads.extend(uploads)
            self.send_json({'attachments': [{'name': name, 'mimeType': mime, 'size': len(data),
                                             'path': f'/example/assets/{index}-{name}'}
                                            for index, (name, mime, data) in enumerate(uploads)]})
            return
        data = json.loads(raw)
        if self.path == '/api/agent' and not data:
            allowed = self.headers.get('x-api-key') == getattr(server,'valid_agent_key',API_KEY)
            self.send_json({'error': 'Either githubUrl or projectPath is required' if allowed else 'Invalid API key'},
                           400 if allowed else 401)
            return
        if self.path == '/api/projects/create-project':
            server.registered_projects.append(data['path'])
            if getattr(server, 'register_projects', False):
                server.projects.append({'projectId': str(uuid.uuid4()), 'displayName': Path(data['path']).name,
                                        'fullPath': data['path']})
            self.send_json({'success': True})
            return
        if self.path == '/api/providers/sessions':
            server.created_sessions.append(data)
            identifiers = getattr(server, 'project_session_ids', None)
            self.send_json({'data': {'sessionId': next(identifiers) if identifiers else CLOUD_SESSION}}, 201)
            return
        if self.path == '/api/auth/login':
            server.logins.append(data)
            payload = b'{"token":"fixture.web.token"}'
            self.send_response(200)
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        server.requests.append((self.path, self.headers.get('x-api-key'), data))
        if server.track_history:
            server.history.append(cloud_user(data['message']))
            server.history.extend(getattr(server, 'turn_history_tail', ()))
        if server.track_running:
            server.running_since = int(time.time()*1000)
        status, payload = server.reply
        if getattr(server,'missing_session',None) == data.get('sessionId') and 'sessionId' in data:
            status, payload = 404, {'error':f'Session "{data["sessionId"]}" was not found'}
        if isinstance(payload, list):
            frames = [('data: ' + json.dumps(event) + '\n\n').encode() for event in payload]
            content_type = 'text/event-stream'
        else:
            frames = [json.dumps(payload).encode()]
            content_type = 'application/json'
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(sum(map(len, frames))))
        self.end_headers()
        for index, frame in enumerate(frames):
            try:
                self.wfile.write(frame)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                return
            if getattr(server, 'pause_after_frame', None) == index:
                server.release_stream.wait(5)

    def log_message(self, *_):
        pass

    def do_DELETE(self):
        self.server.deleted_sessions.append(self.path)
        self.send_json({'success': True})


class ChatSocketFixture:
    def __init__(self, send, events=()):
        self.on_send = send
        self.events = iter(events)

    def send(self, raw):
        self.on_send(json.loads(raw))

    def recv(self):
        event = next(self.events, None)
        return json.dumps(event) if event is not None else ''

    def recv_data(self, *, control_frame):
        from websocket import ABNF
        text = self.recv()
        return (ABNF.OPCODE_TEXT, text.encode()) if text else (ABNF.OPCODE_CLOSE, b'')

    def close(self):
        pass

    def settimeout(self, _):
        pass


class CloudCLIStreamTests(unittest.TestCase):
    def test_answer_translation_keeps_the_chinese_name_and_translates_the_surrounding_prose(self):
        reviewer = object.__new__(review_module.PromptReviewer)
        source = 'For 鲸鲸, check `/tickets/` and confirm.'
        translated = '请 [[SC_LITERAL_0]] 检查 [[SC_LITERAL_1]] 并确认。'
        with patch.object(reviewer, 'deepseek_response', return_value=json.dumps({'chinese':translated})) as provider:
            self.assertEqual(reviewer.translate_answer('fixture', source), '请 鲸鲸 检查 `/tickets/` 并确认。')
            self.assertEqual(provider.call_args.args[1], 'For [[SC_LITERAL_0]], check [[SC_LITERAL_1]] and confirm.')

    def test_long_answer_keeps_valid_lines_when_other_translations_fail(self):
        reviewer = object.__new__(review_module.PromptReviewer)
        source = ('# What it does:\r\n'
                  '- For 鲸鲸, check `/tickets/`.\r\n'
                  '- Leave /ticket/status here.\r\n'
                  '  Keep this continuation.  \r\n\r\n'
                  '```sh\r\nprintf "not prose"\r\n```\r\n'
                  + ''.join(f'- Case {i} with `item{i}`.\r\n' for i in range(8)))
        batches = []
        concurrent = threading.Barrier(3, timeout=5)

        def provider(_key, payload, policy, **options):
            batch = json.loads(payload)
            batches.append(batch)
            self.assertEqual(policy, review_module.ANSWER_LINES_TRANSLATION_POLICY)
            self.assertEqual(options, {'translate':True, 'timeout':30})
            self.assertNotIn('printf', payload)
            self.assertNotIn('/ticket/status', payload)
            concurrent.wait()
            if '0' not in batch:
                raise TimeoutError
            lines = {}
            for index, line in batch.items():
                tokens = re.findall(r'\[\[SC_LITERAL_\d+\]\]', line)
                if 'What it does' in line:
                    lines[index] = '功能'
                elif 'For ' in line:
                    name, path = tokens
                    lines[index] = f'请 {name} 检查 {path}。'
                elif 'Leave' in line:
                    lines[index] = '错误译文丢了路径。'
                elif 'continuation' in line:
                    lines[index] = '保留这段续行。'
            return json.dumps({'lines':lines})

        with (patch.object(reviewer, 'deepseek_response', side_effect=provider),
              self.assertLogs(review_module.__name__, 'WARNING') as logged):
            translated = reviewer.translate_answer('fixture', source)
        self.assertEqual(sorted(map(len, batches)), [4, 4, 4])
        self.assertEqual(len(set().union(*batches)), 12)
        self.assertIn('reason=invalid_translation', logged.output[0])
        self.assertIn('reason=timeout', logged.output[1])
        expected = (source.replace('# What it does:', '# 功能')
                          .replace('- For 鲸鲸, check `/tickets/`.', '- 请 鲸鲸 检查 `/tickets/`。')
                          .replace('Keep this continuation.', '保留这段续行。'))
        self.assertEqual(translated, expected)

    def test_short_mixed_markdown_keeps_the_original_line_when_literal_validation_fails(self):
        reviewer = object.__new__(review_module.PromptReviewer)
        source = ('**Test results:**\r\n'
                  '- **托盘:** The restart keeps the active view.\r\n'
                  '- Open `/tmp/example` to see the report.  ')
        def provider(_key, payload, policy, **options):
            self.assertEqual(policy, review_module.ANSWER_LINES_TRANSLATION_POLICY)
            batch = json.loads(payload)
            self.assertEqual(set(batch), {'0','1','2'})
            self.assertEqual(options['timeout'],30)
            name, = review_module.ANSWER_PLACEHOLDER.findall(batch['1'])
            self.assertTrue(batch['1'].startswith('**'))
            return json.dumps({'0':'**测试结果：**', '1':f'**{name}**：重启后继续显示原有视图。\n',
                               '2':'打开报告。'})

        with (patch.object(reviewer,'deepseek_response',side_effect=provider) as deepseek,
              self.assertLogs(review_module.__name__, 'WARNING') as logged):
            self.assertEqual(reviewer.translate_answer('fixture',source),
                             '**测试结果：**\r\n'
                             '- **托盘**：重启后继续显示原有视图。\r\n'
                             '- Open `/tmp/example` to see the report.  ')
        deepseek.assert_called_once()
        self.assertIn('reason=invalid_translation original_rows=1', logged.output[0])

    def test_single_paragraph_uses_the_thirty_second_timeout_without_retrying(self):
        reviewer = object.__new__(review_module.PromptReviewer)
        source = 'Read `README.md` before updating.'

        with (patch.object(reviewer,'deepseek_response',side_effect=TimeoutError) as deepseek,
              self.assertLogs(review_module.__name__, 'WARNING') as logged):
            self.assertEqual(reviewer.translate_answer('fixture',source),source)
        deepseek.assert_called_once_with('fixture', 'Read [[SC_LITERAL_0]] before updating.',
                                        review_module.ANSWER_TRANSLATION_POLICY, translate=True, timeout=30)
        self.assertIn('reason=timeout original_rows=1', logged.output[0])

    def test_question_translation_batches_visible_fields_and_preserves_literals(self):
        with tempfile.TemporaryDirectory() as folder:
            reviewer = review_module.PromptReviewer(Path(folder), None)
            self.assertIsNone(reviewer.question_translator())
            reviewer.settings.update(answer_translation=True, deepseek_key='fixture-test-key')
            translate = reviewer.question_translator()
            fields = [
                ('question', 'Which environment should we use?'),
                ('header', 'Environment'),
                ('label', 'Stage and confirm'),
                ('description', 'Open /tickets/ and run `npm test`.'),
                ('label', '已准备好'),
                ('label', 'HTTPS'),
            ]
            translated = {'0':'要用哪个环境？', '1':'环境', '2':'先试运行再确认',
                          '3':'打开 [[SC_LITERAL_0]] 并运行 [[SC_LITERAL_1]]。', '5':'HTTPS'}
            with patch.object(reviewer, 'deepseek_response', return_value=json.dumps({'fields':translated})) as provider:
                self.assertEqual(translate(fields), ['要用哪个环境？', '环境', '先试运行再确认',
                                                     '打开 /tickets/ 并运行 `npm test`。', '已准备好', 'HTTPS'])
                provider.assert_called_once()
                _, prompt, policy = provider.call_args.args
                sent = json.loads(prompt)
                self.assertEqual(set(sent), set(translated))
                self.assertEqual(sent['3']['text'], 'Open [[SC_LITERAL_0]] and run [[SC_LITERAL_1]].')
                self.assertEqual(policy, review_module.QUESTION_TRANSLATION_POLICY)
                self.assertEqual(provider.call_args.kwargs, {'translate':True, 'timeout':6})

                provider.return_value = json.dumps({'fields':{**translated, '3':'已省略路径和命令。'}})
                self.assertIsNone(translate(fields))
                provider.return_value = json.dumps({'fields':{'0':translated['0']}})
                self.assertIsNone(translate(fields))
                provider.side_effect = TimeoutError
                self.assertIsNone(translate(fields))
                provider.reset_mock()
                self.assertIsNone(translate([('question', '要用哪个环境？')]))
                provider.assert_not_called()

    def test_question_card_falls_back_when_translated_choices_are_ambiguous_or_invalid(self):
        event = {'sessionId':CLOUD_SESSION, 'requestId':'fixture-card', 'toolName':'AskUserQuestion',
                 'input':{'questions':[{'question':'Which color?', 'header':'Color', 'multiSelect':True,
                                        'options':[{'label':'Blue', 'description':'Ocean blue'},
                                                   {'label':'Green', 'description':'Leaf green'}]}]}}
        for values in (['选颜色？','颜色','蓝','海蓝','蓝','叶绿'],
                       ['选颜色？','颜色','蓝, 绿','海蓝','绿','叶绿'],
                       ['选颜色？','颜色','蓝','海蓝\ud800','绿','叶绿']):
            with self.subTest(values=values):
                approval = gateway.CloudCliApproval.read(event, CLOUD_SESSION, {'AskUserQuestion'}, None)
                original = approval.block
                approval.localize_questions(lambda _: values)
                self.assertIs(approval.block, original)
                self.assertIsNone(approval.source_questions)

    def test_answer_translation_collects_native_text_without_changing_permission_notices(self):
        from unittest.mock import Mock

        translator = Mock(return_value='已准备继续。')
        stream = Mock()
        progress = gateway.CloudCliProgress(stream, None, translate_answer=translator)
        progress.feed({'kind': 'stream_delta', 'content': 'Ready '})
        progress.feed({'kind': 'stream_delta', 'content': 'to continue.'})
        stream.text.assert_not_called()
        progress.feed({'kind': 'text', 'role': 'assistant', 'content': 'Ready to continue.'})
        progress.show_tool_approval(Mock(tool_name='Bash', original={'command': 'printf hello'}))
        content, = progress.finish()
        translator.assert_called_once_with('Ready to continue.')
        self.assertEqual(content['text'].count('已准备继续。'), 1)
        self.assertIn('CloudCLI 等待授权 `Bash`', content['text'])
        self.assertIn('printf hello', content['text'])

    def test_answer_translation_streams_complete_paragraphs_before_the_full_text_event(self):
        from unittest.mock import Mock, call

        stream = Mock()
        translator = Mock(side_effect=['第一段。', '第二段。'])
        progress = gateway.CloudCliProgress(stream, None, translate_answer=translator)
        progress.feed({'kind': 'stream_delta', 'content': 'First paragraph.\r\n'})
        stream.text.assert_not_called()
        progress.feed({'kind': 'stream_delta', 'content': '\r\nSecond paragraph.'})
        stream.text.assert_called_once_with('第一段。\r\n\r\n')
        progress.feed({'kind': 'text', 'role': 'assistant',
                       'content': 'First paragraph.\r\n\r\nSecond paragraph.'})
        content, = progress.finish()
        self.assertEqual(translator.call_args_list, [call('First paragraph.'), call('Second paragraph.')])
        self.assertEqual(content['text'], '第一段。\r\n\r\n第二段。')

    def test_streamed_answer_keeps_fenced_code_together_across_blank_lines(self):
        from unittest.mock import Mock, call

        stream = Mock()
        translator = Mock(side_effect=lambda text: text)
        progress = gateway.CloudCliProgress(stream, None, translate_answer=translator)
        opening = '```python\nfirst()\n\n'
        ending = 'last()\n```'
        progress.feed({'kind': 'stream_delta', 'content': 'Here is the sample.\n\n'+opening})
        stream.text.assert_called_once_with('Here is the sample.\n\n')
        progress.feed({'kind': 'stream_delta', 'content': ending+'\n\n'})
        stream.text.assert_called_with(opening+ending+'\n\n')
        self.assertEqual(translator.call_args_list, [call('Here is the sample.'), call(opening+ending)])

    def test_routine_notices_fold_as_thinking_while_alerts_and_actions_stay_in_the_answer(self):
        from unittest.mock import Mock

        stream = Mock()
        progress = gateway.CloudCliProgress(stream, None)
        progress.milestone('已接收任务')
        progress.milestone('已接收任务')
        progress.notice('正在运行 `Bash`', 'line one\nline two')
        progress.notice('CloudCLI 的后台阶段返回了错误', 'boom', alert=True)
        progress.show_tool_approval(Mock(tool_name='Bash', original={'command': 'printf hello'}))
        progress.feed({'kind': 'text', 'role': 'assistant', 'content': 'Done.'})
        parts = progress.finish()
        thinking = ''.join(part['thinking'] for part in parts if part['type'] == 'thinking')
        text = ''.join(part['text'] for part in parts if part['type'] == 'text')
        self.assertNotIn('已接收任务', thinking)
        self.assertEqual(text.count('> **SafeCode** · 已接收任务'), 1)
        self.assertIn('[SafeCode] 正在运行 `Bash`\n  line one\n  line two', thinking)
        self.assertNotIn('boom', thinking)
        self.assertIn('> **SafeCode** · CloudCLI 的后台阶段返回了错误\n>\n>     boom', text)
        self.assertIn('CloudCLI 等待授权 `Bash`', text)
        self.assertIn('Done.', text)
        stream.text.assert_any_call('\n\n> **SafeCode** · 已接收任务\n\n')

    def test_streamed_results_surface_only_one_milestone_per_kind(self):
        from unittest.mock import Mock

        progress = gateway.CloudCliProgress(Mock(), None)
        tools = ('Read', 'Bash', 'Bash', 'Edit', 'Write')
        for number, tool in enumerate(tools):
            event = {'toolId': str(number), 'toolName': tool}
            progress.feed({'kind': 'tool_use', **event})
            progress.feed({'kind': 'tool_result', 'toolId': str(number), 'content': f'Private result {number}'})
        for task in ('first', 'second'):
            progress.feed({'kind': 'task_notification', 'status': 'completed', 'taskId': task,
                           'summary': 'Private task summary'})
        parts = progress.take_content()
        answer = ''.join(block['text'] for block in parts if block['type'] == 'text')
        self.assertEqual([line for line in answer.splitlines() if line], [
            '> **SafeCode** · 命令已返回结果',
            '> **SafeCode** · 文件修改操作已返回',
            '> **SafeCode** · 后台任务已完成',
        ])
        thoughts = ''.join(block['thinking'] for block in parts if block['type'] == 'thinking')
        self.assertIn('Private result 0', thoughts)
        self.assertIn('Private task summary', thoughts)

    def test_footer_is_visible_after_the_answer_in_streaming_and_buffered_replies(self):
        from unittest.mock import Mock

        for stream in (Mock(), None):
            with self.subTest(streaming=stream is not None):
                progress = gateway.CloudCliProgress(stream, None)
                progress.account_footer = Mock(return_value=(
                    'Key 余额 $98.8871', '账户额度 · 5 h 98% · 7 d 100%'))
                progress.notice('正在执行工具操作')
                progress.feed({'kind':'tool_use','toolName':'Read','toolId':'fixture'})
                progress.feed({'kind':'tool_result','toolId':'fixture','isError':True,'content':'示例失败'})
                progress.feed({'kind':'status','text':'token_budget','tokenBudget':{'used':125,'total':1000}})
                progress.feed({'kind':'text','role':'assistant','content':'测试回答。'})
                progress.account_footer.assert_not_called()
                usage = {'input_tokens': 100}
                parts = progress.finish(usage)
                progress.account_footer.assert_called_once_with(None, usage, None)
                footers = ('\n\n> **SafeCode** · Key 余额 $98.8871\n\n'
                           '> **SafeCode** · 账户额度 · 5 h 98% · 7 d 100%\n\n')
                self.assertEqual(parts[-1]['type'], 'text')
                self.assertTrue(parts[-1]['text'].endswith('测试回答。'+footers))
                self.assertIn('`Read` 失败', parts[-1]['text'])
                self.assertNotIn('工具调用', shown(parts))
                self.assertNotIn('上下文用量', shown(parts))
                self.assertTrue(all('Key 余额' not in item.get('thinking', '') for item in parts))
                if stream is not None:
                    stream.text.assert_called_with(footers)

    def test_open_sse_sends_idle_ping_without_starting_or_finishing_a_message(self):
        from unittest.mock import Mock
        handler = Mock()
        finished = threading.Event()
        with patch.object(gateway.time, 'monotonic', return_value=100) as clock:
            stream = gateway.CloudCliMessagesStream(handler, MODEL)
            clock.return_value = 120
            stream.ping_if_idle(finished)
            handler.send_sse.assert_not_called()
            stream.text('Opening text.')
            clock.return_value = 134
            stream.ping_if_idle(finished)
            self.assertEqual(handler.send_sse.call_args.args[0], 'content_block_delta')
            clock.return_value = 135
            stream.ping_if_idle(finished)
            handler.send_sse.assert_called_with('ping', {'type': 'ping'})
            finished.set()
            handler.send_sse.reset_mock()
            clock.return_value = 160
            stream.ping_if_idle(finished)
            handler.send_sse.assert_not_called()

    def test_silent_active_session_can_pass_idle_and_turn_limits(self):
        frames = [(0, {'type': 'session-id', 'sessionId': CLOUD_SESSION}),
                  (1, {'kind': 'tool_use', 'toolId': 'one', 'toolName': 'Read', 'toolInput': {}}),
                  (1900, {'kind': 'tool_result', 'toolId': 'one', 'content': 'First result'}),
                  (4000, {'kind': 'text', 'role': 'assistant', 'content': 'Finished.'}),
                  (4001, {'kind': 'complete', 'exitCode': 0}), (4002, {'type': 'done'})]
        with self.assertRaises(StopIteration) as completed:
            self.consume(frames)
        self.assertEqual(completed.exception.value[0], CLOUD_SESSION)
        self.assertTrue(any('Finished.' in part.get('text', '') for part in completed.exception.value[1]))

    def test_unacknowledged_dispatch_still_has_a_startup_timeout(self):
        frames = [(60, None), (119, {'type': 'status', 'message': 'keepalive'}), (121, None)]
        with self.assertRaisesRegex(gateway.CloudCliError, '等待 CloudCLI 确认会话超时') as failed:
            self.consume(frames)
        self.assertEqual(failed.exception.status, 504)

    def test_decision_ack_deadline_ignores_pings_and_unrelated_confirmations(self):
        from websocket import ABNF
        now = 0

        class Socket(ChatSocketFixture):
            def recv_data(self, *, control_frame):
                nonlocal now
                now += 30
                if now == 30:
                    return ABNF.OPCODE_TEXT, json.dumps({
                        'kind': 'permission_resolved', 'requestId': 'other', 'sessionId': CLOUD_SESSION,
                    }).encode()
                if now > 120:
                    raise AssertionError('Heartbeats kept the unconfirmed answer alive')
                return ABNF.OPCODE_PING, b''

        progress = gateway.CloudCliProgress(None, None)
        progress.session = CLOUD_SESSION
        progress.awaiting_decision = 'pending'
        progress.decision_deadline = 120
        source = gateway.CloudCliSocketEvents(Socket(None), CLOUD_SESSION, progress=progress)
        source.started = True
        with patch.object(gateway.time, 'monotonic', side_effect=lambda: now), self.assertRaises(
                gateway.CloudCliError) as failed:
            next(gateway.cloudcli_events(source, progress))
        self.assertEqual((failed.exception.status, failed.exception.route_reason), (409, 'question_ack_timeout'))
        self.assertEqual(now, 120)

    def test_confirmed_answer_allows_long_work_and_web_form_can_wait_for_user(self):
        for sent in (True, False):
            now = 0
            progress = gateway.CloudCliProgress(None, None)

            class Source:
                def readline(self, _limit):
                    nonlocal now
                    if now == 1:
                        progress.awaiting_decision = 'pending'
                        progress.decision_deadline = 121 if sent else None
                    now, event = next(frames)
                    return b'data: ' + json.dumps(event).encode()

            frames = iter([(1, {'type': 'session-id', 'sessionId': CLOUD_SESSION}),
                           (2, {'kind': 'text', 'role': 'assistant', 'content': 'Ready.'}),
                           (3 if sent else 3600, {'kind': 'permission_resolved', 'requestId': 'pending'}),
                           (10800, {'kind': 'complete', 'exitCode': 0}), (10801, {'type': 'done'})])
            with self.subTest(sent=sent), patch.object(gateway.time, 'monotonic', side_effect=lambda: now), self.assertRaises(
                    StopIteration) as done:
                next(gateway.cloudcli_events(Source(), progress))
            self.assertEqual(done.exception.value[0], CLOUD_SESSION)
            self.assertIsNone(progress.decision_deadline)

    def test_unretained_events_do_not_exhaust_the_reply_budget(self):
        frames = [(0, {'type': 'session-id', 'sessionId': CLOUD_SESSION})]
        frames.extend((1, None) for _ in range(50001))
        frames.extend([
            (2000, {'kind': 'tool_result', 'toolId': 'large', 'content': 'x' * 4096}),
            (2500, {'kind': 'text', 'role': 'assistant', 'content': 'ok'}),
            (2501, {'kind': 'complete', 'exitCode': 0}), (2502, {'type': 'done'}),
        ])
        with patch.object(gateway, 'MAX_CLOUDCLI_REPLY', 1024), self.assertRaises(StopIteration):
            self.consume(frames)
        with patch.object(gateway, 'MAX_CLOUDCLI_REPLY', 1), self.assertRaisesRegex(
                gateway.CloudCliError, '回复超过网关允许的大小'):
            gateway.CloudCliProgress(None, None).write('ok')

    def test_websocket_heartbeats_do_not_confirm_a_new_session(self):
        from websocket import ABNF
        clock = 0

        class Socket(ChatSocketFixture):
            def recv_data(self, *, control_frame):
                nonlocal clock
                self.assert_control_frames = control_frame
                clock += 30
                return ABNF.OPCODE_PING, b''

        socket = Socket(None)
        response = gateway.CloudCliSocketEvents(socket, CLOUD_SESSION)
        progress = gateway.CloudCliProgress(None, None)
        with patch.object(gateway.time, 'monotonic', side_effect=lambda: clock):
            with self.assertRaises(gateway.CloudCliError) as failed:
                next(gateway.cloudcli_events(response, progress))
        self.assertEqual(failed.exception.status, 504)
        self.assertIn('等待 CloudCLI 确认会话超时', str(failed.exception))
        self.assertTrue(socket.assert_control_frames)
        self.assertEqual(clock, 120)

    def test_websocket_active_session_and_review_have_separate_lifetimes(self):
        clock = 0

        class Socket(ChatSocketFixture):
            def settimeout(self, timeout):
                self.timeout = timeout

            def recv_data(self, *, control_frame):
                nonlocal clock
                if not self.timeout:
                    clock += 2000
                return super().recv_data(control_frame=control_frame)

        frames = [
            {'kind': 'text', 'role': 'assistant', 'content': 'hello', 'sessionId': CLOUD_SESSION},
            {'kind': 'complete', 'exitCode': 0, 'sessionId': CLOUD_SESSION},
        ]
        with patch.object(gateway.time, 'monotonic', side_effect=lambda: clock):
            stream = gateway.CloudCliSocketEvents(Socket(None, frames), CLOUD_SESSION)
            with self.assertRaises(StopIteration) as completed:
                next(gateway.cloudcli_events(stream, gateway.CloudCliProgress(None, None)))
            self.assertEqual(completed.exception.value[0], CLOUD_SESSION)
            self.assertGreater(clock, 1800)
            review = gateway.CloudCliSocketEvents(Socket(None, frames), CLOUD_SESSION, clock - 1)
            with self.assertRaisesRegex(gateway.CloudCliError, '纯文本请求超时'):
                next(gateway.cloudcli_events(review, gateway.CloudCliProgress(None, None)))

    def test_websocket_waits_for_confirmed_native_queue_before_first_provider_event(self):
        from websocket import WebSocketTimeoutException
        frames = [
            {'kind': 'text', 'role': 'assistant', 'content': 'Sonnet reply', 'sessionId': CLOUD_SESSION},
            {'kind': 'complete', 'exitCode': 0, 'sessionId': CLOUD_SESSION},
        ]

        class QueuedSocket(ChatSocketFixture):
            def settimeout(self, timeout):
                self.timeout = timeout

            def recv_data(self, *, control_frame):
                nonlocal clock
                if self.timeout is not None:
                    clock += self.timeout
                    raise WebSocketTimeoutException()
                clock = 20 * 60
                return super().recv_data(control_frame=control_frame)

        for active_at, expected_checks in ((1, [1]), (20, [1, 11, 21])):
            with self.subTest(active_at=active_at):
                clock = 0
                checks = []

                def startup_active():
                    checks.append(clock)
                    return clock >= active_at

                source = gateway.CloudCliSocketEvents(QueuedSocket(None, frames), CLOUD_SESSION)
                source.startup_active = startup_active
                with patch.object(gateway.time, 'monotonic', side_effect=lambda: clock):
                    with self.assertRaises(StopIteration) as completed:
                        next(gateway.cloudcli_events(source, gateway.CloudCliProgress(None, None)))
                self.assertEqual(checks, expected_checks)
                self.assertEqual(completed.exception.value[0], CLOUD_SESSION)
                self.assertEqual(completed.exception.value[1][0]['text'], 'Sonnet reply')
                self.assertEqual(clock, 1200)

    def test_websocket_keeps_original_stream_open_for_background_completion(self):
        from websocket import WebSocketTimeoutException

        class Socket(ChatSocketFixture):
            def recv_data(self, *, control_frame):
                if self.events is None:
                    raise WebSocketTimeoutException()
                opcode, data = super().recv_data(control_frame=control_frame)
                if not data:
                    self.events = None
                    raise WebSocketTimeoutException()
                return opcode, data

        scope = CLOUD_SESSION
        events = [
            {'sessionId':scope,'kind':'text','role':'assistant','content':'I will report back.'},
            {'sessionId':scope,'kind':'complete','exitCode':0},
            {'sessionId':scope,'kind':'task_status','taskId':'a','event':'notification','status':'completed'},
            {'sessionId':scope,'kind':'text','role':'assistant','content':'The background work finished.'},
        ]
        states = iter([True, False, False])
        progress = gateway.CloudCliProgress(unittest.mock.Mock(), None, model=MODEL)
        socket = gateway.CloudCliSocketEvents(Socket(None,events), scope,
                                               background_state=lambda:next(states),progress=progress)
        socket.background_history = lambda _: [
            {'id':'live','text':'The background work finished.'},
            {'id':'recovered','text':'Recovered after the web socket changed.'}]
        with patch.object(socket,'BACKGROUND_QUIET_SECONDS',0), self.assertRaises(StopIteration) as result:
            next(gateway.cloudcli_events(socket,progress))
        self.assertEqual(result.exception.value[0], scope)
        text = shown(result.exception.value[1])
        self.assertLess(text.index('I will report back.'),text.index('后台任务仍在运行'))
        self.assertLess(text.index('The background work finished.'),text.index('后台任务已结束'))
        self.assertEqual(text.count('The background work finished.'),1)
        self.assertLess(text.index('Recovered after the web socket changed.'),text.index('后台任务已结束'))
        self.assertEqual(progress.tasks,{'a':'completed'})
        self.assertIsNone(progress.followup_cutoff)

    def test_background_history_restores_missing_text_before_the_task_finishes(self):
        from websocket import ABNF, WebSocketTimeoutException

        clock = 0
        frames = iter([
            (0, {'kind': 'text', 'role': 'assistant', 'content': 'The task has started.'}),
            (0, {'kind': 'complete', 'exitCode': 0}),
            (1, {'kind': 'text', 'role': 'assistant', 'content': 'Progress from the live stream.'}),
            (20, {'kind': 'stream_delta', 'content': 'Progress from '}),
            (20, {'kind': 'stream_delta', 'content': 'saved history.'}),
            (20, {'kind': 'text', 'role': 'assistant', 'content': 'Progress from saved history.'}),
            (21, {'kind': 'text', 'role': 'assistant', 'content': 'A later live message.'}),
        ])

        class Socket:
            next_frame = next(frames, None)

            def settimeout(self, timeout):
                self.timeout = timeout

            def recv_data(self, *, control_frame):
                nonlocal clock
                deadline = clock + self.timeout if self.timeout is not None else float('inf')
                if self.next_frame is None or self.next_frame[0] > deadline:
                    clock = deadline
                    raise WebSocketTimeoutException()
                clock, frame = self.next_frame
                self.next_frame = next(frames, None)
                return ABNF.OPCODE_TEXT, json.dumps({**frame, 'sessionId': CLOUD_SESSION}).encode()

        stream = unittest.mock.Mock()
        emitted = []
        stream.text.side_effect = lambda text: emitted.append((clock, text))
        progress = gateway.CloudCliProgress(stream, None, model=MODEL)
        events = gateway.CloudCliSocketEvents(Socket(), CLOUD_SESSION, progress=progress,
                                              background_state=lambda:clock < 35)
        history = [
            {'id': 'live', 'text': 'Progress from the live stream.'},
            {'id': 'missed', 'text': 'Progress from saved history.'},
        ]
        events.background_history = lambda _: history
        with patch.object(gateway.time, 'monotonic', side_effect=lambda:clock), self.assertRaises(StopIteration) as result:
            next(gateway.cloudcli_events(events, progress))
        text = shown(result.exception.value[1])
        self.assertEqual(text.count('Progress from the live stream.'), 1)
        self.assertEqual(text.count('Progress from saved history.'), 1)
        self.assertTrue(any(t < 20 and 'Progress from saved history.' in part for t, part in emitted))
        self.assertLess(text.index('Progress from saved history.'), text.index('A later live message.'))
        self.assertIn('后台任务已结束', text)
        self.assertGreaterEqual(clock, 35)

    def test_stopped_monitor_waits_for_its_replacement_and_streams_a_reply_after_two_hours(self):
        from websocket import WebSocketTimeoutException

        clock = 0
        ready = [
            {'kind': 'task_notification', 'taskId': 'old-monitor', 'status': 'stopped'},
            {'kind': 'text', 'role': 'user', 'content': '<task-notification>Sample finished</task-notification>'},
            {'kind': 'complete', 'exitCode': 0},
            {'kind': 'text', 'role': 'user', 'content': '(no content)'},
        ]
        later = [
            {'kind': 'task_started', 'taskId': 'new-monitor'},
            {'kind': 'task_status', 'taskId': 'new-monitor', 'status': 'completed'},
            {'kind': 'text', 'role': 'assistant', 'content': 'The results are ready.'},
            {'kind': 'text', 'role': 'user', 'content': 'New request in the browser.'},
            {'kind': 'text', 'role': 'assistant', 'content': 'Response to the new request.'},
        ]

        class Socket(ChatSocketFixture):
            def recv_data(self, *, control_frame):
                nonlocal clock
                opcode, data = super().recv_data(control_frame=control_frame)
                if data:
                    return opcode, data
                if clock >= 2 * 60 * 60 and later:
                    self.events = iter([{**event, 'sessionId': CLOUD_SESSION} for event in later])
                    later.clear()
                    return super().recv_data(control_frame=control_frame)
                clock += 3
                raise WebSocketTimeoutException()

        source = Socket(None, [{**event, 'sessionId': CLOUD_SESSION} for event in ready])
        stream = unittest.mock.Mock()
        progress = gateway.CloudCliProgress(stream, None, model=MODEL)
        events = gateway.CloudCliSocketEvents(source, CLOUD_SESSION,
                                               background_state=lambda: 0 < clock < 2 * 60 * 60,
                                               progress=progress)
        with patch.object(gateway.time, 'monotonic', side_effect=lambda: clock), self.assertRaises(StopIteration) as result:
            next(gateway.cloudcli_events(events, progress))
        session, content, _ = result.exception.value
        self.assertEqual(session, CLOUD_SESSION)
        self.assertEqual(progress.tasks, {'old-monitor': 'stopped', 'new-monitor': 'completed'})
        text = shown(content)
        self.assertEqual(text.count(gateway.BACKGROUND_RUNNING_NOTICE), 1)
        self.assertEqual(text.count('The results are ready.'), 1)
        self.assertLess(text.index(gateway.BACKGROUND_RUNNING_NOTICE), text.index('The results are ready.'))
        self.assertNotIn('未返回额外的助手文字', text)
        self.assertNotIn('Response to the new request.', text)
        self.assertGreaterEqual(clock, 2 * 60 * 60)

    def test_background_completion_gap_keeps_the_automatic_followup_in_the_same_stream(self):
        from websocket import WebSocketTimeoutException

        class Socket(ChatSocketFixture):
            def recv_data(self, *, control_frame):
                opcode, data = super().recv_data(control_frame=control_frame)
                if not data:
                    raise WebSocketTimeoutException()
                return opcode, data

        events = [
            {'kind': 'task_status', 'taskId': 'first', 'event': 'started'},
            {'kind': 'text', 'role': 'assistant', 'content': 'I will report back.'},
            {'kind': 'task_status', 'taskId': 'first', 'event': 'notification', 'status': 'completed'},
            {'kind': 'complete', 'exitCode': 0},
            {'kind': 'text', 'role': 'user', 'content': '<task-notification>First task ended</task-notification>'},
            {'kind': 'task_status', 'taskId': 'second', 'event': 'started', 'description': 'Wait for sampling'},
            {'kind': 'task_status', 'taskId': 'second', 'event': 'updated', 'description': 'Still waiting'},
            {'kind': 'text', 'role': 'assistant', 'content': 'Sampling is underway.'},
            {'kind': 'task_status', 'taskId': 'second', 'event': 'notification', 'status': 'completed'},
            {'kind': 'task_status', 'taskId': 'second', 'event': 'progress'},
            {'kind': 'text', 'role': 'assistant', 'content': 'Sampling finished.'},
        ]
        frames = [{**event, 'sessionId': CLOUD_SESSION} for event in events]
        for snapshot in (False, None):
            with self.subTest(snapshot=snapshot):
                progress = gateway.CloudCliProgress(None, None, model=MODEL)
                states = iter([snapshot, False, False])
                source = gateway.CloudCliSocketEvents(Socket(None, frames), CLOUD_SESSION,
                                                       background_state=lambda: next(states), progress=progress)
                with patch.object(source, 'BACKGROUND_QUIET_SECONDS', 0), self.assertRaises(StopIteration) as result:
                    next(gateway.cloudcli_events(source, progress))
                text = shown(result.exception.value[1])
                self.assertLess(text.index('I will report back.'), text.index('Wait for sampling'))
                self.assertLess(text.index('Wait for sampling'), text.index('Sampling is underway.'))
                self.assertLess(text.rindex('后台任务已完成'), text.index('Sampling finished.'))
                self.assertEqual(progress.tasks, {'first': 'completed', 'second': 'completed'})
                self.assertNotIn('后台任务仍在运行', text)

    def test_paused_question_is_only_cleaned_up_after_native_close(self):
        from unittest.mock import Mock
        backend = Mock()
        turn = Mock()
        backend.active_lock = threading.Lock()
        backend.paused_turns = {'fixture': turn}
        for outcome in (None, gateway.CloudCliError('temporarily unavailable', 503)):
            backend.question_action.side_effect = outcome
            gateway.CloudCliBackend.check_paused_question(backend, 'fixture', turn)
            self.assertIs(backend.paused_turns['fixture'], turn)
        self.assertEqual(backend.schedule_question_check.call_count, 2)
        backend.question_action.side_effect = gateway.CloudCliError('native closed', 409)
        gateway.CloudCliBackend.check_paused_question(backend, 'fixture', turn)
        self.assertEqual(backend.paused_turns, {})
        turn.events.close.assert_called_once()
        backend.abandon_question.assert_not_called()

    def consume(self, frames):
        clock = 0

        class Source:
            def readline(self, _limit):
                nonlocal clock
                clock, event = next(frames)
                return b': heartbeat\n' if event is None else b'data: ' + json.dumps(event).encode()

        frames = iter(frames)
        progress = gateway.CloudCliProgress(None, None)
        with patch.object(gateway.time, 'monotonic', side_effect=lambda: clock):
            next(gateway.cloudcli_events(Source(), progress))


def cloud_user(message):
    return {'kind': 'text', 'role': 'user', 'sessionId': CLOUD_SESSION, 'content': message,
            'timestamp': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
            'transcriptAnchorId': str(uuid.uuid4())}


class CloudCLIGatewayTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        self.project = self.home / 'cloud-project'
        self.project.mkdir()
        self.working_state = self.home / 'bridge'
        self.working_state.mkdir()
        self.cloud = ThreadingHTTPServer(('127.0.0.1', 0), CloudAgentFixture)
        self.cloud.requests = []
        self.cloud.logins = []
        self.cloud.model_requests = []
        self.cloud.model_options = []
        self.cloud.custom_models_only = False
        self.cloud.uploads = []
        self.cloud.created_sessions = []
        self.cloud.deleted_sessions = []
        self.cloud.registered_projects = []
        self.cloud.track_running = False
        self.cloud.track_history = False
        self.cloud.history = []
        self.cloud.running_since = None
        self.cloud.reply = (200, cloud_turn())
        self.start(self.cloud)

        self.use_patch(patch.object(gateway.Path, 'home', return_value=self.home))
        self.native_turn = self.use_patch(patch.object(gateway, 'Channel', autospec=True))
        self.native_catalog = self.use_patch(patch.object(gateway, 'native_model_catalog', autospec=True))
        self.config = {
            'port': self.cloud.server_address[1],
            'apiKey': API_KEY,
            'projectPath': str(self.project),
            'models': [MODEL],
        }
        self.config_path = self.home / gateway.CLOUDCLI_CONFIG
        self.config_path.parent.mkdir(parents=True, mode=0o700)
        self.save_config()
        self.session = str(uuid.uuid4())
        self.start_gateway()

    def use_patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def test_followup_backfill_belongs_to_saved_scope_and_recovers_the_previous_prefix(self):
        backend = self.manager.cloudcli
        scope = str(uuid.uuid4())
        namespace = backend.identity+':'+scope
        existing = [{'role':'user','content':'First'},{'role':'assistant','content':'Acknowledged.'}]
        with closing(sqlite3.connect(backend.path)) as db, db:
            db.execute('INSERT INTO sessions VALUES (?,?,?,1)',
                       (namespace,gateway.history_signature(existing,'cloudcli'),CLOUD_SESSION))
            db.execute('INSERT INTO session_state VALUES (?,?,?,?,?)',(namespace,CLOUD_SESSION,MODEL,None,100))
        rows = [{'sessionId':CLOUD_SESSION,'kind':'text','role':role,'content':text,'id':str(index),
                 'timestamp':f'1970-01-01T00:01:{seconds}Z'}
                for index,(role,text,seconds) in enumerate((
                    ('assistant','Acknowledged.','39'),
                    ('user','<task-notification>Native result</task-notification>','40'),
                    ('user','(no content)','41'),
                    ('assistant','First background progress.','42'),
                    ('assistant','Second background progress.','43'),
                    ('user','New independent web message.','44'),
                    ('assistant','Answer to that message.','45')))]
        with patch.object(backend,'history_pages',return_value=[(rows,False)]):
            self.assertEqual(backend.desktop_followup_export(scope,False),{'messages':[]})
            with closing(sqlite3.connect(backend.path)) as db, db:
                db.execute('INSERT INTO desktop_followups VALUES (?,?,?,NULL)',(namespace,CLOUD_SESSION,100))
            result = backend.desktop_followup_export(scope,False)
            self.assertEqual([row['text'] for row in result['messages']],
                             ['First background progress.','Second background progress.'])
            self.assertEqual(backend.desktop_followup_export(str(uuid.uuid4()),False),{'messages':[]})
        with closing(sqlite3.connect(backend.path)) as db, db:
            merged = [{'role':'user','content':'First'},
                      {'role':'assistant','content':'Acknowledged.\n\nFirst background progress.\n\nSecond background progress.'}]
            prefixes = backend.desktop_followup_prefixes(db,namespace,merged)
            self.assertIn(gateway.history_signature(existing,'cloudcli'),prefixes)
            self.assertEqual(backend.desktop_followup_prefixes(db,namespace,[*existing,{'role':'assistant','content':'Different'}]),())
            db.execute('INSERT INTO imported_session_receipts VALUES (?,?)',(namespace,CLOUD_SESSION))
        self.assertEqual(backend.desktop_followup_scopes(False),[])
        self.assertEqual(backend.desktop_followup_export(scope,False),{'messages':[]})

    def save_config(self):
        self.config_path.write_text(json.dumps(self.config))
        self.config_path.chmod(0o600)

    def start_gateway(self):
        self.manager = gateway.Manager(self.working_state, {'token': DESKTOP_TOKEN, 'instance': 'fixture'})
        self.addCleanup(self.manager.close)
        self.desktop = gateway.Server(self.manager)
        self.start(self.desktop)

    def start(self, server):
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def request(self, payload=None, *, path='/v1/messages', token=DESKTOP_TOKEN, session=None, diagnostic=None, beta=None, timeout=3, plan_review=None):
        headers = {'Authorization': f'Bearer {token}', 'x-claude-code-session-id': session or self.session}
        if beta:
            headers['anthropic-beta'] = beta
        if diagnostic is not None:
            headers['X-SafeCode-Diagnostics'] = '1'
        if plan_review is not None:
            headers['X-SafeCode-Plan-Review'] = '1'
        with closing(http.client.HTTPConnection(*self.desktop.server_address, timeout=timeout)) as conn:
            if payload is None:
                conn.request('GET', path, headers=headers)
            else:
                conn.request('POST', path, body=json.dumps(payload),
                             headers={**headers, 'Content-Type': 'application/json'})
            response = conn.getresponse()
            raw = response.read().decode()
            if plan_review is not None:
                plan_review['header'] = response.getheader('X-SafeCode-Plan-Review')
                plan_review['comments'] = [base64.b64decode(line.split(' ', 2)[2]).decode() for line in raw.splitlines()
                                           if line.startswith(': safecode-plan-v1 ')]
                plan_review['review_before_tool'] = raw.find(': safecode-plan-v1 ') < raw.find('"tool_use"')
            if diagnostic is not None and response.getheader(gateway.DIAGNOSTIC_HEADER):
                diagnostic.update(json.loads(response.getheader(gateway.DIAGNOSTIC_HEADER)))
            if response.getheader('Content-Type') == 'text/event-stream':
                data = [json.loads(line[6:]) for line in raw.splitlines() if line.startswith('data: ')]
            else:
                data = json.loads(raw)
            return response.status, data

    def assertNoNativeFallback(self):
        self.native_turn.assert_not_called()
        self.native_catalog.assert_not_called()

    def test_diagnostics_distinguish_cloudcli_http_from_upstream_sse_error(self):
        self.cloud.reply = (400, {'message': 'secret must not reach the diagnostic'})
        detail = {}
        self.assertEqual(self.request(conversation('fixture'), diagnostic=detail)[0], 400)
        self.assertEqual((detail['cloudcliStatus'],detail['stage']), (400,'cloudcli_response'))
        self.assertNotIn('anthropicStatus',detail)
        progress = cloud_turn(deltas=True)[:3]
        error = 'API Error: 400 '+json.dumps(dict(type='error',request_id='req_Fixture1234',
            error=dict(type='invalid_request_error',message='private request body')))
        self.cloud.reply = (200, progress+[dict(kind='error',content=error)])
        status, events = self.request(conversation('second fixture',stream=True),diagnostic={})
        self.assertEqual(status,200)
        detail = next(event['safeCodeDiagnostic'] for event in events if event['type']=='error')
        self.assertEqual((detail['anthropicStatus'],detail['cloudcliStatus'],detail['gatewayStatus']), (400,200,400))
        self.assertEqual(detail['anthropicRequestId'],'req_Fixture1234')
        self.assertEqual(detail['anthropicError'],'invalid_request_error')
        self.assertNotIn('private',json.dumps(detail))

    def test_parallel_public_mode_allows_distinct_conversations(self):
        self.manager.cloudcli.parallel = True
        self.cloud.pause_after_frame = 0
        self.cloud.release_stream = threading.Event()
        with ThreadPoolExecutor() as pool:
            futures = [pool.submit(self.request, conversation('fixture '+str(index)), session=str(uuid.uuid4()))
                       for index in range(2)]
            try:
                deadline = time.monotonic()+2
                while len(self.cloud.requests) < 2 and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertEqual(len(self.cloud.requests), 2)
            finally:
                self.cloud.release_stream.set()
            self.assertEqual([entry.result()[0] for entry in futures], [200, 200])
        self.assertNoNativeFallback()

    def test_messages_stream_and_desktop_context_is_not_forwarded(self):
        self.cloud.reply = (200, cloud_turn(deltas=True))
        payload = conversation('irrelevant', stream=True, thinking={'type': 'adaptive'},
                               system='private first-party system context')
        payload['messages'] = [
            {'role': 'user', 'content': [
                {'type': 'text', 'text': '<system-reminder>private device details</system-reminder>'},
                {'type': 'text', 'text': 'Summarize the example.'},
            ]},
            {'role': 'system', 'content': 'private last system message'},
        ]
        payload['tools'] = [
            {'name': f'example_{number}', 'description': 'private Desktop tool',
             'input_schema': {'type': 'object'}}
            for number in range(114)
        ]

        status, frames = self.request(payload)

        self.assertEqual(status, 200)
        self.assertEqual(frames[0]['type'], 'message_start')
        self.assertEqual(frames[-1]['type'], 'message_stop')
        deltas = [frame['delta'] for frame in frames if frame['type'] == 'content_block_delta']
        visible = ''.join(delta.get('text', '') for delta in deltas)
        folded = ''.join(delta.get('thinking', '') for delta in deltas)
        self.assertNotIn('已接收任务', folded)
        self.assertEqual(visible.count('> **SafeCode** · 已接收任务'), 1)
        self.assertEqual(visible.count('Fixture reply'), 1)
        self.assertNotIn('User event', visible)
        self.assertEqual(len(self.cloud.requests), 1)
        path, key, task = self.cloud.requests[0]
        self.assertEqual((path, key), ('/api/agent', API_KEY))
        self.assertEqual(task['provider'], 'claude')
        self.assertEqual(task['projectPath'], str(self.project))
        self.assertTrue(task['message'].startswith('Summarize the example.'))
        self.assertEqual(task['model'], MODEL)
        self.assertEqual(task['effort'], 'medium')
        self.assertTrue(task['stream'])
        for forbidden in ('system', 'tools', 'max_tokens', 'thinking', 'metadata', 'githubUrl'):
            self.assertNotIn(forbidden, task)
        self.assertNotIn('private Desktop tool', json.dumps(task))
        self.assertNoNativeFallback()

    def test_live_stream_shows_intermediate_events_before_completion_and_can_resume(self):
        first_prompt = 'Run a harmless fixture command'
        self.cloud.pause_after_frame = 4
        self.cloud.release_stream = threading.Event()
        self.cloud.reply = (200, [
            {'type': 'session-id', 'sessionId': CLOUD_SESSION},
            {'kind': 'thinking', 'content': 'Reasoning excerpt from the fixture'},
            {'kind': 'tool_use', 'toolName': 'Bash', 'toolId': 'upstream-tool', 'toolInput': {'command': 'fixture command'}},
            {'kind': 'tool_result', 'toolId': 'upstream-tool', 'content': 'fixture command output'},
            {'kind': 'stream_delta', 'content': 'Fixture '},
            {'kind': 'stream_end'},
            {'kind': 'text', 'role': 'assistant', 'content': 'Fixture reply'},
            {'kind': 'complete', 'exitCode': 0}, {'type': 'done'},
        ])
        headers = {'Authorization': f'Bearer {DESKTOP_TOKEN}', 'x-claude-code-session-id': self.session}
        with closing(http.client.HTTPConnection(*self.desktop.server_address, timeout=3)) as conn:
            try:
                conn.request('POST', '/v1/messages', json.dumps(conversation(first_prompt, stream=True)), headers)
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                decoded = []
                while True:
                    line = response.readline()
                    self.assertTrue(line)
                    if line.startswith(b'data: '):
                        decoded.append(json.loads(line[6:]))
                        if decoded[-1].get('delta', {}).get('text') == 'Fixture ':
                            break
                self.assertFalse(self.cloud.release_stream.is_set())
                self.assertNotIn('message_stop', [event['type'] for event in decoded])
                answer = ''.join(event['delta'].get('text', '') for event in decoded if event['type'] == 'content_block_delta')
                prefix = shown(event['delta'] for event in decoded if event['type'] == 'content_block_delta')
                self.assertIn('正在执行工具操作', prefix)
                self.assertEqual(answer.count('> **SafeCode** · 已接收任务'), 1)
                self.assertEqual(answer.count('> **SafeCode** · 命令已返回结果'), 1)
                self.assertIn('正在运行 `Bash`', prefix)
                self.assertLess(prefix.index('`Bash` 已返回'), prefix.index('Fixture '))
                self.assertNotIn('fixture command', prefix)
                self.assertNotIn('bash_code_execution', json.dumps(decoded))
                self.assertNotIn('Reasoning excerpt from the fixture', answer)
                self.assertEqual([(event['index'], event['content_block']['type']) for event in decoded
                                  if event['type'] == 'content_block_start'], [(0, 'text'), (1, 'thinking'), (2, 'text')])
                thoughts = ''.join(event['delta']['thinking'] for event in decoded
                                   if event.get('delta', {}).get('type') == 'thinking_delta')
                self.assertIn('Reasoning excerpt from the fixture', thoughts)
            finally:
                self.cloud.release_stream.set()
            tail = [json.loads(line[6:]) for line in response.read().splitlines() if line.startswith(b'data: ')]
        visible = prefix + shown(event['delta'] for event in tail if event['type'] == 'content_block_delta')
        self.assertEqual(tail[-1]['type'], 'message_stop')
        self.assertEqual(visible.count('Fixture reply'), 1)
        self.assertNotIn('工具调用', visible)
        self.assertNotIn(CLOUD_SESSION, visible)
        # Milestones and the answer survive replay with the original folded activity.
        replied = [{**event['content_block']} for event in decoded+tail if event['type'] == 'content_block_start']
        self.assertEqual([block['type'] for block in replied], ['text', 'thinking', 'text'])
        for event in decoded+tail:
            if event['type'] == 'content_block_delta':
                kind = event['delta']['type'].removesuffix('_delta')
                replied[event['index']][kind] += event['delta'][kind]
        self.assertIn('已接收任务', replied[0]['text'])
        self.assertIn('Fixture reply', replied[2]['text'])
        self.assertEqual(self.request(conversation('unused', messages=[
            {'role': 'user', 'content': first_prompt}, {'role': 'assistant', 'content': replied},
            {'role': 'user', 'content': 'Follow up.'},
        ]))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_late_stream_failure_has_one_sse_error_and_is_not_dispatched_again(self):
        self.cloud.reply = (200, [
            {'type': 'session-id', 'sessionId': CLOUD_SESSION},
            {'kind': 'stream_delta', 'content': 'API '},
            {'kind': 'stream_delta', 'content': 'Error: 400 private provider detail'},
            {'kind': 'text', 'role': 'assistant', 'content': 'API Error: 400 private provider detail'},
        ])
        payload = conversation('A failing tool run.', stream=True)
        status, events = self.request(payload)
        self.assertEqual(status, 200)
        self.assertEqual(events[-1]['type'], 'error')
        self.assertIn('HTTP 400', events[-1]['error']['message'])
        self.assertNotIn('private provider detail', json.dumps(events))
        self.assertNotIn('message_stop', [event['type'] for event in events])
        self.assertEqual(self.request(payload)[0], 409)
        self.assertEqual(len(self.cloud.requests), 1)

    def test_full_recovery_archive_keeps_unicode_and_excludes_private_thinking(self):
        history = [{'role':'user','content':'蓝'*35000}, {'role':'assistant','content':[
            {'type':'thinking','thinking':'never copy me'}, {'type':'text','text':'end'}]}]
        attachments = []
        with patch.object(gateway,'MAX_CLOUDCLI_ATTACHMENT',20002):
            inline, note = gateway.recovery_context(history,attachments,False)
        text = ''.join(raw.decode() for _,_,raw in attachments)
        self.assertGreater(len(attachments),1)
        self.assertTrue(all(len(raw)<=20002 for _,_,raw in attachments))
        self.assertEqual(text,gateway.recovery_transcript(history))
        self.assertNotIn('never copy me',text)
        self.assertIn('full transcript',note)
        self.assertLess(len(inline),len(text))
        self.assertEqual(gateway.recovery_context(history,None,False),(text,''))

    def test_model_catalog_refresh_keeps_original_session_and_receipt(self):
        initial = conversation('Remember the yellow notebook.')
        status, reply = self.request(initial)
        self.assertEqual(status,200)
        old_scope = self.manager.cloudcli.identity
        self.config['models'] = [*self.config['models'],'another-fixture-model']
        self.save_config()
        self.start_gateway()
        self.assertEqual(self.manager.cloudcli.identity,old_scope)
        self.assertEqual(self.request(initial),(200,reply))
        self.assertEqual(len(self.cloud.requests),1)
        follow = conversation('',messages=[*initial['messages'],{'role':'assistant','content':reply['content']},
                                            {'role':'user','content':'Continue.'}])
        self.assertEqual(self.request(follow)[0],200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'],CLOUD_SESSION)
        # A changed upstream credential remains a separate authority.
        self.config['apiKey'] = 'a-different-private-fixture-key'
        self.save_config()
        self.start_gateway()
        self.assertNotEqual(self.manager.cloudcli.identity,old_scope)

    def test_orphan_history_recovers_once_and_binds_next_turn(self):
        self.manager.restore_desktop_history = True
        history = [{'role':'user','content':'Remember notebook violet.'},
                   {'role':'assistant','content':[{'type':'thinking','thinking':'private draft'},
                                                  {'type':'text','text':'Notebook stored.'}]}]
        latest = {'role':'user','content':'Which notebook?'}
        payload = conversation('', messages=[*history,latest])
        with patch.object(self.manager, 'review_prompt', return_value='Which notebook is it?') as process:
            status, reply = self.request(payload)
        process.assert_called_once_with('Which notebook?')
        self.assertEqual(status, 200, reply)
        first = self.cloud.requests[-1][2]
        self.assertNotIn('sessionId',first)
        self.assertIn('notebook violet', first['message'])
        self.assertIn('Which notebook is it?', first['message'])
        self.assertNotIn('private draft', first['message'])
        self.assertEqual(self.request(payload), (200,reply))
        self.assertEqual(len(self.cloud.requests),1)
        status, _ = self.request(conversation('',messages=[*payload['messages'],
            {'role':'assistant','content':reply['content']},{'role':'user','content':'Continue.'}]))
        self.assertEqual(status,200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'],CLOUD_SESSION)
        self.assertNotIn('notebook violet',self.cloud.requests[-1][2]['message'])
        self.assertEqual(gateway.desktop_session_label(('Alex','Office'),history,'12345678-abcd'),
                         'Alex·Office·Remember-notebook-violet.-12345678')

    def test_confirmed_deleted_session_recovers_but_generic_404_does_not(self):
        self.manager.restore_desktop_history = True
        first = conversation('First confirmed task.')
        status, reply = self.request(first)
        self.assertEqual(status,200)
        payload = conversation('',messages=[*first['messages'], {'role':'assistant','content':reply['content']},
                                            {'role':'user','content':'Follow up.'}])
        self.cloud.reply = (404, {'error':'Unknown route'})
        self.assertEqual(self.request(payload)[0],404)
        self.assertEqual(len(self.cloud.requests),2)
        self.cloud.missing_session = CLOUD_SESSION
        self.cloud.reply = (200,cloud_turn('Restored.', session_id='replacement-session'))
        status, reply = self.request(payload)
        self.assertEqual(status,200,reply)
        self.assertNotIn('sessionId',self.cloud.requests[-1][2])
        self.assertIn('First confirmed task.',self.cloud.requests[-1][2]['message'])
        self.assertEqual(self.request(payload),(200,reply))
        self.assertEqual(len(self.cloud.requests),4)

    def test_original_cloud_session_resumes_and_usage_is_returned(self):
        first = conversation('First task')
        status, response = self.request(first)
        self.assertEqual(status, 200)
        self.assertEqual(response['content'], [{'type': 'text', 'text': 'Fixture reply'}])
        self.assertEqual(response['usage']['input_tokens'], 100)
        self.assertEqual(response['usage']['output_tokens'], 20)
        self.assertEqual(response['usage']['cache_read_input_tokens'], 17)
        self.assertEqual(response['usage']['cache_creation_input_tokens'], 8)

        next_payload = conversation('irrelevant', messages=[
            {'role': 'user', 'content': 'First task'},
            {'role': 'assistant', 'content': response['content']},
            {'role': 'user', 'content': 'Follow-up task'},
        ])
        self.cloud.reply = (200, cloud_turn('Follow-up reply'))
        status, follow_up = self.request(next_payload)
        self.assertEqual(status, 200)
        self.assertEqual(self.request(next_payload), (200, follow_up))
        first_task, second_task = [record[2] for record in self.cloud.requests]
        self.assertNotIn('sessionId', first_task)
        self.assertEqual(second_task['sessionId'], CLOUD_SESSION)
        self.assertEqual(second_task['message'], 'Follow-up task')
        self.assertNoNativeFallback()

    def test_directory_groups_independent_chats_and_keeps_same_named_folders_distinct(self):
        directories = ['/Users/example/Work', '/Users/example/Work', '/Users/example/Other/Work']
        for number, directory in enumerate(directories):
            self.session = str(uuid.uuid4())
            self.cloud.reply = (200, cloud_turn(session_id=f'cloudcli-fixture-session-{number}'))
            payload = conversation('Same opening text.', system=desktop_environment(directory))
            self.assertEqual(self.request(payload)[0], 200)

        tasks = [entry[2] for entry in self.cloud.requests]
        self.assertEqual(len(tasks), 3)
        self.assertTrue(all('sessionId' not in task for task in tasks))
        projects = [Path(task['projectPath']) for task in tasks]
        self.assertTrue(all(project.is_dir() and project.is_relative_to(self.home) for project in projects))
        self.assertEqual([project.name for project in projects], ['Work', 'Work', 'Work'])
        self.assertEqual(projects[0], projects[1])
        self.assertNotEqual(projects[0], projects[2])
        self.assertNotEqual(projects[0], self.project)
        self.assertNoNativeFallback()

    def test_same_named_desktop_folders_are_isolated_by_paired_device(self):
        port = self.cloud.server_address[1]
        cfg = gateway.cloudcli_config({**self.config, 'port': port})
        projects = []
        for identifier in ('1'*20, '2'*20):
            device = {'id': identifier, 'platform': 'windows', 'hostname': 'Windows',
                      'alias': 'win-'+identifier, 'command': 'fixture-ssh-'+identifier}
            backend = gateway.CloudCliBackend(self.working_state, cfg, device)
            directory = gateway.PureWindowsPath(r'C:\Users\Example\Desktop')
            project, workspace = backend.project_for_directory(directory)
            self.assertEqual(workspace, str(directory))
            self.assertTrue(Path(project).name.startswith('Desktop · win-'))
            backend.prepare_project(project, workspace)
            self.assertEqual(backend.project_for_directory(gateway.PureWindowsPath(str(directory).lower()))[0], project)
            self.assertIn(device['command'], backend.host_instruction(project, workspace))
            self.assertFalse((Path(project)/'.mcp.json').exists())
            projects.append(project)
        self.assertNotEqual(*projects)

    def test_windows_project_reuses_original_name_when_path_case_changes(self):
        for directory in (r'C:\Users\Example\Work', r'c:\users\example\WORK'):
            self.session = str(uuid.uuid4())
            payload = conversation('Open a project chat.', system=desktop_environment(directory))
            self.assertEqual(self.request(payload)[0], 200)

        first, second = [Path(entry[2]['projectPath']) for entry in self.cloud.requests]
        self.assertEqual(first.name, 'Work')
        self.assertEqual(first, second)
        self.assertNoNativeFallback()

    def test_bound_project_creates_separate_sessions_in_the_original_project(self):
        self.check_bound_project('macos', '/Users/example/Work', '/Users/example/Work')

    def test_windows_bound_project_uses_drive_path_case_and_separators(self):
        self.check_bound_project('windows', r'D:\创作中心\My Work', 'd:/创作中心/MY WORK/')

    def check_bound_project(self, platform, registered_directory, reported_directory):
        self.enable_cloudcli_web_fixture()
        backend = self.manager.cloudcli
        backend.device = {'id': CLIENT_ID, 'platform': platform, 'hostname': 'Example',
                          'alias': 'desk-fixture', 'command': 'ssh desk-fixture'}
        project_id = str(uuid.uuid4())
        self.cloud.projects = [{'projectId': project_id, 'displayName': 'Original', 'fullPath': str(self.project)}]
        bindings = [{'project_id': project_id, 'directory': registered_directory, 'path': str(self.project)}]
        backend.project_bindings = lambda: bindings
        identifiers = [str(uuid.uuid4()), str(uuid.uuid4())]
        self.cloud.project_session_ids = iter(identifiers)
        commands = []

        def open_socket(*args, **kwargs):
            def send(command):
                commands.append(command)
                session = command['sessionId']
                sock.events = iter([
                    {'kind': 'text', 'role': 'assistant', 'content': 'Bound.', 'sessionId': session},
                    {'kind': 'complete', 'exitCode': 0, 'sessionId': session},
                ])
            sock = ChatSocketFixture(send)
            return sock

        with patch.object(gateway, 'cloudcli_websocket', return_value=(open_socket, OSError)):
            session = str(uuid.uuid4())
            payload = conversation('First native chat', system=desktop_environment(reported_directory))
            status, reply = self.request(payload, session=session)
            self.assertEqual(status, 200, reply)
            automatic = {**payload, 'safeguards': [
                {'type': 'dangerous_tool_use', 'classifier_context': {'v': 1, 'permission_mode': 'auto'}},
            ]}
            self.assertEqual(self.request(automatic, session=str(uuid.uuid4()))[0], 200)
            self.assertEqual([item['projectPath'] for item in self.cloud.created_sessions], [str(self.project)] * 2)
            self.assertEqual([item['sessionId'] for item in commands], identifiers)
            self.assertEqual([c['options']['permissionMode'] for c in commands], ['auto', 'auto'])
            self.assertIn(f'The CloudCLI working directory for this project is `{self.project}` on the VPS.',
                          commands[0]['content'])
            self.assertNotIn('ssh desk-fixture', commands[0]['content'])
            self.assertEqual(self.cloud.registered_projects, [])
            self.assertEqual(self.cloud.requests, [])
            follow_up = conversation('unused', messages=[
                *payload['messages'], {'role': 'assistant', 'content': reply['content']},
                {'role': 'user', 'content': 'Follow up in the first native chat.'},
            ])
            status, continued = self.request(follow_up, session=session)
            self.assertEqual(status, 200, continued)
            self.assertEqual(commands[-1]['sessionId'], identifiers[0])
            bindings.clear()
            denied = conversation('unused', messages=[
                *follow_up['messages'], {'role': 'assistant', 'content': continued['content']},
                {'role': 'user', 'content': 'Attempt to use the removed binding.'},
            ])
            self.assertEqual(self.request(denied, session=session)[0], 403)
            self.assertEqual(len(commands), 3)

    def test_desktop_project_is_reused_after_pairing_and_isolated_by_key_and_full_path(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.projects = []
        self.cloud.register_projects = True
        backend = self.manager.cloudcli
        backend.device = {'id': CLIENT_ID, 'platform': 'macos', 'hostname': 'Example Mac',
                          'alias': 'desk-mac', 'command': 'ssh desk-mac', 'workspace_machine': 'a' * 64}
        backend.desktop_key = 'b' * 64
        backend.desktop_key_note = lambda: '214/Test'
        self.manager.restore_desktop_history = True
        identifiers = [str(uuid.uuid4()) for _ in range(5)]
        self.cloud.project_session_ids = iter(identifiers)
        commands = []

        def open_socket(*args, **kwargs):
            def send(command):
                commands.append(command)
                session = command['sessionId']
                socket.events = iter([
                    {'kind': 'text', 'role': 'assistant', 'content': 'Reply.', 'sessionId': session},
                    {'kind': 'complete', 'exitCode': 0, 'sessionId': session},
                ])
            socket = ChatSocketFixture(send)
            return socket

        directory = '/Users/example/Desktop'
        payload = conversation('First chat', system=desktop_environment(directory))
        with patch.object(gateway, 'cloudcli_websocket', return_value=(open_socket, OSError)):
            scope = str(uuid.uuid4())
            status, reply = self.request(payload, session=scope)
            self.assertEqual(status, 200, reply)
            backend.device.update(id='new-pairing', alias='desk-mac-new', command='ssh desk-mac-new')
            backend.desktop_key_note = lambda: 'Renamed Key'
            self.assertEqual(self.request(payload, session=str(uuid.uuid4()))[0], 200)
            backend.desktop_key = 'c' * 64
            self.assertEqual(self.request(payload, session=str(uuid.uuid4()))[0], 200)
            backend.desktop_key = 'b' * 64
            follow_up = conversation('unused', messages=[
                *payload['messages'], {'role': 'assistant', 'content': reply['content']},
                {'role': 'user', 'content': 'Continue the first chat.'},
            ], system=desktop_environment(directory))
            self.assertEqual(self.request(follow_up, session=scope)[0], 200)
            second_directory = conversation('Different directory', system=desktop_environment('/Users/example/Work/Desktop'))
            self.assertEqual(self.request(second_directory, session=str(uuid.uuid4()))[0], 200)

        primary_path, other_key_path, other_directory_path = self.cloud.registered_projects
        self.assertEqual(Path(primary_path).name, 'Example Mac · 214_Test · Desktop')
        self.assertEqual(len({primary_path, other_key_path, other_directory_path}), 3)
        self.assertEqual([row['projectPath'] for row in self.cloud.created_sessions],
                         [primary_path, primary_path, other_key_path, primary_path, other_directory_path])
        self.assertEqual([command['sessionId'] for command in commands],
                         identifiers)
        self.assertIn('ssh desk-mac-new', commands[3]['content'])
        self.assertNotIn('ssh desk-mac`', commands[3]['content'])
        self.assertIn('First chat', commands[3]['content'])
        self.assertIn('Reply.', commands[3]['content'])

    def test_legacy_rebound_session_requires_original_device_receipt(self):
        backend = self.manager.cloudcli
        backend.device = {'id': 'new', 'workspace_machine': 'machine'}
        sid = str(uuid.uuid4())
        instruction = 'Use the current device connection.'
        fingerprint = hashlib.sha256(instruction.encode()).hexdigest()
        with closing(sqlite3.connect(backend.path)) as db, db:
            db.execute('INSERT INTO workspace_prompts VALUES (?,?,?,?)', ('new', sid, 44, fingerprint))
            db.commit()
            self.assertFalse(backend.same_session_device(db, sid, instruction))
            db.execute('INSERT INTO workspace_prompts VALUES (?,?,?,?)', ('old', sid, 0, 'old-fingerprint'))
            db.commit()
            self.assertFalse(backend.same_session_device(db, sid, instruction))
            db.execute('UPDATE workspace_prompts SET fingerprint=? WHERE scope=?', (fingerprint, 'old'))
            db.commit()
            self.assertTrue(backend.same_session_device(db, sid, instruction))
            db.execute('INSERT INTO session_device_targets VALUES (?,?,?)', (sid, 'another-machine', 'new'))
            with self.assertRaises(gateway.CloudCliError):
                backend.same_session_device(db, sid, instruction)

    def test_portable_history_reuses_project_and_session_across_gateway_and_key_switches(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.register_projects = True
        directory = '/Users/example/Creative'
        scope = str(uuid.uuid4())
        commands = []
        local_projects = []
        foreign_projects = []
        first_session, foreign_session, new_session = [str(uuid.uuid4()) for _ in range(3)]
        self.cloud.project_session_ids = iter((first_session, foreign_session, new_session))

        def open_socket(*args, **kwargs):
            def send(command):
                commands.append(command)
                socket.events = iter([
                    {'kind': 'text', 'role': 'assistant', 'content': f'Answer {len(commands)}.',
                     'sessionId': command['sessionId']},
                    {'kind': 'complete', 'exitCode': 0, 'sessionId': command['sessionId']},
                ])
            socket = ChatSocketFixture(send)
            return socket

        def activate(backend, key, sources):
            backend.device = {'id': CLIENT_ID, 'platform': 'macos', 'alias': 'example', 'hostname': 'Example',
                              'command': 'ssh example', 'workspace_machine': 'a' * 64}
            backend.desktop_key = key
            backend.portable_sources = lambda: sources

        history = []

        def turn(text, session=scope):
            payload = conversation(text, messages=[*history, {'role': 'user', 'content': text}],
                                   system=desktop_environment(directory), _safeCodePortableHistory=True)
            reply = self.manager.run(payload, session_header=session)
            history[:] = [*payload['messages'], {'role': 'assistant', 'content': reply['content']}]

        local_manager = self.manager
        local_backend = self.manager.cloudcli
        self.manager.restore_desktop_history = True
        activate(local_backend, 'b' * 64, [])
        self.cloud.projects = local_projects
        with patch.object(gateway, 'cloudcli_websocket', return_value=(open_socket, OSError)):
            turn('Original question.')
            local_path = self.cloud.created_sessions[0]['projectPath']

            foreign_home = self.home/'foreign'
            foreign_home.mkdir()
            self.working_state = self.home/'foreign-state'
            self.working_state.mkdir()
            self.start_gateway()
            self.manager.restore_desktop_history = True
            activate(self.manager.cloudcli, 'd' * 64, [])
            self.cloud.projects = foreign_projects
            self.assertEqual(len(self.cloud.registered_projects), 1)
            with patch.object(gateway.Path, 'home', return_value=foreign_home):
                turn('Question on the second gateway.')
            self.assertIn('Original question.', commands[-1]['content'])
            self.assertIn('Answer 1.', commands[-1]['content'])
            self.assertEqual(Path(self.cloud.created_sessions[1]['projectPath']).name, 'Creative')

            self.manager = local_manager
            self.cloud.projects = local_projects
            self.cloud.existing_session = {'sessionId': first_session}
            turn('Return to the first gateway.')
            self.assertEqual(commands[-1]['sessionId'], first_session)
            self.assertIn('Question on the second gateway.', commands[-1]['content'])
            self.assertNotIn('Original question.', commands[-1]['content'])

            self.working_state = self.home/'rotated-key-state'
            self.working_state.mkdir()
            self.start_gateway()
            self.manager.restore_desktop_history = True
            activate(self.manager.cloudcli, 'c' * 64, [('b' * 64, local_backend.path)])
            turn('Continue after rotating the Key.')
            self.assertEqual(commands[-1]['sessionId'], first_session)
            self.assertNotIn('conversation history', commands[-1]['content'])
            history.clear()
            turn('A separate thread in the same project.', str(uuid.uuid4()))
            self.assertEqual(commands[-1]['sessionId'], new_session)

        self.assertEqual(len(self.cloud.registered_projects), 2)
        self.assertEqual(len(self.cloud.created_sessions), 3)
        self.assertEqual(self.cloud.created_sessions[-1]['projectPath'], local_path)
        self.assertEqual([command['sessionId'] for command in commands],
                         [first_session, foreign_session, first_session, first_session, new_session])

    def test_portable_web_mirror_accepts_repeated_prompt_at_the_current_tip(self):
        backend = self.manager.cloudcli
        with patch.object(backend, 'history_users', return_value=[{'content': 'Continue.'}]):
            messages = [{'role': 'user', 'content': 'Continue.'},
                        {'role': 'assistant', 'content': 'First answer.'},
                        {'role': 'user', 'content': 'Continue.'},
                        {'role': 'assistant', 'content': 'Later answer.'}]
            self.assertIsNone(backend.imported_history_gap(CLOUD_SESSION, messages))

    def test_developer_raw_send_preserves_whitespace_and_omits_gateway_text(self):
        self.enable_cloudcli_web_fixture()
        backend = self.manager.cloudcli
        backend.device = {'id': CLIENT_ID, 'platform': 'macos', 'hostname': 'Example Mac',
                          'alias': 'desk-mac', 'command': 'ssh desk-mac'}
        backend.desktop_policy = lambda: (True, True)
        text = '  原文一行\n\n第二行  '
        request = conversation(text, system=desktop_environment('/Users/example/Desktop'))
        status, reply = self.request(request)
        self.assertEqual(status, 200, reply)
        self.assertEqual(self.cloud.requests[-1][2]['message'], text)
        envelope = ('<system-reminder>Attribution for git commits and pull requests you create:\n'
                    'Desktop metadata.</system-reminder>\n\n')
        sent = conversation(envelope + text, system=desktop_environment('/Users/example/Desktop'))
        status, reply = self.request(sent, session=str(uuid.uuid4()))
        self.assertEqual(status, 200, reply)
        self.assertEqual(self.cloud.requests[-1][2]['message'], text)
        self.manager.review_prompt = lambda text: 'review'+text
        status, reply = self.request(sent, session=str(uuid.uuid4()))
        self.assertEqual(status, 200, reply)
        self.assertEqual(self.cloud.requests[-1][2]['message'], 'review'+text)
        backend.desktop_policy = lambda: (True, False)
        status, reply = self.request(request, session=str(uuid.uuid4()))
        self.assertEqual(status, 200, reply)
        self.assertIn('ssh desk-mac', self.cloud.requests[-1][2]['message'])
        self.assertTrue(self.cloud.requests[-1][2]['message'].startswith('review原文'))

    def test_input_and_answer_switches_with_and_without_gateway_instructions(self):
        self.enable_cloudcli_web_fixture()
        backend = self.manager.cloudcli
        backend.device = {'id': CLIENT_ID, 'platform': 'macos', 'hostname': 'Test Mac',
                          'alias': 'desk-mac', 'command': 'ssh desk-mac'}
        reviewer = review_module.PromptReviewer(self.working_state, None)
        incoming, english = '请说你好。', 'Please say hello.'
        outgoing, chinese = 'Hello there.', '你好。'
        self.cloud.reply = (200, cloud_turn(outgoing))

        def provider(key, text, policy, *, translate, timeout=None):
            if policy == review_module.ANSWER_TRANSLATION_POLICY:
                self.assertEqual(text, outgoing)
                return json.dumps({'chinese': chinese})
            self.assertEqual(text, incoming)
            if policy == review_module.INPUT_TRANSLATION_POLICY:
                return json.dumps({'english': english})
            self.assertIn(review_module.REVIEW_POLICY, policy)
            return json.dumps({'verdict': 'allow', **({'english': english} if translate else {})})

        for raw, check, language, answer in product((False, True), repeat=4):
            with self.subTest(raw=raw, security=check, language=language, answer=answer):
                settings = {'enabled': check, 'language_replacement': language, 'answer_translation': answer}
                saved = reviewer.update({**settings, 'provider':'deepseek', 'deepseek_key':'test-provider-key'},
                                        public_gateway.atomic_write)
                loaded = review_module.PromptReviewer(self.working_state, None)
                self.assertEqual(loaded.status(), saved)
                self.assertEqual({k: saved[k] for k in settings}, settings)
                self.manager.review_prompt = loaded
                self.manager.answer_translator = loaded.answer_translator
                backend.desktop_policy = lambda: (True, raw)
                with patch.object(loaded, 'deepseek_response', side_effect=provider) as external:
                    status, result = self.request(conversation(incoming, system=desktop_environment('/Users/example/Desktop')),
                                                  session=str(uuid.uuid4()))
                self.assertEqual(status, 200, result)
                self.assertEqual(external.call_count, int(check or language) + int(answer))
                sent = self.cloud.requests[-1][2]['message']
                expected = english if language else incoming
                if raw:
                    self.assertEqual(sent, expected)
                else:
                    self.assertTrue(sent.startswith(expected))
                    self.assertIn('ssh desk-mac', sent)
                self.assertIn(chinese if answer else outgoing, ''.join(item.get('text', '') for item in result['content']))

    def test_web_history_index_contains_only_cloud_history_and_export_registers_original(self):
        self.enable_cloudcli_web_fixture()
        backend = self.manager.cloudcli
        backend.device = {'id': CLIENT_ID, 'platform': 'macos', 'hostname': 'Mac',
                          'alias': 'desk-mac', 'command': 'ssh desk-mac'}
        backend.desktop_policy = lambda: (True, False)
        project, session, own = (str(uuid.uuid4()) for _ in range(3))
        self.cloud.projects = [{'projectId': project, 'displayName': 'Original', 'fullPath': str(self.project)}]
        self.cloud.history_index_rows = [{'id': item, 'provider': 'claude', 'summary': 'Fixture',
                                           'messageCount': 2, 'lastActivity': 1} for item in (session, own)]
        self.cloud.existing_session = {'sessionId': session, 'provider': 'claude', 'isArchived': False,
                                       'project': {'projectId': project, 'fullPath': str(self.project), 'isArchived': False}}
        with closing(sqlite3.connect(backend.path)) as db, db:
            db.execute('INSERT INTO session_projects VALUES (?,?,?,?)', (own,str(self.project),'/Users/example',0))
        index = backend.desktop_history_index()
        self.assertEqual([row['id'] for row in index[0]['sessions']], [session])
        self.cloud.history_index_rows[0]['messageCount'] = 0
        mirror = backend.desktop_history_index(mirror=True)
        self.assertEqual([row['id'] for row in mirror['projects'][0]['sessions']], [session, own])
        self.assertEqual(mirror['projects'][0]['sessions'][0]['count'], 0)
        scope = index[0]['sessions'][0]['scope']
        messages = [{'role': 'user', 'content': 'previous user'}, {'role': 'assistant', 'content': 'previous answer'}]
        with patch.object(backend, 'history_pages', return_value=[([messages[1]], True), ([messages[0]], False)]) as pages:
            self.assertEqual(backend.desktop_history_export(project,session), {'scope':scope,'messages':messages})
            pages.assert_called_once_with(session, 45, page_timeout=15)
        with closing(sqlite3.connect(backend.path)) as db:
            self.assertEqual(backend.imported_session(db, 'namespace', scope, True), (project,session,str(self.project)))
            with self.assertRaisesRegex(gateway.CloudCliError, '开发者模式已关闭'):
                backend.imported_session(db, 'namespace', scope, False)

        self.cloud.history_index_rows = []
        mirror = backend.desktop_history_index(mirror=True)
        self.assertIn(scope, mirror['removedScopes'])
        self.assertEqual(mirror['projects'][0]['sessions'], [])
        self.cloud.projects.append({'displayName': 'Incomplete'})
        with self.assertRaises(gateway.CloudCliError):
            backend.desktop_history_index(mirror=True)

    def test_web_history_refreshes_a_rejected_cached_token(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.projects = []
        backend = self.manager.cloudcli
        backend.approval_token = 'expired.fixture.jwt'
        backend.approval_expires = time.monotonic()+60
        self.cloud.reject_web_token = backend.approval_token
        self.assertEqual(backend.desktop_history_index(mirror=True), {'projects':[], 'removedScopes':[]})
        self.assertEqual(len(self.cloud.logins),1)
        self.assertNotEqual(backend.approval_token,self.cloud.reject_web_token)

    def test_web_history_with_one_failed_project_preserves_the_old_index_entries(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.history_index_rows = []
        backend = self.manager.cloudcli
        good_project, failed_project, old_session = (str(uuid.uuid4()) for _ in range(3))
        old_scope = str(uuid.uuid5(gateway.IMPORTED_SESSION_NAMESPACE, f'{failed_project}/{old_session}'))
        self.cloud.projects = [{'projectId': item, 'displayName': 'Fixture', 'fullPath': str(self.project)}
                               for item in (good_project,failed_project)]
        with closing(sqlite3.connect(backend.path)) as db, db:
            db.execute('INSERT INTO desktop_web_history VALUES (?,?,?,?)',
                       (old_scope,failed_project,old_session,str(self.project)))
        request = backend.web_request
        def flaky(method, path, *args, **kwargs):
            if failed_project in path:
                raise gateway.CloudCliError('Fixture project unavailable',502)
            return request(method,path,*args,**kwargs)
        with patch.object(backend,'web_request',side_effect=flaky):
            with self.assertRaises(gateway.CloudCliError):
                backend.desktop_history_index(mirror=True)
            result = backend.desktop_history_index(mirror=True,allow_partial=True)
            self.assertTrue(result['partial'])
            self.assertEqual([row['id'] for row in result['projects']],[good_project])
            self.assertEqual(result['removedScopes'],[])
        self.assertIn(old_scope,backend.desktop_history_index(mirror=True,allow_partial=True)['removedScopes'])

    def test_imported_web_session_appends_to_original_and_never_falls_back(self):
        self.enable_cloudcli_web_fixture()
        self.manager.restore_desktop_history = True
        backend = self.manager.cloudcli
        backend.device = {'id': CLIENT_ID, 'platform': 'macos', 'hostname': 'Mac',
                          'alias': 'desk-mac', 'command': 'ssh desk-mac'}
        project_id = str(uuid.uuid4())
        cloud_session = str(uuid.uuid4())
        scope = str(uuid.uuid5(gateway.IMPORTED_SESSION_NAMESPACE, f'{project_id}/{cloud_session}'))
        self.cloud.projects = [{'projectId': project_id, 'displayName': 'Original', 'fullPath': str(self.project)}]
        self.cloud.existing_session = {
            'sessionId': cloud_session, 'provider': 'claude', 'isArchived': False,
            'project': {'projectId': project_id, 'fullPath': str(self.project), 'isArchived': False},
        }
        backend.project_bindings = lambda: [
            {'project_id': project_id, 'directory': '/Users/example/Work', 'path': str(self.project)},
        ]
        links = backend.path.parent / gateway.IMPORTED_SESSIONS_FILE
        links.write_text(json.dumps({scope: {'project': project_id, 'session': cloud_session}}))
        payload = conversation('unused', messages=[
            {'role': 'user', 'content': 'This was sent on the web.'},
            {'role': 'assistant', 'content': 'An older reply.'},
            {'role': 'user', 'content': 'This was sent from Desktop.'},
        ])
        commands = []

        def open_socket(*_args, **_kwargs):
            def send(command):
                commands.append(command)
                sock.events = iter([
                    {'kind': 'text', 'role': 'assistant', 'content': 'Same conversation.', 'sessionId': cloud_session},
                    {'kind': 'complete', 'exitCode': 0, 'sessionId': cloud_session},
                ])
            sock = ChatSocketFixture(send)
            return sock

        with patch.object(gateway, 'cloudcli_websocket', return_value=(open_socket, OSError)):
            self.cloud.running_since = 123
            self.assertEqual(self.request(payload, session=scope)[0], 409)
            self.cloud.running_since = None
            self.cloud.existing_session['project']['isArchived'] = True
            self.assertEqual(self.request(payload, session=scope)[0], 409)
            self.cloud.existing_session['project']['isArchived'] = False
            status, reply = self.request(payload, session=scope)
            self.assertEqual(status, 200, reply)
            self.assertIn('Same conversation.', json.dumps(reply))
            self.assertEqual(self.request(payload, session=scope), (status, reply))
            follow_up = conversation('unused', messages=[
                *payload['messages'], {'role': 'assistant', 'content': reply['content']},
                {'role': 'user', 'content': 'Another Desktop message.'},
            ])
            self.assertEqual(self.request(follow_up, session=scope)[0], 200)
            links.unlink()
            removed = conversation('unused', messages=[
                *payload['messages'][:-1], {'role': 'user', 'content': 'Try after removing the mapping.'},
            ])
            self.assertEqual(self.request(removed, session=scope)[0], 409)
        self.assertEqual([(entry['type'], entry['sessionId'], entry['content']) for entry in commands], [
            ('chat.send', cloud_session, 'This was sent from Desktop.'),
            ('chat.send', cloud_session, 'Another Desktop message.'),
        ])
        self.assertEqual(self.cloud.created_sessions, [])
        self.assertEqual(self.cloud.registered_projects, [])
        self.assertEqual(self.cloud.requests, [])

    def test_grouped_chat_keeps_its_project_when_resumed_after_gateway_restart(self):
        first = conversation('First task', system=desktop_environment('/Users/example/First'))
        status, response = self.request(first)
        self.assertEqual(status, 200)
        project = Path(self.cloud.requests[0][2]['projectPath'])
        self.assertEqual(project.name, 'First')

        self.start_gateway()
        continuation = [*first['messages'], {'role': 'assistant', 'content': response['content']},
                        {'role': 'user', 'content': 'Follow up'}]
        self.cloud.reply = (200, cloud_turn('Continued'))
        follow_up = conversation('unused', messages=continuation,
                                 system=desktop_environment('/Users/example/Different'))
        self.assertEqual(self.request(follow_up)[0], 200)
        self.assertEqual(len(self.cloud.requests), 2)
        resumed_task = self.cloud.requests[1][2]
        self.assertEqual(resumed_task['sessionId'], CLOUD_SESSION)
        self.assertEqual(resumed_task['projectPath'], str(project))
        self.assertNoNativeFallback()

    def test_upgraded_gateway_resumes_preexisting_session_in_original_project(self):
        history = [{'role': 'user', 'content': 'Earlier task'},
                   {'role': 'assistant', 'content': [{'type': 'text', 'text': 'Earlier reply'}]}]
        old_identity = {**self.config, 'hostControl': None,
                        'apiKey': hashlib.sha256(API_KEY.encode()).hexdigest()}
        namespace = hashlib.sha256(json.dumps(old_identity, sort_keys=True).encode()).hexdigest() + ':' + self.session
        self.working_state = self.home / 'older-bridge'
        self.working_state.mkdir()
        with closing(sqlite3.connect(self.working_state/'cloudcli-history.sqlite3')) as db, db:
            db.execute('CREATE TABLE sessions (scope TEXT NOT NULL, history TEXT NOT NULL, '
                       'session TEXT NOT NULL, created REAL NOT NULL, PRIMARY KEY (scope, history))')
            db.execute('INSERT INTO sessions VALUES (?, ?, ?, ?)', (
                namespace, gateway.history_signature(history, 'cloudcli'), CLOUD_SESSION, time.time(),
            ))

        self.start_gateway()
        messages = history + [{'role': 'user', 'content': 'Later task'}]
        follow_up = conversation('unused', messages=messages,
                                 system=desktop_environment('/Users/example/New'))
        self.assertEqual(self.request(follow_up)[0], 200)
        self.assertEqual(len(self.cloud.requests), 1)
        resumed_task = self.cloud.requests[0][2]
        self.assertEqual(resumed_task['sessionId'], CLOUD_SESSION)
        self.assertEqual(resumed_task['projectPath'], str(self.project))
        self.assertNoNativeFallback()

    def test_models_and_auth_do_not_contact_cloud_or_native_cli(self):
        status, listing = self.request(path='/v1/models')
        self.assertEqual(status, 200)
        self.assertEqual([item['id'] for item in listing['data']], [MODEL])
        self.assertEqual(self.request(conversation('fixture'), token='wrong')[0], 401)
        self.assertFalse(self.cloud.requests)
        self.assertFalse(self.cloud.model_requests)
        self.assertFalse(self.cloud.logins)
        self.assertNoNativeFallback()

    def test_catalog_only_advertises_verified_effort_for_an_allowed_model(self):
        self.config['desktopQuestions'] = {'username': 'fixture-user', 'password': 'fixture-password'}
        self.cloud.model_options = [
            {'value': 'haiku', 'label': 'Alias should not be assigned', 'resolvedModel': MODEL,
             'effort': {'values': [{'value': 'max'}]}},
            {'value': MODEL, 'label': 'Fixture Haiku', 'effort': {'values': [
                {'value': 'medium'}, {'value': 'low'}, {'value': 'ultracode'}, {'value': 'medium'},
            ]}},
            {'value': 'claude-fable-5-1', 'label': 'Additional provider model'},
        ]
        self.save_config()
        self.start_gateway()
        status, models = self.request(path='/v1/models')
        self.assertEqual(status, 200)
        options = {row['id']: row for row in models['data']}
        self.assertEqual(set(options), {'haiku', MODEL, 'claude-fable-5-1'})
        self.assertEqual(options[MODEL]['display_name'], 'Fixture Haiku')
        self.assertEqual(options[MODEL]['supported_effort_levels'], ['low', 'medium', 'ultracode'])
        restricted = self.manager.cloudcli.catalog(allowed_models=[MODEL])
        self.assertEqual([row['id'] for row in restricted['data']], [MODEL])
        self.assertEqual(self.request(path='/v1/models'), (200, models))
        self.assertFalse(self.cloud.requests)
        self.assertEqual(self.cloud.model_requests, ['Bearer fixture.web.token'])
        self.assertNoNativeFallback()

    def test_configured_gateway_exposes_cloudcli_effort_controls_without_changing_routes(self):
        self.config['desktopQuestions'] = {'username': 'fixture-user', 'password': 'fixture-password'}
        effort = {'values': [{'value': level} for level in ('low', 'medium', 'high', 'xhigh', 'max', 'ultracode')]}
        self.cloud.model_options = [
            {'value': name, 'label': name, 'effort': effort}
            for name in ('default', 'best', 'fable', 'sonnet', 'sonnet[1m]', 'opus', 'opusplan')
        ] + [{'value': 'haiku', 'label': 'Haiku'}, {'value': 'vendor/unknown', 'effort': effort}]
        concrete = {'default': 'claude-opus-5-5', 'fable': 'claude-fable-5-2',
                    'sonnet': 'claude-sonnet-5-5', 'opus': 'claude-opus-5-5', 'haiku': MODEL}
        self.native_catalog.return_value = gateway.model_catalog([
            {'value': name, 'resolvedModel': model, 'supportedEffortLevels': ['low', 'high']}
            for name, model in concrete.items()
        ], self.home, include_options=True)
        self.save_config()
        self.start_gateway()
        with patch.object(gateway, '_native_catalog_expires', 0.0), patch.object(gateway, '_native_catalog_options', {}):
            status, catalog = self.request(path='/v1/models')
            self.assertEqual(status, 200)
            rows = {row['id']: row for row in catalog['data']}
            for model, resolved in {**concrete, 'best': concrete['fable'], 'opusplan': concrete['sonnet']}.items():
                if model == 'haiku':
                    self.assertEqual(rows[model]['supported_effort_levels'], [])
                    self.assertNotIn('behaves_as', rows[model])
                else:
                    self.assertEqual(rows[model]['behaves_as'], resolved)
                    self.assertEqual(rows[model]['supported_effort_levels'], [level['value'] for level in effort['values']])
            self.assertEqual(rows['sonnet']['desktop_model_id'], 'safecode-cloudcli-sonnet')
            self.assertTrue(rows['sonnet']['supports_1m'])
            self.assertNotIn('behaves_as', rows['vendor/unknown'])
            self.assertEqual([row['id'] for row in self.manager.cloudcli.catalog(['sonnet', 'sonnet[1m]'])['data']],
                             ['sonnet'])
        self.native_catalog.assert_called_once()
        self.native_turn.assert_not_called()
        self.assertFalse(self.cloud.requests)

        status, _ = self.request(conversation('Fixture', model='safecode-cloudcli-sonnet[1m]',
                                              output_config={'effort': 'xhigh'}))
        self.assertEqual(status, 200)
        task = self.cloud.requests[-1][2]
        self.assertEqual((task['model'], task['effort']), ('sonnet[1m]', 'xhigh'))

    def use_automatic_models(self, *, web_catalog=False):
        project = self.home / gateway.DEFAULT_CLOUDCLI_PROJECT
        project.mkdir(parents=True, exist_ok=True)
        self.config.update(projectPath=str(project), models=list(gateway.DEFAULT_CLOUDCLI_MODELS))
        if web_catalog:
            self.config['desktopQuestions'] = {'username': 'fixture-user', 'password': 'fixture-password'}
        self.save_config()
        self.start_gateway()
        self.use_patch(patch.object(gateway, '_native_catalog_expires', 0.0))
        self.use_patch(patch.object(gateway, '_native_catalog_options', {}))

    def test_automatic_agent_key_gateway_discovers_native_models_and_selectors(self):
        self.use_automatic_models()
        opus, fable = 'claude-opus-5-5', 'claude-fable-5-1'
        self.native_catalog.return_value = gateway.model_catalog([
            {'value': 'default', 'displayName': 'Default (recommended)'},
            {'value': 'best', 'displayName': 'Best available'},
            {'value': 'opusplan', 'displayName': 'Opus Plan'},
            {'value': 'fable', 'resolvedModel': fable, 'displayName': 'Fable',
             'supportedEffortLevels': ['low', 'high', 'max']},
            {'value': 'opus[1m]', 'resolvedModel': opus+'[1m]', 'displayName': 'Opus (1M context)'},
            {'value': 'opus', 'resolvedModel': opus, 'displayName': 'Opus', 'supportedEffortLevels': ['high', 'xhigh']},
        ], self.home, include_options=True)

        status, catalog = self.request(path='/v1/models')
        self.assertEqual(status, 200)
        models = {row['id']: row for row in catalog['data']}
        self.assertEqual(list(models)[:3], ['default', 'best', 'opusplan'])
        self.assertTrue(models['opus']['supports_1m'])
        self.assertTrue(models[opus]['supports_1m'])
        self.assertEqual(models['fable']['behaves_as'], fable)
        self.assertEqual(models['fable']['supported_effort_levels'], ['low', 'high', 'max'])
        self.assertIn(fable, models)
        self.assertEqual(self.manager.cloudcli.resolve_model(fable)[0], 'fable')
        self.assertEqual(self.manager.cloudcli.resolve_model(opus, True)[0], 'opus[1m]')
        self.assertEqual(self.request(conversation('Fixture', model='opusplan'))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['model'], 'opusplan')
        self.native_catalog.assert_called_once()
        self.native_turn.assert_not_called()

        self.native_catalog.return_value = {'data': [{'id': opus}]}
        with patch.object(gateway, '_native_catalog_expires', 0.0):
            status, catalog = self.request(path='/v1/models')
            self.assertEqual(status, 200)
            self.assertEqual([row['id'] for row in catalog['data']], [opus])
            self.assertEqual(self.request(conversation('Unavailable fixture', model=fable))[0], 404)

    def test_automatic_gateway_mirrors_cloudcli_choices_and_effort(self):
        self.use_automatic_models(web_catalog=True)
        choices = [
            ('default', 'Default (recommended)'), ('best', 'Best available'), ('fable', 'Fable 5'),
            ('sonnet', 'Sonnet'), ('sonnet[1m]', 'Sonnet (1M context)'),
            ('opus', 'Opus'), ('opus[1m]', 'Opus (1M context)'),
            ('haiku', 'Haiku'), ('opusplan', 'Opus Plan'), ('vendor/custom.model', 'Custom Model'),
        ]
        efforts = [{'value': effort} for effort in ('low', 'medium', 'high', 'xhigh', 'max', 'ultracode')]
        self.cloud.model_options = [{'value': model, 'label': label, 'effort': {'values': efforts}}
                                    for model, label in choices]
        self.native_catalog.return_value = {'data': []}

        status, catalog = self.request(path='/v1/models')
        self.assertEqual(status, 200)
        models = {row['id']: row for row in catalog['data']}
        self.assertEqual(list(models)[:8], ['default','best','fable','sonnet','opus','haiku','opusplan','vendor/custom.model'])
        self.assertTrue(models['opus']['supports_1m'])
        self.assertTrue(models['sonnet']['supports_1m'])
        self.assertEqual(models['opus']['supported_effort_levels'], [entry['value'] for entry in efforts])
        self.assertEqual(models['best']['desktop_model_id'], 'safecode-cloudcli-best')
        self.assertEqual(models['opus']['desktop_ultracode_model_id'], 'safecode-ultracode/opus')
        self.assertTrue(models['opus']['ultracode_supports_1m'])

        for model, beta, effort, expected, forwarded_effort in (
                ('safecode-cloudcli-default', None, 'default', 'default', None),
                ('safecode-cloudcli-best', None, 'default', 'best', None),
                ('safecode-cloudcli-opusplan', None, 'medium', 'opusplan', 'medium'),
                ('safecode-ultracode/opus', 'context-1m-2025-08-07', 'xhigh', 'opus[1m]', 'ultracode'),
                ('opus', None, 'ultracode', 'opus', 'ultracode'),
                ('safecode-cloudcli-sonnet[1m]', None, 'max', 'sonnet[1m]', 'max'),
                ('vendor/custom.model', None, 'high', 'vendor/custom.model', 'high')):
            with self.subTest(model=model):
                status, _ = self.request(conversation('Fixture', model=model, output_config={'effort':effort}),
                                         session=str(uuid.uuid4()), beta=beta)
                self.assertEqual(status, 200)
                task = self.cloud.requests[-1][2]
                self.assertEqual(task['model'], expected)
                self.assertEqual(task.get('effort'), forwarded_effort)
        self.native_turn.assert_not_called()
        self.assertEqual(self.cloud.model_requests, ['Bearer fixture.web.token'])

    def test_custom_only_cloudcli_list_does_not_expose_native_choices(self):
        self.use_automatic_models(web_catalog=True)
        self.cloud.custom_models_only = True
        self.cloud.model_options = [{'value': 'company/only-model[1m]', 'label': 'Company 1M'}]
        status, catalog = self.request(path='/v1/models')
        self.assertEqual(status, 200)
        self.assertEqual([row['id'] for row in catalog['data']], ['company/only-model[1m]'])
        self.assertEqual(self.request(conversation('Unavailable', model='claude-opus-5-5'))[0], 404)
        self.assertEqual(self.request(conversation('Unsupported effort', model='company/only-model',
            output_config={'effort':'ultracode'}))[0], 400)
        self.assertEqual(self.request(conversation('Allowed', model='company/only-model'))[0], 200)
        self.assertEqual([request[2]['model'] for request in self.cloud.requests], ['company/only-model[1m]'])
        self.assertNoNativeFallback()

    def test_web_desktop_catalog_replaces_rows_names_and_order_on_every_fetch(self):
        self.use_automatic_models(web_catalog=True)
        effort = {'values': [{'value': 'medium'}, {'value': 'max'}, {'value': 'ultracode'}]}
        self.cloud.model_options = [
            {'value': 'sonnet', 'label': 'Sonnet', 'effort': effort},
            {'value': 'sonnet[1m]', 'label': 'Sonnet (1M context)', 'effort': effort},
            {'value': 'opus', 'label': 'Opus'},
        ]
        _, first = self.request(path='/v1/models?catalog=web')
        self.assertEqual([(row['id'], row['display_name']) for row in first['data']],
                         [('sonnet', 'Sonnet'), ('sonnet[1m]', 'Sonnet (1M context)'), ('opus', 'Opus')])
        base, extended, _ = first['data']
        self.assertNotIn('desktop_ultracode_model_id', base)
        self.assertNotIn('supports_1m', base)
        self.assertEqual(extended['supported_effort_levels'], ['medium', 'max'])
        status, _ = self.request(conversation('Fixture', model=extended['desktop_model_id'],
                                             output_config={'effort': 'medium'}))
        self.assertEqual(status, 200)
        self.assertEqual((self.cloud.requests[-1][2]['model'], self.cloud.requests[-1][2]['effort']),
                         ('sonnet[1m]', 'medium'))

        self.cloud.model_options = [
            {'value': 'haiku', 'label': 'Haiku'},
            {'value': 'sonnet', 'label': 'Sonnet Latest', 'effort': effort},
        ]
        _, second = self.request(path='/v1/models?catalog=web')
        self.assertEqual([(row['id'], row['display_name']) for row in second['data']],
                         [('haiku', 'Haiku'), ('sonnet', 'Sonnet Latest')])
        self.assertEqual(len(self.cloud.model_requests), 2)

    def test_extended_context_is_opt_in_and_keeps_existing_session_routing(self):
        opus = 'claude-opus-5-5'
        self.config['models'].append(opus)
        self.save_config()
        self.start_gateway()
        beta = 'context-1m-2025-08-07'
        self.assertEqual(self.request(conversation('Attempt 1M before enable', model=opus), beta=beta)[0], 400)
        self.assertFalse(self.cloud.requests)
        first = conversation('Start a conversation', model=opus)
        status, reply = self.request(first)
        self.assertEqual(status, 200)
        identity = self.manager.cloudcli.identity
        self.config['extendedContextModels'] = [opus]
        self.save_config()
        self.start_gateway()
        self.assertEqual(self.manager.cloudcli.identity, identity)
        status, models = self.request(path='/v1/models')
        self.assertEqual(status, 200)
        self.assertEqual([(row['id'], row['supports_1m']) for row in models['data']], [(MODEL, False), (opus, True)])
        follow_up = conversation('unused', model=opus, messages=[
            *first['messages'], {'role': 'assistant', 'content': reply['content']},
            {'role': 'user', 'content': 'Continue with the extended window.'},
        ])
        self.assertEqual(self.request(follow_up, beta=beta)[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['model'], opus+'[1m]')
        self.assertEqual(self.request(conversation('Alternate extended request', model=opus+'[1m]'),
                                      session=str(uuid.uuid4()))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['model'], opus+'[1m]')
        self.assertEqual(self.request(conversation('Disallowed variant', model=MODEL+'[1m]'))[0], 400)
        self.assertEqual(len(self.cloud.requests), 3)
        self.assertNoNativeFallback()

    def test_cloudcli_reported_model_difference_is_visible(self):
        frames = cloud_turn()
        for event in frames:
            if event.get('role') == 'assistant':
                event['model'] = 'claude-sonnet-4-6'
        self.cloud.reply = (200, frames)
        status, response = self.request(conversation('Report the selected model.'))
        self.assertEqual(status, 200)
        self.assertIn('CloudCLI 报告本轮使用了其他模型', response['content'][0]['text'])
        self.assertIn('claude-sonnet-4-6', response['content'][0]['text'])

    def test_cloudcli_api_rejection_preserves_status_without_raw_detail(self):
        self.cloud.reply = (403, {'error': 'private cloud provider diagnostic'})
        status, response = self.request(conversation('fixture'))
        self.assertEqual(status, 403)
        self.assertNotIn('private cloud provider diagnostic', json.dumps(response))
        self.assertEqual(len(self.cloud.requests), 1)
        self.assertNoNativeFallback()

    def test_sse_error_or_disconnect_never_reruns_the_same_task(self):
        started = {'type': 'session-id', 'sessionId': CLOUD_SESSION}
        assistant = {'kind': 'text', 'role': 'assistant', 'content': 'Partial reply'}
        for suffix, result in [
            ('error', [{'kind': 'error', 'content': 'private detailed error'}]),
            ('interrupted stream', [assistant]),
        ]:
            with self.subTest(suffix=suffix):
                count_before = len(self.cloud.requests)
                self.cloud.reply = (200, [started, *result])
                payload = conversation(f'Run the fixture task once, case {suffix}.')
                status, response = self.request(payload)
                self.assertEqual(status, 502)
                self.assertNotIn('private detailed error', json.dumps(response))
                self.assertEqual(self.request(payload)[0], 409)
                self.assertEqual(len(self.cloud.requests), count_before + 1)
        self.assertNoNativeFallback()

    def test_interrupted_turn_can_be_edited_without_replaying_it(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.track_history = True
        first = conversation('First confirmed turn.')
        status, reply = self.request(first)
        self.assertEqual(status, 200)
        history = [*first['messages'], {'role': 'assistant', 'content': reply['content']}]
        broken = conversation('unused', stream=True, messages=[*history, {'role': 'user', 'content': 'Broken turn.'}])
        self.cloud.reply = (200, [{'type': 'session-id', 'sessionId': CLOUD_SESSION},
                                  {'kind': 'stream_delta', 'content': 'Partial reply.'}])
        self.cloud.turn_history_tail = [{'kind': 'tool_use', 'content': 'fixture'}] * 130
        status, interrupted = self.request(broken)
        self.assertEqual(status, 200)
        self.assertEqual(interrupted[-1]['type'], 'error')
        failed_anchor = [row for row in self.cloud.history if row.get('role') == 'user'][-1]['transcriptAnchorId']
        self.assertEqual(self.request(broken)[0], 409)
        self.assertEqual(len(self.cloud.requests), 2)

        actions = []
        events = [{'kind': 'text', 'role': 'assistant', 'sessionId': CLOUD_SESSION, 'content': 'Edited reply.'},
                  {'kind': 'complete', 'sessionId': CLOUD_SESSION, 'exitCode': 0}]
        replacement = {'role': 'user', 'content': 'Explicit replacement for broken turn.'}
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *args, **kwargs: ChatSocketFixture(actions.append, events), OSError)):
            status, response = self.request(conversation('unused', messages=[*history, replacement]))
        self.assertEqual(status, 200)
        self.assertIn('Edited reply.', response['content'][0]['text'])
        action, = actions
        self.assertEqual((action['type'], action['sessionId'], action['anchorId'], action['content']),
                         ('chat.edit-send', CLOUD_SESSION, failed_anchor, replacement['content']))
        self.assertEqual(len(self.cloud.requests), 2)

    def test_old_interrupted_checkpoint_recovers_only_its_proven_edit(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.track_history = True
        first = conversation('First confirmed turn.')
        status, reply = self.request(first)
        self.assertEqual(status, 200)
        prefix = [*first['messages'], {'role': 'assistant', 'content': reply['content']}]
        broken = conversation('unused', stream=True, messages=[*prefix, {'role': 'user', 'content': 'Previous task.'}])
        self.cloud.reply = (200, [{'type': 'session-id', 'sessionId': CLOUD_SESSION},
                                  {'kind': 'stream_delta', 'content': 'Partial reply.'}])
        self.assertEqual(self.request(broken)[1][-1]['type'], 'error')
        anchor = self.cloud.history[-1]['transcriptAnchorId']
        self.cloud.history.extend([{'kind': 'thinking', 'content': 'fixture'}] * 80)
        with closing(sqlite3.connect(self.manager.cloudcli.path)) as db, db:
            db.execute('UPDATE session_state SET tip_anchor=NULL WHERE session=?', (CLOUD_SESSION,))
            db.execute('DELETE FROM edit_turns WHERE anchor=?', (anchor,))
        self.assertEqual(self.request(broken)[0], 409)
        actions = []
        events = [{'kind': 'text', 'role': 'assistant', 'sessionId': CLOUD_SESSION, 'content': 'Edited reply.'},
                  {'kind': 'complete', 'sessionId': CLOUD_SESSION, 'exitCode': 0}]
        replacement = {'role': 'user', 'content': 'Replacement task.'}
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *args, **kwargs: ChatSocketFixture(actions.append, events), OSError)):
            self.assertEqual(self.request(conversation('unused', messages=[*prefix[:-1], replacement]))[0], 409)
            self.assertFalse(actions)
            self.assertEqual(self.request(conversation('unused', messages=[*prefix, replacement]))[0], 200)
        action, = actions
        self.assertEqual((action['type'], action['sessionId'], action['anchorId']),
                         ('chat.edit-send', CLOUD_SESSION, anchor))

    def test_desktop_compaction_checkpoint_without_web_account(self):
        first = conversation('Remember the green notebook.')
        status, reply = self.request(first)
        self.assertEqual(status, 200)
        history = [*first['messages'], {'role': 'assistant', 'content': reply['content']}]
        prompt = ('CRITICAL: Respond with TEXT ONLY. Do NOT call any tools.\n'
                  'Your task is to create a detailed summary of the conversation so far.\n'
                  'Return a <summary> block.')
        compact = conversation('unused', messages=[*history, {'role': 'user', 'content': prompt}])
        compact['system'] = [{'type': 'text', 'text': 'You are a helpful AI assistant tasked with summarizing conversations.'}]
        status, receipt = self.request(compact)
        self.assertEqual(status, 200)
        self.assertEqual(len(self.cloud.requests), 1)
        summary = receipt['content'][0]['text'].removeprefix('<summary>').removesuffix('</summary>')
        self.assertNotEqual(summary, receipt['content'][0]['text'])
        status, events = self.request({**compact, 'stream': True})
        self.assertEqual(status, 200)
        replay = gateway.StreamMessage()
        for event in events:
            replay.feed(event)
        self.assertEqual(replay.partial(), receipt['content'])
        self.assertEqual(len(self.cloud.requests), 1)
        wrapper = {'role': 'user', 'content': gateway.DESKTOP_COMPACT_PREFIX+'\n\nSummary:\n'+summary}
        follow = conversation('unused', messages=[wrapper, {'role':'user', 'content':'Which notebook?'}])
        self.assertEqual(self.request(follow, session=str(uuid.uuid4()))[0], 409)
        forged = [{**wrapper, 'content':wrapper['content']+' altered'}, follow['messages'][1]]
        self.assertEqual(self.request({**follow, 'messages':forged})[0], 409)
        merged = [{'role':'user', 'content':[{'type':'text', 'text':wrapper['content']},
                                             {'type':'text', 'text':'Which notebook?'}]}]
        status, _ = self.request({**follow, 'messages':merged})
        self.assertEqual(status, 200)
        self.assertEqual(len(self.cloud.requests), 2)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['message'], 'Which notebook?')
        self.assertEqual(self.request({**follow, 'messages':[wrapper, {'role':'user', 'content':'Stale?'}]})[0], 409)

    def test_native_agent_compaction_and_prefixed_followup(self):
        first = conversation('Remember the current project phase.')
        status, reply = self.request(first)
        self.assertEqual(status, 200)
        history = [*first['messages'], {'role': 'assistant', 'content': reply['content']}]
        prompt = ('CRITICAL: Respond with TEXT ONLY. Do NOT call any tools.\n'
                  'Your task is to create a detailed summary of the conversation so far.\n'
                  'REMINDER: Do NOT call any tools. Respond with plain text only — an <analysis> block '
                  'followed by a <summary> block. Tool calls will be rejected and you will fail the task.')
        compact = conversation('unused', messages=[*history, {'role':'user', 'content':prompt}])
        compact['system'] = [{'type':'text', 'text':'x-anthropic-billing-header: cc_version=1.0;'},
                             {'type':'text', 'text':'Main agent instructions'}]
        status, result = self.request(compact)
        self.assertEqual(status, 200)
        self.assertEqual(len(self.cloud.requests), 1)
        receipt = result['content'][0]['text'].removeprefix('<summary>').removesuffix('</summary>')
        self.assertIn('SafeCode checkpoint', receipt)
        follow = [{'role':'user', 'content':[
            {'type':'text', 'text':'<system-reminder>Current date</system-reminder>'},
            {'type':'text', 'text':gateway.DESKTOP_COMPACT_PREFIX+'\n\nSummary:\n'+receipt},
            {'type':'text', 'text':'Which phase?'}]}]
        self.assertEqual(self.request(conversation('unused', messages=follow))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['message'], 'Which phase?')

    def test_resume_existing_summary_after_native_blank_line_normalization(self):
        self.cloud.reply = (200, cloud_turn('<summary>Current phase: review.\n\n\n\nNext: release.</summary>'))
        self.assertEqual(self.request(conversation('Summarize our progress.'))[0], 200)
        wrapper = gateway.DESKTOP_COMPACT_PREFIX+'\n\nSummary:\nCurrent phase: review.\n\nNext: release.'
        follow = conversation('unused', messages=[{'role':'user', 'content':wrapper},
                                                  {'role':'user', 'content':'Which phase?'}])
        self.assertEqual(self.request(follow)[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_existing_confirmed_summary_resumes_without_web_account(self):
        self.cloud.reply = (200, cloud_turn('<summary>The notebook is green.</summary>'))
        status, _ = self.request(conversation('Summarize the notebook.'))
        self.assertEqual(status, 200)
        wrapper = {'role':'user', 'content':gateway.DESKTOP_COMPACT_PREFIX+'\n\nSummary:\nThe notebook is green.'}
        status, _ = self.request(conversation('unused', messages=[wrapper, {'role':'user', 'content':'Continue.'}]))
        self.assertEqual(status, 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_desktop_compaction_resumes_only_the_same_session_with_its_confirmed_summary(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.track_history = True
        summary = 'Remember SC214-COMPACT and the original work item.'
        self.cloud.reply = (200, cloud_turn('<analysis>Fixture</analysis>\n<summary>\n'+summary+'\n</summary>'))
        status, _ = self.request(conversation('Produce a summary for the Desktop compact command.'))
        self.assertEqual(status, 200)
        wrapper = (gateway.DESKTOP_COMPACT_PREFIX+'\n\n'
                   '<system-reminder>\n<tools-used-before-summary>Read</tools-used-before-summary>\n</system-reminder>\n\n'
                   '> **SafeCode** · 已接收任务\n\n'
                   'Summary:\n')
        context = {'role': 'user', 'content': wrapper+summary+'\n\nContinue the conversation.'}
        previous = {'role': 'assistant', 'content': 'Continue from the same task.'}
        latest = {'role': 'user', 'content': '<local-command-caveat>This ran in Claude Code.</local-command-caveat>\n'
                  '<command-name>/compact</command-name>\n<command-message>compact</command-message>\n'
                  '<command-args>Keep the marker.</command-args>\n'
                  '<local-command-stdout>Compacted</local-command-stdout>\nGive the original marker.'}
        good = conversation('unused', messages=[context, previous, latest])
        wrong = conversation('unused', messages=[{**context, 'content': wrapper+'Forged summary.'}, previous, latest])
        self.assertEqual(self.request(wrong)[0], 409)
        self.assertEqual(self.request(good, session=str(uuid.uuid4()))[0], 409)
        self.assertEqual(len(self.cloud.requests), 1)
        self.cloud.reply = (200, cloud_turn('SC214-COMPACT'))
        status, result = self.request(good)
        self.assertEqual(status, 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['message'], 'Give the original marker.')
        later = [*[context, previous, latest], {'role': 'assistant', 'content': result['content']},
                 {'role': 'user', 'content': 'Continue after the compact checkpoint.'}]
        self.assertEqual(self.request(conversation('unused', messages=later))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_interrupted_turn_can_continue_with_its_visible_partial_reply(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.track_history = True
        broken = conversation('Interrupted first task.', stream=True)
        self.cloud.reply = (200, [{'type': 'session-id', 'sessionId': CLOUD_SESSION},
                                  {'kind': 'stream_delta', 'content': 'Partial reply.'}])
        status, events = self.request(broken)
        self.assertEqual(status, 200)
        self.assertEqual(events[-1]['type'], 'error')
        stream = gateway.StreamMessage()
        for event in events[:-1]:
            stream.feed(event)
        self.cloud.reply = (200, cloud_turn('Continued after interruption.'))
        messages = [*broken['messages'], {'role': 'assistant', 'content': stream.partial()},
                    {'role': 'user', 'content': 'Continue the task without repeating the last action.'}]
        status, response = self.request(conversation('unused', messages=messages))
        self.assertEqual(status, 200)
        self.assertIn('Continued after interruption.', response['content'][0]['text'])
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_original_session_resumes_after_cloudcli_history_was_unavailable(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.track_history = True
        first = conversation('First confirmed task.')
        status, reply = self.request(first)
        self.assertEqual(status, 200)
        history = [*first['messages'], {'role': 'assistant', 'content': reply['content']}]
        broken = conversation('unused', stream=True,
                              messages=[*history, {'role': 'user', 'content': 'Interrupted task.'}])
        self.cloud.reply = (200, [{'type': 'session-id', 'sessionId': CLOUD_SESSION},
                                  {'kind': 'stream_delta', 'content': 'Partial reply.'}])
        backend = self.manager.cloudcli
        with patch.object(backend, 'history_users', side_effect=gateway.CloudCliError('CloudCLI 正在重启。')):
            status, events = self.request(broken)
        self.assertEqual(status, 200)
        self.assertEqual(events[-1]['type'], 'error')
        self.assertEqual(self.request(broken)[0], 409)
        continuation = conversation('unused', messages=[
            *broken['messages'], {'role': 'assistant', 'content': 'Partial reply.'},
            {'role': 'user', 'content': 'Continue from the saved progress.'}])
        with patch.object(backend, 'running_sessions', return_value=[{'sessionId': CLOUD_SESSION}]):
            self.assertEqual(self.request(continuation)[0], 409)
        with patch.object(backend, 'resolve_turn_anchor', return_value=None):
            self.assertEqual(self.request(continuation)[0], 409)
        self.assertEqual(len(self.cloud.requests), 2)

        self.cloud.reply = (200, cloud_turn('Continued in the original session.'))
        status, response = self.request(continuation)
        self.assertEqual(status, 200, response)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['message'], 'Continue from the saved progress.')
        self.assertEqual(self.request(broken)[0], 409)
        self.assertEqual(len(self.cloud.requests), 3)

    def record_interruption_without_history(self):
        self.enable_cloudcli_web_fixture()
        self.manager.restore_desktop_history = True
        self.cloud.track_history = True
        first = conversation('First confirmed turn.')
        status, reply = self.request(first)
        self.assertEqual(status, 200)
        broken = conversation('unused', stream=True, messages=[
            *first['messages'], {'role': 'assistant', 'content': reply['content']},
            {'role': 'user', 'content': 'Interrupted turn.'}])
        self.cloud.reply = (200, [{'type': 'session-id', 'sessionId': CLOUD_SESSION},
                                  {'kind': 'stream_delta', 'content': 'Partial reply.'}])
        with patch.object(self.manager.cloudcli, 'history_users', side_effect=gateway.CloudCliError('CloudCLI 正在重启。')):
            status, events = self.request(broken)
        self.assertEqual(status, 200)
        self.assertEqual(events[-1]['type'], 'error')
        retry = conversation('unused', messages=[
            *broken['messages'], {'role': 'assistant', 'content': 'Partial reply.'},
            {'role': 'user', 'content': 'Continue after the interruption.'}])
        return broken, retry

    def restart_with_pending_turn(self, *, legacy=False, reviewed=False):
        if reviewed:
            self.manager.review_prompt = lambda text: 'Reviewed: '+text
        broken, retry = self.record_interruption_without_history()
        with closing(sqlite3.connect(self.manager.cloudcli.path)) as db, db:
            self.assertEqual(db.execute('DELETE FROM interrupted_continuations').rowcount, 1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM restart_turn_receipts').fetchone(), (1,))
            if legacy:
                db.execute('DELETE FROM restart_turn_receipts')
        self.start_gateway()
        self.manager.restore_desktop_history = True
        return broken, retry

    def test_restart_recovers_a_rewritten_turn_in_its_original_session(self):
        broken, retry = self.restart_with_pending_turn(reviewed=True)
        replacement = str(uuid.uuid4())
        self.assertEqual(self.request(broken, session=replacement)[0], 409)
        with patch.object(self.manager.cloudcli, 'running_sessions', return_value=[{'sessionId': CLOUD_SESSION}]):
            status, error = self.request(retry, session=replacement)
            self.assertEqual(status, 409)
            self.assertIn('原 CloudCLI 会话仍在运行', error['error']['message'])
        self.assertEqual(len(self.cloud.requests), 2)
        self.cloud.reply = (200, cloud_turn('Recovered on the original thread.'))
        status, reply = self.request(retry, session=replacement)
        self.assertEqual(status, 200, reply)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['message'], retry['messages'][-1]['content'])
        self.assertEqual(self.request(retry), (200, reply))
        self.assertEqual(self.request({**broken, 'output_config': {'effort': 'high'}})[0], 409)
        self.assertEqual(len(self.cloud.requests), 3)
        self.assertFalse(self.cloud.created_sessions)

    def test_restart_recovers_a_legacy_receipt_even_after_a_rejected_desktop_attempt(self):
        broken, retry = self.restart_with_pending_turn(legacy=True)
        retry['messages'].insert(-1, {'role': 'user', 'content': 'An earlier unsent attempt.'})
        self.cloud.reply = (200, cloud_turn('Recovered on the original thread.'))
        status, reply = self.request(retry)
        self.assertEqual(status, 200, reply)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['message'], retry['messages'][-1]['content'])
        self.assertEqual(self.request(broken)[0], 409)
        self.assertEqual(len(self.cloud.requests), 3)
        self.assertFalse(self.cloud.created_sessions)

    def legacy_background_restart(self):
        self.config['desktopQuestions'] = {'username': 'fixture-user', 'password': 'fixture-password'}
        self.save_config()
        self.start_gateway()
        backend = self.manager.cloudcli
        namespace = backend.identity+':'+self.session
        cutoff = int(time.time())-30
        marker = 'Continue the existing CloudCLI conversation. SafeCode checkpoint '+uuid.uuid4().hex+'.'
        pending = 'legacy-background-retry'
        with closing(sqlite3.connect(backend.path)) as db, db:
            db.execute('INSERT INTO sessions VALUES (?,?,?,?)',
                       (namespace, 'newer-desktop-checkpoint', CLOUD_SESSION, cutoff+2))
            db.execute('INSERT INTO session_state VALUES (?,?,?,?,?)',
                       (namespace, CLOUD_SESSION, MODEL, None, cutoff+2))
            db.execute('INSERT INTO desktop_followups VALUES (?,?,?,NULL)', (namespace, CLOUD_SESSION, cutoff))
            db.execute('INSERT INTO compact_receipts VALUES (?,?,?,?)',
                       (namespace, 'older-desktop-checkpoint', CLOUD_SESSION, marker))
            db.execute('INSERT INTO requests VALUES (?,?,NULL,?)', (pending, namespace, cutoff+3))
            db.execute('INSERT INTO request_operations VALUES (?,?,1)', (pending, pending))
        wrapper = gateway.DESKTOP_COMPACT_PREFIX+'\n\nSummary:\n'+marker
        history = [{'role': 'user', 'content': wrapper},
                   {'role': 'assistant', 'content': '> **SafeCode** · 已接收任务\n\n'}]
        events = (
            ('user', '<task-notification>Monitor ended.</task-notification>', -1),
            ('user', '(no content)', 1),
            ('assistant', 'Previously shown progress.', 2),
            ('assistant', 'No response requested.', 4),
            ('assistant', 'A progress update saved before the reboot.', 5),
        )
        self.cloud.history = [
            {'sessionId': CLOUD_SESSION, 'id': str(index), 'kind': 'text', 'role': role, 'content': text,
             'timestamp': datetime.fromtimestamp(cutoff+offset, timezone.utc).isoformat()}
            for index, (role, text, offset) in enumerate(events)
        ]
        return conversation('unused', messages=[*history, {'role': 'user', 'content': 'Progress?'}]), pending

    def test_restart_repairs_anchorless_background_after_a_scoped_compaction(self):
        retry, pending = self.legacy_background_restart()
        with patch.object(self.manager, 'review_prompt', side_effect=AssertionError('Local replay must not be reviewed.')):
            status, reply = self.request(retry)
            self.assertEqual(status, 200, reply)
            self.assertIn('A progress update saved before the reboot.', shown(reply['content']))
            self.assertNotIn('Previously shown progress.', shown(reply['content']))
            self.assertNotIn('No response requested.', shown(reply['content']))
            self.assertEqual(self.request(retry), (200, reply))
        self.assertFalse(self.cloud.requests)
        with closing(sqlite3.connect(self.manager.cloudcli.path)) as db:
            self.assertEqual(db.execute('SELECT pending FROM request_operations WHERE identity=?',
                                        (pending,)).fetchone(), (1,))
        follow = conversation('unused', messages=[
            *retry['messages'], {'role': 'assistant', 'content': reply['content']},
            {'role': 'user', 'content': 'Keep going on this conversation.'}])
        self.assertEqual(self.request(follow)[0], 200)
        request, = self.cloud.requests
        self.assertEqual(request[2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(request[2]['message'].split('\n\n',1)[0], 'Keep going on this conversation.')
        self.assertFalse(self.cloud.created_sessions)

    def test_restart_background_repair_requires_the_original_window_and_native_state(self):
        retry, _ = self.legacy_background_restart()
        self.assertEqual(self.request(retry, session=str(uuid.uuid4()))[0], 409)
        forged = {**retry, 'messages': [
            {**retry['messages'][0], 'content': retry['messages'][0]['content']+' altered'}, *retry['messages'][1:]]}
        self.assertEqual(self.request(forged)[0], 409)
        self.cloud.running_since = int(time.time()*1000)
        self.assertEqual(self.request(retry)[0], 409)
        self.cloud.running_since = None
        self.cloud.history[-1].update(role='user', content='A new task typed in the browser.')
        self.assertEqual(self.request(retry)[0], 409)
        self.assertFalse(self.cloud.requests)
        self.assertFalse(self.cloud.created_sessions)

    def test_restart_background_repair_can_sync_without_additional_native_text(self):
        retry, _ = self.legacy_background_restart()
        self.cloud.history.pop()
        status, reply = self.request(retry)
        self.assertEqual(status, 200, reply)
        self.assertIn('已恢复原 CloudCLI 会话', shown(reply['content']))
        self.assertFalse(self.cloud.requests)

    def test_restart_does_not_dispatch_after_completion_or_a_web_message(self):
        _, retry = self.restart_with_pending_turn()
        original_history = self.cloud.history[:]
        for row in ({'sessionId':CLOUD_SESSION, 'kind':'text', 'role':'assistant', 'content':'Finished in the browser.'},
                    cloud_user('A new message sent from the browser.')):
            with self.subTest(role=row['role']):
                self.cloud.history[:] = [*original_history, row]
                self.assertEqual(self.request(retry)[0], 409)
                self.assertEqual(len(self.cloud.requests), 2)
        self.assertFalse(self.cloud.created_sessions)

    def test_restart_rechecks_native_status_at_dispatch(self):
        _, retry = self.restart_with_pending_turn()
        running_sessions = [[], [], [{'sessionId': CLOUD_SESSION}]]
        with patch.object(self.manager.cloudcli, 'running_sessions', side_effect=running_sessions):
            status, error = self.request(retry)
        self.assertEqual(status, 409)
        self.assertIn('原 CloudCLI 会话仍在运行', error['error']['message'])
        self.assertEqual(len(self.cloud.requests), 2)
        self.cloud.reply = (200, cloud_turn())
        self.assertEqual(self.request(retry)[0], 200)
        self.assertEqual(len(self.cloud.requests), 3)

    def test_agent_status_holds_a_restart_until_the_original_session_is_idle(self):
        _, retry = self.restart_with_pending_turn()
        self.cloud.agent_caps = {'permissionModes': {'claude': ['default']}, 'sessionStatus': True}
        self.cloud.agent_status = dict(sessionId=CLOUD_SESSION, provider='claude', processing=True)
        self.manager.cloudcli.agent_features_until = 0
        status, error = self.request(retry)
        self.assertEqual(status, 409)
        self.assertIn('未重复发送', error['error']['message'])
        self.assertEqual(len(self.cloud.requests), 2)
        self.cloud.agent_status['processing'] = False
        self.cloud.reply = (200, cloud_turn())
        status, response = self.request(retry)
        self.assertEqual(status, 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['permissionMode'], 'default')
        self.assertEqual(self.request(retry), (status, response))
        self.assertEqual(len(self.cloud.requests), 3)

    def test_restart_checks_native_status_when_desktop_omits_the_failed_send(self):
        broken, retry = self.restart_with_pending_turn()
        retry['messages'] = [*broken['messages'][:-1], retry['messages'][-1]]
        with patch.object(self.manager.cloudcli, 'running_sessions', return_value=[{'sessionId': CLOUD_SESSION}]):
            status, error = self.request(retry)
        self.assertEqual(status, 409)
        self.assertIn('原 CloudCLI 会话仍在运行', error['error']['message'])
        self.assertEqual(len(self.cloud.requests), 2)
        self.cloud.reply = (200, cloud_turn())
        self.assertEqual(self.request(retry)[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(len(self.cloud.requests), 3)

    def test_retry_with_a_new_desktop_id_writes_to_the_interrupted_cloudcli_session(self):
        broken, retry = self.record_interruption_without_history()
        replacement = str(uuid.uuid4())
        self.assertEqual(self.request(broken, session=replacement)[0], 409)
        self.assertEqual(len(self.cloud.requests), 2)
        with patch.object(self.manager.cloudcli, 'running_sessions', return_value=[{'sessionId': CLOUD_SESSION}]):
            self.assertEqual(self.request(retry, session=replacement)[0], 409)
        self.assertEqual(len(self.cloud.requests), 2)

        self.cloud.reply = (200, cloud_turn('Reply in the original session.'))
        backend = self.manager.cloudcli
        history_users = backend.history_users
        interrupted_views = []

        def delayed_history(session, **kwargs):
            rows = history_users(session, **kwargs)
            if kwargs.get('since') is not None and not interrupted_views:
                interrupted_views.append(session)
                return rows[:-1]
            return rows

        with patch.object(backend, 'history_users', side_effect=delayed_history):
            status, reply = self.request(retry, session=replacement)
        self.assertEqual(status, 200, reply)
        self.assertEqual(interrupted_views, [CLOUD_SESSION])
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['message'], 'Continue after the interruption.')
        self.assertEqual(self.cloud.history[-1]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.request(retry, session=replacement), (200, reply))
        self.assertEqual(self.request(retry), (200, reply))
        second_replacement = str(uuid.uuid4())
        self.assertEqual(self.request(retry, session=second_replacement), (200, reply))
        self.assertEqual(len(self.cloud.requests), 3)
        self.assertFalse(self.cloud.created_sessions)
        later = conversation('unused', messages=[*retry['messages'], {'role':'assistant','content':reply['content']},
                                                {'role':'user','content':'Follow up after that reply.'}])
        self.assertEqual(self.request(later, session=second_replacement)[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_retry_copies_context_only_after_the_original_session_is_missing(self):
        _, retry = self.record_interruption_without_history()
        replacement = str(uuid.uuid4())
        backend = self.manager.cloudcli
        web_request = backend.web_request
        source_url = '/api/providers/sessions/'+CLOUD_SESSION
        web_error = gateway.CloudCliError('CloudCLI 暂时无法查询历史。',503)

        def lookup(method, path, *args, **kwargs):
            if path == source_url or path.startswith(source_url+'/messages?'):
                raise web_error
            return web_request(method, path, *args, **kwargs)

        with patch.object(backend, 'web_request', side_effect=lookup):
            self.assertEqual(self.request(retry, session=replacement)[0], 503)
            self.assertEqual(len(self.cloud.requests), 2)
            web_error = gateway.CloudCliSessionMissing('此 CloudCLI 会话已不存在。',404)
            new_session = str(uuid.uuid4())
            self.cloud.reply = (200, cloud_turn('Reply after recovering the context.',session_id=new_session))
            status, result = self.request(retry, session=replacement)
        self.assertEqual(status, 200, result)
        outgoing = self.cloud.requests[-1][2]
        self.assertNotIn('sessionId', outgoing)
        self.assertIn('Continue after the interruption.', outgoing['message'])
        self.assertIn('Interrupted turn.', outgoing['message'])
        self.assertEqual(len(self.cloud.requests), 3)

    def test_upstream_error_is_not_treated_as_assistant_text(self):
        events = cloud_turn('API Error: 400 private provider detail')
        next(event for event in events if event.get('role') == 'assistant')['isApiErrorMessage'] = True
        self.cloud.reply = (200, events)
        status, response = self.request(conversation('Return the answer'))
        self.assertEqual(status, 400)
        self.assertNotIn('private provider detail', json.dumps(response))
        self.assertEqual(len(self.cloud.requests), 1)
        self.assertNoNativeFallback()

    def test_successful_display_text_can_start_with_an_error_heading(self):
        text = 'API Error: 503 is the heading of the requested example.'
        self.cloud.reply = (200, cloud_turn(text))
        for stream in (False, True):
            status, reply = self.request(conversation('Print the example.', stream=stream), session=str(uuid.uuid4()))
            self.assertEqual(status, 200, reply)
            self.assertIn(text, json.dumps(reply))

    def test_rejected_agent_request_can_be_retried(self):
        payload = conversation('Write a greeting.')
        self.cloud.reply = (429, {'message': 'No native task started.'})
        self.assertEqual(self.request(payload)[0], 429)
        self.cloud.reply = (200, cloud_turn('Retry succeeded.'))
        status, reply = self.request(payload)
        self.assertEqual(status, 200, reply)
        self.assertIn('Retry succeeded.', reply['content'][0]['text'])
        self.assertEqual(self.request(payload), (200, reply))
        self.assertEqual(len(self.cloud.requests), 2)

    def test_model_or_effort_change_does_not_replay_a_different_answer(self):
        opus = 'claude-opus-5-5'
        self.config['models'].append(opus)
        self.save_config()
        self.start_gateway()
        history = 'Write one short fixture line.'
        for model, effort in ((MODEL, 'medium'), (opus, 'medium'), (opus, 'high')):
            self.cloud.reply = (200, cloud_turn(f'Used {model} with {effort}.'))
            payload = conversation(history, model=model, output_config={'effort': effort})
            status, reply = self.request(payload)
            self.assertEqual(status, 200, reply)
            self.assertEqual(reply['model'], model)
            self.assertIn(f'Used {model} with {effort}.', reply['content'][0]['text'])
        self.assertEqual([(entry[2]['model'], entry[2]['effort']) for entry in self.cloud.requests],
                         [(MODEL, 'medium'), (opus, 'medium'), (opus, 'high')])

    def test_unknown_outcome_blocks_duplicate_even_with_new_effort_after_restart(self):
        payload = conversation('Run the fixture once.')
        self.cloud.reply = (502, {'message': 'The native execution state is unknown.'})
        self.assertEqual(self.request(payload)[0], 502)
        self.start_gateway()
        self.cloud.reply = (200, cloud_turn('A duplicate would have run.'))
        changed = {**payload, 'output_config': {'effort': 'high'}}
        self.assertEqual(self.request(changed)[0], 409)
        self.assertEqual(len(self.cloud.requests), 1)

    def test_private_config_is_required_before_starting(self):
        self.config_path.chmod(0o644)
        with self.assertRaises(gateway.GatewayError) as rejected:
            gateway.Manager(self.working_state, {'token': DESKTOP_TOKEN, 'instance': 'fixture'})
        self.assertEqual(rejected.exception.status, 503)
        self.assertNotIn(API_KEY, str(rejected.exception))
        self.assertFalse(self.cloud.requests)
        self.assertNoNativeFallback()

    def test_workspace_target_requires_ssh_binding_and_cloudcli_mcp_registration(self):
        workspace = '/Users/example/Work'
        self.config['hostControl'] = {'clientId': CLIENT_ID, 'workspace': workspace, 'deviceName': 'Example Mac'}
        self.save_config()
        self.start_gateway()
        payload = conversation('List the example files.', system=desktop_environment(workspace),
                               projectPath='/client/supplied/path',
                               hostControl={'workspace': '/client/supplied/path'})
        self.assertEqual(self.request(payload)[0], 409)
        self.assertFalse(self.cloud.requests)

        ssh = self.home / '.ssh/safe-code-host' / CLIENT_ID / 'config'
        ssh.parent.mkdir(parents=True, mode=0o700)
        ssh.write_text('# Safe Code host bridge ' + CLIENT_ID + '\n')
        ssh.chmod(0o600)
        self.assertEqual(self.request(payload)[0], 409)
        self.assertFalse(self.cloud.requests)

        bridge = self.home / 'host_mcp_fixture.py'
        bridge.touch()
        self.use_patch(patch.object(gateway, 'CLOUDCLI_MCP_SCRIPT', str(bridge)))
        mcp_servers = {
            'safecode_host': {
                'type': 'stdio',
                'command': '/usr/bin/python3',
                'args': ['-I', '-B', str(bridge), '--client-id', CLIENT_ID, '--workspace', workspace],
            },
        }
        native_config = self.home / '.claude.json'
        native_config.write_text(json.dumps({
            'claudeProjects': {str(self.project): {'mcpServers': mcp_servers}},
        }))
        native_config.chmod(0o600)

        self.assertEqual(self.request(payload)[0], 200)
        self.assertEqual(len(self.cloud.requests), 1)
        task = self.cloud.requests[0][2]
        self.assertEqual(task['projectPath'], str(self.project))
        self.assertIn(workspace, task['message'])
        self.assertIn('Example Mac', task['message'])
        self.assertIn('List the example files.', task['message'])
        self.assertNotIn('/client/supplied/path', json.dumps(task))
        self.assertNotIn(CLIENT_ID, json.dumps(task))
        self.assertNoNativeFallback()

        # A sibling is a distinct group and cannot inherit this Mac connection's workspace.
        self.session = str(uuid.uuid4())
        outside = conversation('Different project.', system=desktop_environment('/Users/example/Work-Other'))
        self.assertEqual(self.request(outside)[0], 200)
        task = self.cloud.requests[1][2]
        self.assertEqual(Path(task['projectPath']).name, 'Work-Other')
        self.assertNotIn(workspace, task['message'])
        self.assertNotIn(task['projectPath'], json.loads(native_config.read_text())['claudeProjects'])
        self.assertFalse((Path(task['projectPath']) / '.mcp.json').exists())

        self.session = str(uuid.uuid4())
        child = workspace + '/Notes'
        self.assertEqual(self.request(conversation('Child project.', system=desktop_environment(child)))[0], 200)
        task = self.cloud.requests[2][2]
        self.assertEqual(Path(task['projectPath']).name, 'Notes')
        self.assertIn(child, task['message'])
        settings_file = Path(task['projectPath']) / '.mcp.json'
        self.assertEqual(json.loads(settings_file.read_text()), {'mcpServers': {'safecode_host': {
            'type': 'stdio',
            'command': '/usr/bin/python3',
            'args': ['-I', '-B', str(bridge), '--client-id', CLIENT_ID, '--workspace', child, '--managed-project'],
        }}})

    def test_adaptive_workspaces_use_the_selected_folder_and_drop_legacy_fallback(self):
        desktop = '/Users/example/Desktop'
        work = '/Users/example/Work'
        test_folder = '/Users/example/cloudcli-test'
        self.config['hostControl'] = {'clientId': CLIENT_ID, 'workspace': test_folder}
        self.save_config()
        self.start_gateway()
        old_namespace = self.manager.cloudcli.identity
        self.config['hostControl']['projectWorkspaces'] = [desktop, work]
        self.save_config()
        bridge = self.home/'host_mcp_fixture.py'
        bridge.touch()
        self.use_patch(patch.object(gateway, 'CLOUDCLI_MCP_SCRIPT', str(bridge)))
        ssh = self.home/'.ssh/safe-code-host'/CLIENT_ID/'config'
        ssh.parent.mkdir(parents=True)
        ssh.write_text('# Safe Code host bridge '+CLIENT_ID+'\n')
        self.start_gateway()
        self.assertEqual(self.manager.cloudcli.identity, old_namespace)
        entry = self.manager.cloudcli.host_tool_entry(desktop)
        entry['args'].append('--managed-project')
        (self.home/'.claude.json').write_text(json.dumps({
            'claudeProjects': {str(self.project): {'mcpServers': {'safecode_host': entry}}},
        }))
        for number, (cwd, expected) in enumerate(((desktop, desktop), (work+'/Notes', work+'/Notes'),
                                                   (test_folder, None), (None, None), ('/vm/mount/Desktop', desktop))):
            self.session = str(uuid.uuid4())
            self.cloud.reply = (200, cloud_turn(session_id=f'cloudcli-adaptive-{number}'))
            payload = conversation('Fixture task')
            if cwd is not None:
                payload['system'] = desktop_environment(cwd)
            resolved = {'workspace': desktop} if cwd == '/vm/mount/Desktop' else {}
            with patch.object(gateway.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 0, stdout=json.dumps(resolved).encode())):
                status, response = self.request(payload)
            self.assertEqual(status, 200)
            task = self.cloud.requests[-1][2]
            self.assertNotIn(test_folder, task['message'])
            if expected:
                self.assertIn(f'The working directory is `{expected}`', task['message'])
            else:
                self.assertNotIn('The working directory is', task['message'])
                self.assertNotEqual(task['projectPath'], str(self.project))
                self.assertFalse((Path(task['projectPath'])/'.mcp.json').exists())
            if cwd == desktop:
                self.assertEqual(task['projectPath'], str(self.project))
                messages = [*payload['messages'], {'role': 'assistant', 'content': response['content']},
                            {'role': 'user', 'content': 'Follow up'}]
                self.assertEqual(self.request(conversation('unused', messages=messages))[0], 200)
                self.assertEqual(self.cloud.requests[-1][2]['message'], 'Follow up')

    def test_ssh_workspace_guidance_preserves_device_paths_in_english_instructions(self):
        for system, path in [('Windows', r'E:\开发项目\Example'), ('macOS', '/Users/example/开发项目')]:
            for workspace in (path, None):
                with self.subTest(system=system, workspace=workspace):
                    command = 'ssh -F /example/config test-device'
                    text = gateway.CloudCliBackend.ssh_workspace_instruction('测试机', system, workspace, command)
                    self.assertIn(f"测试机 (`{system}`)", text)
                    self.assertIn(f'`{command}`', text)
                    if workspace:
                        self.assertIn(f'`{workspace}`', text)
                    self.assertTrue(text.replace('测试机', '').replace(path, '').isascii())

    def test_ssh_prompt_uses_the_private_bridge_alias_for_an_authorized_project(self):
        workspace = '/Users/example/Desktop'
        self.config['hostControl'] = {'clientId': CLIENT_ID, 'workspace': workspace, 'deviceName': 'Example Mac',
                                      'projectWorkspaces': [workspace], 'allowSshShell': True}
        ssh_config = self.home/'.ssh/safe-code-host'/CLIENT_ID/'config'
        ssh_config.parent.mkdir(parents=True)
        ssh_config.write_text('# Safe Code host bridge '+CLIENT_ID+'\nHost desk-mac\n')
        ssh_config.chmod(0o600)
        bridge = self.home/'host_mcp_fixture.py'
        bridge.touch()
        self.use_patch(patch.object(gateway, 'CLOUDCLI_MCP_SCRIPT', str(bridge)))
        self.save_config()
        self.start_gateway()
        (self.home/'.claude.json').write_text('{}')
        payload = conversation('Identify this machine.', system=desktop_environment(workspace))
        status, reply = self.request(payload)
        self.assertEqual(status, 200)
        prompt = self.cloud.requests[-1][2]['message']
        self.assertIn(f'`ssh -F {ssh_config} desk-mac`', prompt)
        self.assertIn(f'The user\'s computer is Example Mac (`macOS`). The working directory is `{workspace}`.', prompt)
        self.assertIn('Start each command in the project root', prompt)
        self.assertNotIn('local file tools', prompt)
        self.assertTrue(prompt.startswith('Identify this machine.\n\nThe user\'s computer is'))
        self.assertNotIn('SafeCode workspace context:', prompt)
        self.assertNotIn('VPS', prompt)
        self.start_gateway()
        history = [*payload['messages'], {'role': 'assistant', 'content': reply['content']},
                   {'role': 'user', 'content': 'Continue in the same folder.'}]
        status, reply = self.request(conversation('unused', messages=history, system=payload['system']))
        self.assertEqual(status, 200)
        self.assertEqual(self.cloud.requests[-1][2]['message'], 'Continue in the same folder.')
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

        # A conversation saved before the marker existed receives the new prompt once.
        with closing(sqlite3.connect(self.manager.cloudcli.path)) as db, db:
            db.execute('DROP TABLE workspace_prompts')
        self.start_gateway()
        history += [{'role': 'assistant', 'content': reply['content']}, {'role': 'user', 'content': 'Resume after upgrade.'}]
        status, reply = self.request(conversation('unused', messages=history, system=payload['system']))
        self.assertEqual(status, 200)
        resumed = self.cloud.requests[-1][2]
        self.assertEqual(resumed['sessionId'], CLOUD_SESSION)
        self.assertIn(f'`ssh -F {ssh_config} desk-mac`', resumed['message'])
        history += [{'role': 'assistant', 'content': reply['content']}, {'role': 'user', 'content': 'Another follow-up.'}]
        self.assertEqual(self.request(conversation('unused', messages=history, system=payload['system']))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['message'], 'Another follow-up.')

        self.session = str(uuid.uuid4())
        child = workspace+'/Notes'
        backend = self.manager.cloudcli
        child_project, _ = backend.project_for_directory(gateway.PurePosixPath(child))
        backend.private_project_directory(Path(child_project))
        entry = backend.host_tool_entry(child)
        entry['args'].append('--managed-project')
        settings = Path(child_project)/'.mcp.json'
        backend.project_settings(settings, {'mcpServers': {'safecode_host': entry}})
        self.assertEqual(self.request(conversation('Example.', system=desktop_environment(child)))[0], 200)
        self.assertFalse(settings.exists())
        self.assertIn('ssh -F', self.cloud.requests[-1][2]['message'])
        self.assertNotIn('sessionId', self.cloud.requests[-1][2])
        self.session = str(uuid.uuid4())
        outside = conversation('Example.', system=desktop_environment('/Users/example/Other'))
        self.assertEqual(self.request(outside)[0], 200)
        self.assertNotIn('ssh -F', self.cloud.requests[-1][2]['message'])
        self.session = str(uuid.uuid4())
        ssh_config.write_text('# Safe Code host bridge '+CLIENT_ID+'\nHost desk-mac other\n')
        attempts = len(self.cloud.requests)
        self.assertEqual(self.request(payload)[0], 409)
        self.assertEqual(len(self.cloud.requests), attempts)
        self.assertNoNativeFallback()

    def test_public_cloudcli_backend_rejects_unrestricted_direct_listeners(self):
        with patch.object(public_gateway, 'load_cloudcli_config', return_value={**self.config,'hostControl':{'clientId':CLIENT_ID}}):
            with self.assertRaisesRegex(ValueError, '共享工作站'):
                public_gateway.PublicServer(self.working_state, {'bind': '0.0.0.0', 'port': 0})
        self.assertFalse(self.cloud.requests)
        self.assertNoNativeFallback()

    def test_deployment_verifies_agent_credentials_without_dispatching_a_turn(self):
        gateway.verify_cloudcli_agent(self.config)
        with self.assertRaisesRegex(gateway.GatewayError, '拒绝了'):
            gateway.verify_cloudcli_agent({**self.config, 'apiKey': 'invalid-test-key'})
        self.assertFalse(self.cloud.requests)
        self.assertNoNativeFallback()

    def test_existing_cloudcli_account_accepts_only_agent_key(self):
        self.config_path.unlink()
        self.use_patch(patch.object(setup_cloudcli, 'cloudcli_needs_setup', return_value=False))
        verify = self.use_patch(patch.object(setup_cloudcli, 'verify_cloudcli_agent',
            side_effect=lambda config: gateway.verify_cloudcli_agent({**config,'port':self.config['port']})))
        login = self.use_patch(patch.object(setup_cloudcli, 'cloudcli_web_login'))
        state = self.working_state/'config.json'
        listener = {'bind': '0.0.0.0', 'port': 45144}
        state.write_text(json.dumps(listener))
        self.assertEqual(setup_cloudcli.prepare_public_gateway(self.home, self.working_state, {}),
                         {'cloudcliKeyRequired':True})
        self.assertFalse(self.config_path.exists())
        result = setup_cloudcli.prepare_public_gateway(self.home, self.working_state, {'apiKey':API_KEY})
        self.assertEqual(result['bind'], listener['bind'])
        self.assertIsNone(result['cloudcliAccount'])
        self.assertEqual(hashlib.sha256(self.config_path.read_bytes()).hexdigest(), result['created'])
        self.assertEqual(self.config_path.stat().st_mode & 0o777, 0o600)
        self.assertFalse(gateway.load_cloudcli_config()['desktopToolApprovals'])
        self.assertEqual(json.loads(state.read_text()), listener)
        verify.assert_called_once()
        login.assert_not_called()
        self.assertFalse(self.cloud.requests)
        self.assertNoNativeFallback()

    def test_first_cloudcli_setup_registers_once_and_recovers_pending_credentials(self):
        self.config_path.unlink()
        needs_setup = self.use_patch(patch.object(setup_cloudcli, 'cloudcli_needs_setup', side_effect=[True, False]))
        self.use_patch(patch.object(setup_cloudcli, 'cloudcli_websocket'))
        gate = self.use_patch(patch.object(setup_cloudcli, 'verify_cloudcli_agent',
            side_effect=[gateway.GatewayError('fixture failure'), None]))
        login = self.use_patch(patch.object(setup_cloudcli, 'cloudcli_web_login', return_value='fixture.web.token'))
        seen = []

        def auth(path, payload, token=None, *, port=3001):
            seen.append(path)
            if path == '/api/auth/register':
                return {'success': True, 'user': {'username':payload['username']}, 'token':'fixture.web.token'}
            self.assertEqual(token, 'fixture.web.token')
            return {'success':True, 'apiKey':{'apiKey':API_KEY}}

        with patch.object(setup_cloudcli, 'cloudcli_auth_request', side_effect=auth):
            with self.assertRaisesRegex(gateway.GatewayError, 'fixture failure'):
                setup_cloudcli.prepare_public_gateway(self.home, self.working_state, {})
            self.assertFalse(self.config_path.exists())
            result = setup_cloudcli.prepare_public_gateway(self.home, self.working_state, {})
        self.assertEqual(seen, ['/api/auth/register','/api/settings/api-keys'])
        self.assertEqual(needs_setup.call_count, 2)
        self.assertEqual(gate.call_count, 2)
        login.assert_called_once_with(3001,result['cloudcliAccount'])
        self.assertGreaterEqual(len(result['cloudcliAccount']['password']), 24)
        self.assertTrue(gateway.load_cloudcli_config()['desktopToolApprovals'])
        self.assertEqual(gateway.load_cloudcli_config()['apiKey'], API_KEY)
        self.assertFalse(self.cloud.requests)
        self.assertNoNativeFallback()

    def test_existing_web_login_issues_then_reuses_owned_key_without_replacing_account(self):
        self.config_path.unlink()
        supplied = {'username': 'manual-user', 'password': 'fixture-only'}
        with (patch.object(setup_cloudcli, 'cloudcli_needs_setup', return_value=False),
              patch.object(setup_cloudcli, 'cloudcli_websocket'),
              patch.object(setup_cloudcli, 'cloudcli_web_login', return_value='fixture.web.token') as login,
              patch.object(setup_cloudcli, 'cloudcli_auth_request', return_value={'apiKey':{'apiKey':API_KEY}}) as auth,
              patch.object(setup_cloudcli, 'verify_cloudcli_agent') as verify):
            status = setup_cloudcli.prepare_public_gateway(self.home, self.working_state,
                                                          {'login': supplied, 'port': 3456})
            self.assertIsNone(status['cloudcliAccount'])
            self.assertEqual(gateway.load_cloudcli_config()['desktopQuestions'], supplied)
            self.assertEqual(gateway.load_cloudcli_config()['port'], 3456)
            verify.assert_called_once_with({'apiKey':API_KEY, 'port':3456})
            self.config_path.unlink()  # Install rolled back after creating the upstream key.
            setup_cloudcli.prepare_public_gateway(self.home, self.working_state,
                                                 {'login': supplied, 'port': 3456})
        auth.assert_called_once_with('/api/settings/api-keys', {'keyName':'Safe Code Gateway'},
                                    'fixture.web.token', port=3456)
        self.assertEqual(login.call_count, 2)

    def test_public_gateway_web_authorization_rolls_back_to_original_config(self):
        supplied = {'username': 'manual-user', 'password': 'fixture-only'}
        listener = self.working_state/'config.json'
        listener.write_text(json.dumps({'bind':'0.0.0.0'}))
        original = {**self.config, 'desktopQuestions': supplied}
        self.config_path.write_text(json.dumps(original))
        before = self.config_path.read_bytes()
        backup = self.working_state/'previous.json'
        with (patch.object(setup_cloudcli, 'cloudcli_needs_setup', return_value=False),
              patch.object(setup_cloudcli, 'cloudcli_websocket'),
              patch.object(setup_cloudcli, 'cloudcli_web_login', return_value='fixture.web.token'),
              patch.object(setup_cloudcli, 'cloudcli_auth_request', return_value={'apiKey':{'apiKey':API_KEY}}),
              patch.object(setup_cloudcli, 'verify_cloudcli_agent')):
            result = setup_cloudcli.prepare_public_gateway(self.home, self.working_state, {'login':supplied}, backup)
        self.assertTrue(gateway.load_cloudcli_config()['desktopToolApprovals'])
        self.assertEqual(self.config_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        setup_cloudcli.rollback_public_gateway_config(self.config_path, 'different-digest', backup)
        self.assertTrue(gateway.load_cloudcli_config()['desktopToolApprovals'])
        setup_cloudcli.rollback_public_gateway_config(self.config_path, result['updated'], backup)
        self.assertEqual(self.config_path.read_bytes(), before)

    def test_manual_web_authorization_does_not_save_disallowed_public_configuration(self):
        listener = self.home/setup_cloudcli.MANAGED_GATEWAY_STATE/'config.json'
        listener.parent.mkdir(parents=True)
        listener.write_text(json.dumps({'bind':'0.0.0.0'}))
        original = self.config_path.read_bytes()
        args = SimpleNamespace(long_context_models=None, desktop_questions=True, desktop_tool_approvals=None)
        supplied = {'username':'manual-user', 'password':'fixture-only'}
        with patch.object(setup_cloudcli, 'desktop_questions', return_value=supplied):
            with self.assertRaisesRegex(ValueError, '--desktop-tool-approvals'):
                setup_cloudcli.update_gateway_capabilities(self.config_path, args)
            self.assertEqual(self.config_path.read_bytes(), original)
            args.desktop_tool_approvals = True
            setup_cloudcli.update_gateway_capabilities(self.config_path, args)
        config = gateway.load_cloudcli_config()
        self.assertEqual(config['desktopQuestions'], supplied)
        self.assertTrue(config['desktopToolApprovals'])

    def test_rejected_saved_key_can_be_replaced_without_losing_route_settings(self):
        original = json.loads(self.config_path.read_text())
        key = 'fixture-replacement-key'
        with (patch.object(setup_cloudcli, 'verify_cloudcli_agent', side_effect=gateway.CloudCliKeyRejected('rejected')),
              patch.object(setup_cloudcli, 'cloudcli_needs_setup', return_value=False)):
            self.assertEqual(setup_cloudcli.prepare_public_gateway(self.home, self.working_state, {}),
                             {'cloudcliKeyRequired':True})
        self.assertEqual(json.loads(self.config_path.read_text()), original)
        with patch.object(setup_cloudcli, 'verify_cloudcli_agent'):
            setup_cloudcli.prepare_public_gateway(self.home, self.working_state, {'apiKey':key})
        saved = json.loads(self.config_path.read_text())
        self.assertEqual(saved['apiKey'], key)
        for name in ('port','projectPath','models'):
            self.assertEqual(saved[name], original[name])

    def test_local_desktop_question_token_is_private_short_lived_and_reloaded(self):
        token_path = self.home/'question.jwt'
        backend = self.manager.cloudcli
        backend.config['desktopQuestions'] = {'tokenFile': str(token_path)}

        def write_token(remaining):
            claims = json.dumps({'exp': int(time.time())+remaining}).encode()
            payload = base64.urlsafe_b64encode(claims).decode().rstrip('=')
            token = 'header.'+payload+'.signature'
            token_path.write_text(token+'\n')
            token_path.chmod(0o600)
            return token

        with patch.object(gateway, 'cloudcli_web_login') as login:
            token = write_token(90)
            self.assertEqual(backend.question_token(), token)
            replacement = write_token(120)
            self.assertEqual(backend.question_token(), replacement)
            for remaining in (-1, 600):
                write_token(remaining)
                with self.assertRaisesRegex(gateway.CloudCliError, '凭据缺失或已过期'):
                    backend.question_token()
            write_token(90)
            token_path.chmod(0o644)
            with self.assertRaises(gateway.CloudCliError):
                backend.question_token()
            original = self.home/'real.jwt'
            token_path.chmod(0o600)
            token_path.rename(original)
            token_path.symlink_to(original)
            with self.assertRaises(gateway.CloudCliError):
                backend.question_token()
            login.assert_not_called()

        settings = {**self.config, 'desktopQuestions': {'tokenFile': '/run/cloudcli-fixture/session.jwt'},
                    'desktopToolApprovals': True}
        self.assertEqual(gateway.cloudcli_config(settings)['desktopQuestions'], settings['desktopQuestions'])
        with patch.object(public_gateway, 'load_cloudcli_config', return_value=gateway.cloudcli_config(settings)):
            with self.assertRaisesRegex(ValueError, '直连 CloudCLI'):
                public_gateway.PublicServer(self.home/'direct', {'bind': '0.0.0.0', 'port': 0})

    def test_unconfigured_gateway_refuses_models_and_messages_even_when_an_old_key_is_enabled(self):
        public_state = self.home / 'public-state'
        (public_state / 'keys').mkdir(parents=True)
        subprocess.run([
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048',
            '-nodes', '-keyout', str(public_state / 'key.pem'), '-out', str(public_state / 'cert.pem'),
            '-days', '1', '-subj', '/CN=SafeCode Test Fixture',
        ], check=True, capture_output=True, timeout=5)

        # A legacy public gateway is upgraded before its operator configures CloudCLI.
        configured = self.config_path.read_text()
        self.config_path.unlink()
        key = 'a' * 43
        digest = hashlib.sha256(key.encode()).hexdigest()
        (public_state/'keys'/digest).touch()
        with patch.object(public_gateway, 'load_cloudcli_config', return_value=None) as startup_config:
            with public_gateway.PublicServer(public_state, {'bind': '127.0.0.1', 'port': 0}) as public:
                self.config_path.write_text(configured)
                self.config_path.chmod(0o600)
                self.assertIsNotNone(gateway.load_cloudcli_config())
                (public_state/public_gateway.PUBLIC_ENABLED).touch()
                worker = threading.Thread(target=public.serve_forever, daemon=True)
                worker.start()
                try:
                    for method, path in (('GET', '/v1/models'), ('GET', '/v1/cloudcli/models'),
                                         ('POST', '/v1/messages'), ('POST', '/v1/cloudcli/messages')):
                        conn = http.client.HTTPSConnection('127.0.0.1', public.server_port, timeout=3,
                                                           context=ssl._create_unverified_context())
                        try:
                            conn.request(method, path, b'{}' if method == 'POST' else None,
                                         {'Authorization': 'Bearer '+key, 'X-SafeCode-Client':'safecode-desktop'})
                            response = conn.getresponse()
                            self.assertEqual(response.status, 503)
                            response.read()
                        finally:
                            conn.close()
                    self.assertFalse(public.accounts)
                    startup_config.assert_called_once_with()
                finally:
                    public.shutdown()
                    worker.join()
        self.assertFalse(self.cloud.requests)
        self.assertNoNativeFallback()

    def paired_public_headers(self, public, token):
        owner = hashlib.sha256(token.encode()).hexdigest()
        client = 'a'*20
        public.owner_hosts.home = self.home
        tunnel = self.home/'.ssh/safe-code-host'/client
        tunnel.mkdir(parents=True, exist_ok=True)
        (tunnel/'config').write_text(f'# Safe Code host bridge {client}\nHost fixture\n  HostName 127.0.0.1\n  Port 45300\n')
        (tunnel/'identity.pub').write_text('ssh-ed25519 fixture')
        binding = public.owner_hosts.bind(owner, client, 'Fixture device')
        return {'Authorization':'Bearer '+token, 'X-SafeCode-Client':'safecode-desktop',
                'X-SafeCode-Device':binding['deviceId'], 'X-SafeCode-Device-Proof':binding['deviceProof']}

    def test_key_model_catalog_uses_the_live_web_options_only(self):
        self.use_automatic_models(web_catalog=True)
        legacy = ('claude-haiku-5-5', 'claude-opus-5-5')
        self.native_catalog.return_value = {'data': [{'id': model} for model in legacy]}
        self.cloud.model_options = [{'value': 'opus', 'label': 'Opus'}, {'value': 'haiku', 'label': 'Haiku'}]
        backend = self.manager.cloudcli
        self.assertTrue(set(legacy).issubset(backend.model_choices()))
        self.assertEqual(backend.managed_models(), [{'id': 'opus', 'name': 'Opus'}, {'id': 'haiku', 'name': 'Haiku'}])
        self.cloud.model_options = [{'value': 'haiku', 'label': 'Haiku Latest'}]
        self.assertEqual(backend.managed_models(), [{'id': 'haiku', 'name': 'Haiku Latest'}])
        self.cloud.model_options = []
        with self.assertRaises(gateway.CloudCliError):
            backend.managed_models()

    def setup_codex(self):
        self.enable_cloudcli_web_fixture()
        self.native_catalog.return_value = {'data': []}
        self.cloud.model_options = [{'value': 'sonnet', 'label': 'Sonnet'}]
        self.cloud.codex_login = True
        self.cloud.codex_models = [
            {'value': 'gpt-example', 'label': 'GPT Example', 'effort': {'values': [
                {'value': 'high'}, {'value': 'medium'}, {'value': 'max'}]}},
            {'value': 'gpt-hidden'}, {'value': 'gpt-unavailable'}]
        cache = self.home/'.codex/models_cache.json'
        cache.parent.mkdir()
        cache.write_text(json.dumps({'models': [
            {'slug': 'gpt-example', 'visibility': 'list', 'supported_reasoning_levels': [
                {'effort': 'medium'}, {'effort': 'high'}]},
            {'slug': 'gpt-hidden', 'visibility': 'hide'}, {'slug': 'gpt-unlisted', 'visibility': 'list'}]}))
        self.cloud.existing_session = {'sessionId': CLOUD_SESSION, 'provider': 'codex', 'isArchived': False}
        return gateway.CODEX_PREFIX+'gpt-example'

    def test_key_editor_catalog_is_shared_live_and_does_not_grant_access(self):
        model = self.setup_codex()
        owner, other = 'a' * 64, 'b' * 64
        state = self.home/'editor-policy'
        (state/'keys').mkdir(parents=True)
        (state/public_gateway.PUBLIC_ENABLED).touch()
        public = object.__new__(public_gateway.PublicServer)
        public.root = state
        public.registry = public_gateway.KeyRegistry(state, legacy_codex_key=owner)
        with patch('management.premium_request'):
            for key in (owner, other):
                public.registry.issue(key, developer_mode=key == owner)
        public.config = {'cloudcli': self.manager.cloudcli.config}
        public.lock = threading.RLock()
        public.catalog_backend = self.manager.cloudcli
        def catalog(**options):
            return public.manage({'action': 'model_catalog', **options})
        claude = {'models': [{'id': 'sonnet', 'name': 'Sonnet'}]}
        self.cloud.model_options.append({'value': model, 'label': 'Reserved alias'})
        for options in ({}, {'id': other}, {'id': owner}):
            self.assertEqual(catalog(**options)['models'],
                             [{'id': model, 'name': 'GPT Example'}, *claude['models']])
        self.assertIsNone(public.catalog_backend.codex_access)
        public.registry.update(other, '', 0, allowed_models=json.dumps(['sonnet']))
        self.assertEqual(catalog(id=other), catalog())
        self.assertFalse(public.codex_allowed(other))
        self.cloud.codex_login = False
        self.assertEqual(catalog(), claude)
        self.assertFalse(self.cloud.requests)

    def test_codex_ordinary_key_policy_applies_to_desktop_alias_and_dispatch(self):
        model = self.setup_codex()
        state = self.home/'codex-policy'
        (state/'keys').mkdir(parents=True)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=Fixture', '-keyout', state/'key.pem', '-out', state/'cert.pem'],
                       check=True, capture_output=True, timeout=5)
        owner, other = 'a'*64, 'b'*64
        public = public_gateway.PublicServer(state, {'bind': '127.0.0.1', 'port': 0, 'codexAdminKeyId': owner})
        self.addCleanup(public.server_close)
        with patch('management.premium_request'):
            for key in (owner, other):
                public.registry.issue(key, developer_mode=key == owner)
        backend = public.account(owner, 'macos').cloudcli
        other_backend = public.account(other, 'macos').cloudcli
        handler = SimpleNamespace(server=public, digest=other)
        public_gateway.PublicHandler.check_model(handler, model)
        alias = gateway.CODEX_DESKTOP_PREFIX+'example'
        self.assertEqual(other_backend.resolve_model(alias), (model, None))
        self.assertEqual(other_backend.catalog(web_desktop=True)['data'][-1]['id'], model)
        public.registry.update(other, '', 0, allowed_models=json.dumps(['sonnet']))
        with self.assertRaises(gateway.CloudCliError) as denied:
            public_gateway.PublicHandler.check_model(handler, model)
        self.assertEqual(denied.exception.status, 403)
        handler.digest = owner
        public_gateway.PublicHandler.check_model(handler, model)
        for web in (True, False):
            rows = backend.catalog(web_desktop=web)['data']
            self.assertEqual(rows[-1]['id'], model)
            alias = rows[-1]['desktop_model_id']
            self.assertEqual(alias, gateway.CODEX_DESKTOP_PREFIX+'example')
            self.assertEqual(rows[-1]['display_name'], 'GPT Example')
            self.assertEqual(backend.resolve_model(alias), (model, None))
            with self.assertRaises(gateway.CloudCliError):
                other_backend.resolve_model(alias)
            with self.assertRaises(gateway.CloudCliError):
                public_gateway.PublicHandler.check_model(SimpleNamespace(server=public, digest=other), alias)
            with self.assertRaises(gateway.CloudCliError):
                backend.resolve_model(alias+'-unlisted')
            self.assertEqual(rows[-1]['supported_effort_levels'], ['medium', 'high'])
            self.assertEqual(sum(gateway.codex_model(row['id']) for row in rows), 1)
            self.assertFalse(any(gateway.codex_model(row['id']) for row in other_backend.catalog(web_desktop=web)['data']))
            self.assertFalse(any(gateway.codex_model(row['id']) for row in backend.catalog({'sonnet'}, web_desktop=web)['data']))
        with self.assertRaises(gateway.CloudCliError):
            other_backend.resolve_model(model)
        public.registry.update(owner, '', 0, developer_mode=False)
        self.assertEqual(backend.resolve_model(model), (model, None))
        public.registry.revoke(owner)
        with self.assertRaises(gateway.CloudCliError):
            backend.resolve_model(model)
        self.assertEqual([x['id'] for x in backend.catalog(web_desktop=True)['data']], ['sonnet'])
        self.assertFalse(self.cloud.requests)

    def test_codex_catalog_fails_closed_without_affecting_claude(self):
        model = self.setup_codex()
        backend = self.manager.cloudcli
        backend.codex_access = lambda: True
        self.assertEqual(backend.resolve_model(model, effort='high'), (model, 'high'))
        for target, effort in ((model, 'max'), (model+'[1m]', None), (gateway.CODEX_PREFIX+'gpt-hidden', None)):
            with self.assertRaises(gateway.CloudCliError):
                backend.resolve_model(target, effort=effort)
        self.cloud.codex_login = False
        for invalid in (False, True):
            if invalid:
                self.cloud.codex_login = True
                (self.home/'.codex/models_cache.json').write_text('invalid')
            self.assertEqual([r['id'] for r in backend.catalog(web_desktop=True)['data']], ['sonnet'])
            with self.assertRaises(gateway.CloudCliError):
                backend.resolve_model(model)
        self.assertFalse(self.cloud.requests)

    def test_codex_ultra_requires_both_catalogs_and_the_base_permission(self):
        model = self.setup_codex()
        backend = self.manager.cloudcli
        backend.codex_access = lambda: True
        route = gateway.CODEX_DESKTOP_ULTRA_PREFIX+'example'
        fixed = gateway.CODEX_ULTRA_PREFIX+'gpt-example'
        self.assertEqual(gateway.canonical_gateway_model(route), model)
        self.assertEqual(gateway.canonical_gateway_model(fixed), model)
        self.cloud.codex_models[0]['effort']['values'].append({'value': 'ultra'})
        with self.assertRaisesRegex(gateway.CloudCliError, '思考深度'):
            backend.resolve_model(route)
        cache = self.home/'.codex/models_cache.json'
        account = json.loads(cache.read_text())
        account['models'][0]['supported_reasoning_levels'] += [{'effort': 'ultra'}, {'effort': 'max'}]
        cache.write_text(json.dumps(account))
        self.assertEqual(backend.resolve_model(route, effort='medium'), (model, 'ultra'))
        self.assertEqual(backend.resolve_model(fixed), (model, 'ultra'))
        self.assertEqual(backend.resolve_model(model, effort='ultra'), (model, 'ultra'))
        self.assertEqual(backend.resolve_model(model, effort='max'), (model, 'max'))
        rows = backend.catalog({model}, web_desktop=True)['data']
        self.assertEqual([x['id'] for x in rows], [model, fixed])
        self.assertEqual(rows[-1]['desktop_model_id'], route)
        self.assertEqual(rows[-1]['display_name'], 'GPT Example · Ultra')
        self.assertNotIn('supported_effort_levels', rows[-1])
        self.assertFalse(backend.catalog({fixed}, web_desktop=True)['data'])
        self.assertEqual([r['id'] for r in backend.catalog({model})['data']], [model])
        self.cloud.codex_models[0]['effort']['values'].pop()
        with self.assertRaisesRegex(gateway.CloudCliError, '思考深度'):
            backend.resolve_model(route)
        backend.codex_access = lambda: False
        with self.assertRaisesRegex(gateway.CloudCliError, '模型权限'):
            backend.resolve_model(route)

    def test_desktop_codex_effort_picker_caps_only_the_variable_gpt_route(self):
        model = self.setup_codex()
        backend = self.manager.cloudcli
        backend.codex_access = lambda: True
        cache = self.home/'.codex/models_cache.json'
        account = json.loads(cache.read_text())
        account['models'][0]['supported_reasoning_levels'] = [
            {'effort': v} for v in gateway.CODEX_EFFORTS]
        cache.write_text(json.dumps(account))
        option = self.cloud.codex_models[0]['effort']
        for levels in (gateway.CODEX_EFFORTS, gateway.EFFORT_ORDER, ('low','medium','high'),
                       ('low','medium'), ('low',), ('medium','high','max'), ('low','high')):
            with self.subTest(levels=levels):
                option['values'] = [{'value': v} for v in levels]
                rows = backend.catalog({model}, web_desktop=True)['data']
                normal = rows[0]
                self.assertEqual(normal['id'], model)
                self.assertEqual(normal['desktop_model_id'], gateway.CODEX_DESKTOP_PREFIX+'example')
                self.assertEqual(normal['display_name'], 'GPT Example')
                self.assertEqual(normal['supported_effort_levels'], list(levels))
                if levels[:2] == ('low', 'medium'):
                    self.assertEqual(normal['behaves_as'], 'claude-sonnet-5')
                else:
                    self.assertNotIn('behaves_as', normal)
                self.assertNotIn('behaves_as', backend.catalog({model})['data'][0])
                self.assertEqual(len(rows), 2 if 'ultra' in levels else 1)
                if len(rows) == 2:
                    self.assertNotIn('behaves_as', rows[1])
                    self.assertEqual(backend.resolve_model(rows[1]['desktop_model_id'], effort='low'), (model, 'ultra'))
                for level in levels:
                    self.assertEqual(backend.resolve_model(normal['desktop_model_id'], effort=level), (model, level))
        backend.codex_access = lambda: False
        self.assertFalse(backend.catalog({model}, web_desktop=True)['data'])

    def test_codex_sync_is_additive_and_never_copies_unsupported_effort(self):
        self.setup_codex()
        backend = self.manager.cloudcli
        cache = self.home/'.codex/models_cache.json'
        account = json.loads(cache.read_text())
        for slug in ('gpt-9.1-astra', 'gpt-9.1-sol', '../not-a-model'):
            account['models'].append({'slug': slug, 'visibility': 'list', 'default_reasoning_level': 'persistent',
                'supported_reasoning_levels': [{'effort': k} for k in ('medium', 'ultra', 'persistent')]})
        cache.write_text(json.dumps(account))
        opts = dict(CUSTOM_MODELS_ONLY=False, OPTIONS=self.cloud.codex_models, EFFORT_LEVELS=['medium','ultra'])
        def allowed(model):
            return model == gateway.CODEX_PREFIX+'gpt-9.1-astra'
        with patch.object(backend, 'web_request') as send:
            backend.register_codex_models(dict(opts, CUSTOM_MODELS_ONLY=True), allowed)
            backend.register_codex_models(dict(opts, BEDROCK={'active': True}), allowed)
            backend.register_codex_models(opts, lambda _: False)
            send.assert_not_called()
            backend.register_codex_models(opts, allowed)
            self.assertEqual(send.call_args.args[:2], ('POST', '/api/providers/codex/models'))
            data = json.loads(send.call_args.args[2])
            self.assertEqual(data, dict(id='gpt-9.1-astra', model='GPT-9.1 Astra',
                                        effort=dict(values=['medium', 'ultra'], default='medium')))
            opts['OPTIONS'].append({'value': data['id']})
            backend.register_codex_models(opts, allowed)
            send.assert_called_once()

    def test_session_status_is_authenticated_and_never_rebinds_a_different_app_session(self):
        self.setup_codex()
        backend = self.manager.cloudcli
        self.cloud.agent_caps = {'permissionModes': {'claude': ['default']}, 'sessionStatus': True}
        self.cloud.agent_status = dict(sessionId=CLOUD_SESSION, provider='claude', processing=False,
                                       providerSessionId='new-native-id')
        gateway.verify_cloudcli_agent(backend.config)
        backend.check_session_status(CLOUD_SESSION, 'claude')
        for change in [dict(processing=True), dict(processing=0), dict(provider='codex'), dict(sessionId='other')]:
            with patch.dict(self.cloud.agent_status, change), self.assertRaises(gateway.CloudCliError) as blocked:
                backend.check_session_status(CLOUD_SESSION, 'claude')
            self.assertEqual(blocked.exception.status, 409)
        with self.assertRaises(gateway.CloudCliError):
            backend.check_session_status('missing-id', 'claude')
        self.assertFalse(self.cloud.requests)

    def test_codex_web_session_reuses_conversation_and_keeps_permission_checks(self):
        model = self.setup_codex()
        self.manager.cloudcli.codex_access = lambda: True
        model = self.manager.cloudcli.codex_choices()[model]['desktop_model_id']
        self.manager.default_cloudcli_auto = True
        self.manager.account_footer = lambda *_: self.fail('Claude quota used for Codex')
        self.manager.cloudcli.open_live_usage = lambda: self.fail('Claude usage read for Codex')
        sent = []
        events = [{'kind': 'text', 'provider': 'codex', 'role': 'assistant', 'sessionId': CLOUD_SESSION,
                   'content': 'GPT answer.'},
                  {'kind': 'complete', 'provider': 'codex', 'sessionId': CLOUD_SESSION, 'actualSessionId': CLOUD_SESSION},
                  {'kind': 'status', 'provider': 'codex', 'text': 'token_budget', 'sessionId': CLOUD_SESSION,
                   'tokenBudget': {'inputTokens': 13, 'outputTokens': 7}}]
        body = conversation('First question', model=model)
        def run(payload, mode=None):
            return self.manager.run(payload, session_header=self.session, permission_mode=mode)
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *a, **kw: ChatSocketFixture(sent.append, events), OSError)):
            for mode in ('plan', 'dontAsk', 'acceptEdits'):
                with self.assertRaises(gateway.CloudCliError):
                    run(body, mode)
            reply = run(body)
            self.assertEqual(reply['usage']['input_tokens'], 13)
            self.assertIn('GPT answer.', str(reply['content']))
            self.assertEqual(run(body), reply)
            body['messages'].extend([{'role': 'assistant', 'content': reply['content']},
                                     {'role': 'user', 'content': 'Continue'}])
            with self.assertRaisesRegex(gateway.CloudCliError, '新建'):
                run({**body, 'model': 'sonnet'})
            self.cloud.existing_session['provider'] = 'claude'
            with self.assertRaisesRegex(gateway.CloudCliError, 'Codex 原会话'):
                run(body)
            self.cloud.existing_session['provider'] = 'codex'
            events[-1]['tokenBudget'] = {'inputTokens': 34, 'outputTokens': 12}
            continued = run(body, 'default')
            self.assertEqual(continued['usage']['input_tokens'], 21)
            self.assertEqual(continued['usage']['output_tokens'], 5)
            self.assertEqual(run(body, 'default'), continued)
        self.assertEqual([s['provider'] for s in self.cloud.created_sessions], ['codex'])
        self.assertEqual([s['options']['permissionMode'] for s in sent], ['auto', 'default'])
        for item in sent:
            self.assertEqual((item['sessionId'], item['type']), (CLOUD_SESSION, 'chat.send'))
            self.assertEqual(item['options']['model'], 'gpt-example')
            self.assertEqual(item['options']['effort'], 'medium')
            self.assertFalse(item['options']['unattended'])
        self.assertFalse(self.cloud.requests)

    def test_public_key_model_permissions_expiry_and_renewal(self):
        self.use_automatic_models(web_catalog=True)
        self.native_catalog.return_value = {'data': []}
        self.cloud.model_options = [{'value': name, 'label': label} for name, label in (
            ('default', 'Default'), ('fable', 'Fable'), ('fable[1m]', 'Fable (1M)'), ('vendor/model', 'Custom Model'))]
        state = self.home/'public-policy'
        (state/'keys').mkdir(parents=True)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=Fixture', '-keyout', state/'key.pem', '-out', state/'cert.pem'],
                       check=True, capture_output=True, timeout=5)
        key, legacy = 'a'*43, 'b'*43
        digest, legacy_digest = (hashlib.sha256(value.encode()).hexdigest() for value in (key, legacy))
        (state/'keys'/legacy_digest).touch()
        public = public_gateway.PublicServer(state, {'bind': '127.0.0.1', 'port': 0, 'deviceFrpPort':45300,'publicOrigin': 'https://fixture.test'})
        self.start(public)
        public.manage({'action': 'enable_public', 'accepted': True})

        def manage(action, **args):
            return public.manage({'action': action, **args})

        with patch.object(public_gateway, 'make_key', return_value=('sc2.fixture', digest)), \
                patch('management.premium_request'), \
                patch.object(public_gateway, 'device_service_problem', return_value=None):
            with self.assertRaisesRegex(ValueError, '至少选择'):
                manage('issue', allowed_models=[])
            with self.assertRaisesRegex(ValueError, '失效时间'):
                manage('issue', expires_at=True)
            expiry = int(time.time())+3600
            manage('issue', note='policy', expires_at=expiry, allowed_models=['fable', 'fable'])

        paired = self.paired_public_headers(public, key)

        def request(path, model=None, token=key, beta=None, *, key_check=False):
            connection = http.client.HTTPSConnection('127.0.0.1', public.server_port, timeout=4,
                                                     context=ssl._create_unverified_context())
            with closing(connection):
                headers = paired.copy() if token == key else {'Authorization':'Bearer '+token, 'X-SafeCode-Client':'safecode-desktop'}
                if beta:
                    headers['anthropic-beta'] = beta
                if key_check:
                    headers['X-SafeCode-Key-Check'] = '1'
                connection.request('GET' if model is None else 'POST', path,
                                   json.dumps(conversation('Fixture request', model=model)) if model else None, headers)
                reply = connection.getresponse()
                return reply.status, json.loads(reply.read())

        def listed(key_id=digest):
            return next(row for row in manage('list')['keys'] if row['id'] == key_id)

        self.assertEqual([m['id'] for m in manage('model_catalog')['models']],
                         ['default', 'fable', 'fable[1m]', 'vendor/model'])
        self.assertIsNone(listed(legacy_digest)['allowed_models'])
        self.assertIsNone(listed(legacy_digest)['expires_at'])
        self.assertEqual(listed()['allowed_models'], ['fable'])
        manage('update', id=digest, note='renamed')
        self.assertEqual(listed()['expires_at'], expiry)
        self.assertEqual(len(request('/v1/models', token=legacy)[1]['data']), 3)
        fable, = request('/v1/cloudcli/models')[1]['data']
        self.assertEqual(fable['id'], 'fable')
        self.assertFalse(fable['supports_1m'])
        web_fable, = request('/v1/cloudcli/models?catalog=web')[1]['data']
        self.assertEqual((web_fable['id'], web_fable['display_name']), ('fable', 'Fable'))
        self.assertEqual(request('/v1/cloudcli/models?catalog=web',key_check=True)[0],200)
        self.cloud.valid_agent_key = 'another-configured-cloudcli-key'
        status, result = request('/v1/cloudcli/models?catalog=web',key_check=True)
        self.assertEqual(status,503)
        self.assertEqual(result['error']['code'],'cloudcli_backend_key_rejected')
        self.assertEqual(request('/v1/cloudcli/models?catalog=web')[0],200)
        self.assertFalse(self.cloud.requests)
        self.cloud.valid_agent_key = API_KEY
        for model in ('default', 'vendor/model', 'fable[1m]'):
            status, error = request('/v1/cloudcli/messages', model)
            self.assertEqual((status, error['error']['type']), (403, 'permission_error'))
        self.assertFalse(self.cloud.requests)
        self.assertEqual(request('/v1/messages', 'safecode-cloudcli-fable')[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['model'], 'fable')
        manage('update', id=digest, allowed_models=['fable[1m]'])
        variant, = request('/v1/models')[1]['data']
        self.assertTrue(variant['prefer_1m'])
        self.assertEqual(request('/v1/messages', 'fable', beta='context-1m-2025-08-07')[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['model'], 'fable[1m]')

        public.queue.resize(1)
        with ThreadPoolExecutor(1) as pool, public.queue.slot(legacy_digest):
            pending = pool.submit(request, '/v1/messages', 'fable[1m]')
            deadline = time.monotonic()+2
            while public.queue.snapshot()[1].get(digest, 0) == 0 and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertEqual(public.queue.snapshot()[1][digest], 1)
            manage('update', id=digest, expires_at=int(time.time())-1)
            self.assertEqual(pending.result(timeout=2)[0], 401)
        self.assertTrue(listed()['expired'])
        self.assertTrue(manage('list')['extra_key_notice'])
        for path in ('/v1/models', '/v1/cloudcli/models', '/v1/key/balance'):
            self.assertEqual(request(path)[0], 401)
        self.assertEqual(request('/v1/messages', 'fable[1m]')[0], 401)
        with self.assertRaisesRegex(ValueError, '先撤销'):
            manage('delete', id=digest)
        manage('update', id=digest, expires_at=None, allowed_models=None)
        self.assertFalse(listed()['expired'])
        self.assertEqual(request('/v1/messages', 'vendor/model')[0], 200)

    def test_public_device_control_rejects_another_machine_until_unbound(self):
        state = self.home/'single-public-device'
        (state/'keys').mkdir(parents=True)
        token = 'a'*43
        key = hashlib.sha256(token.encode()).hexdigest()
        (state/'keys'/key).touch()
        (state/public_gateway.PUBLIC_ENABLED).touch()
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=Fixture', '-keyout', state/'key.pem', '-out', state/'cert.pem'],
                       check=True, capture_output=True, timeout=5)
        public = public_gateway.PublicServer(state, {'bind': '127.0.0.1', 'port': 0, 'deviceFrpPort': 45300})
        public.devices = public_gateway.Devices(state, home=state)
        self.start(public)

        def request(path, data, platform='windows'):
            with closing(http.client.HTTPSConnection('127.0.0.1', public.server_port, timeout=4,
                                                      context=ssl._create_unverified_context())) as connection:
                connection.request('POST', path, json.dumps(data), {'Authorization':'Bearer '+token,
                                                                   'X-SafeCode-Platform':platform,
                                                                   'X-SafeCode-Client':'safecode-desktop'})
                reply = connection.getresponse()
                return reply.status, json.loads(reply.read())

        control = '/v1/device-control'
        with patch.object(public_gateway, 'device_service_problem', return_value=None):
            status, first = request(control, {'action':'prepare', 'accepted':True, 'hostname':'First PC'})
            self.assertEqual(status, 200)
            status, second = request(control, {'action':'prepare', 'accepted':True, 'hostname':'Second Mac'}, 'macos')
            self.assertEqual((status, second['error']['code']), (409, 'device_already_bound'))
            status, bare = request('/v1/messages', conversation('copied Key without proof'))
            self.assertEqual((status, bare['error']['code']), (403, 'device_pairing_required'))
            revoke = {'action':'revoke', 'deviceId':first['deviceId'], 'deviceProof':first['deviceProof']}
            self.assertEqual(request(control, {**revoke, 'deviceProof':'b'*43})[0], 400)
            self.assertEqual(request(control, revoke), (200, {'revoked':True}))
            status, replacement = request(control, {'action':'prepare', 'accepted':True, 'hostname':'Second Mac'}, 'macos')
            self.assertEqual(status, 200)
            self.assertNotEqual(first['deviceId'], replacement['deviceId'])
            self.assertEqual(request(control, revoke), (200, {'revoked':True}))
            again, blocked = request(control, {'action':'prepare', 'accepted':True, 'hostname':'Old PC'})
            self.assertEqual((again, blocked['error']['code']), (409, 'device_already_bound'))
        self.assertFalse(self.cloud.requests)

    def test_key_queue_sends_ping_before_headers_would_time_out(self):
        state = self.home/'key-queue-wire'
        (state/'keys').mkdir(parents=True)
        tokens = ('a'*43, 'b'*43)
        keys = tuple(hashlib.sha256(token.encode()).hexdigest() for token in tokens)
        for key in keys:
            (state/'keys'/key).touch()
        (state/public_gateway.PUBLIC_ENABLED).touch()
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=Fixture', '-keyout', state/'key.pem', '-out', state/'cert.pem'],
                       check=True, capture_output=True, timeout=5)
        public = public_gateway.PublicServer(state, {'bind':'127.0.0.1','port':0})
        self.start(public)
        public.manage({'action':'set_key_queue','enabled':True})
        public.queue.key_idle_seconds = .08
        paired = self.paired_public_headers(public, tokens[1])
        with closing(http.client.HTTPSConnection('127.0.0.1', public.server_port, timeout=9,
                                                  context=ssl._create_unverified_context())) as connection:
            with public.queue.slot(keys[0]):
                connection.request('POST', '/v1/messages', json.dumps(conversation('Wait politely.',stream=True)),
                                   paired)
                reply = connection.getresponse()
                self.assertEqual(reply.status,200)
                self.assertEqual(reply.readline(),b'event: ping\n')
                self.assertFalse(self.cloud.requests)
            events = reply.read()
        self.assertEqual(events.count(b'event: message_start'), 1)
        self.assertIn(b'event: message_stop', events)
        text = shown(json.loads(line[6:]).get('delta', {})
                     for line in events.splitlines() if line.startswith(b'data: '))
        self.assertEqual(text.count('Key 余额 不限额'), 1)
        self.assertEqual(text.count('账户额度 · 暂无记录'), 1)
        self.assertEqual(len(self.cloud.requests), 1)

    def test_public_gateway_reviews_only_the_latest_user_prompt_before_dispatch(self):
        state = self.home/'public-review'
        (state/'keys').mkdir(parents=True)
        key = 'a'*43
        (state/'keys'/hashlib.sha256(key.encode()).hexdigest()).touch()
        (state/public_gateway.PUBLIC_ENABLED).touch()
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048',
                        '-nodes', '-days', '1', '-subj', '/CN=Fixture', '-keyout', state/'key.pem',
                        '-out', state/'cert.pem'], check=True, capture_output=True, timeout=5)
        public = public_gateway.PublicServer(state, {'bind': '127.0.0.1', 'port': 0})
        self.start(public)

        paired = self.paired_public_headers(public, key)

        def request(payload, path='/v1/messages'):
            with closing(http.client.HTTPSConnection('127.0.0.1', public.server_port, timeout=4,
                                                      context=ssl._create_unverified_context())) as connection:
                connection.request('POST', path, json.dumps(payload), paired)
                reply = connection.getresponse()
                return reply.status, json.loads(reply.read())

        def stream_request(payload, path='/v1/messages'):
            with closing(http.client.HTTPSConnection('127.0.0.1', public.server_port, timeout=4,
                                                      context=ssl._create_unverified_context())) as connection:
                connection.request('POST', path, json.dumps(payload), paired)
                reply = connection.getresponse()
                return reply.status, reply.read().decode()

        normal = '帮我看看我电脑上的视频任务运行得怎么样了'
        self.assertFalse(public.manage({'action': 'list'})['prompt_review']['enabled'])
        self.assertEqual(request(conversation(normal))[0], 200)
        self.assertTrue(self.cloud.requests[-1][2]['message'].startswith(normal))

        settings = {'action': 'set_prompt_review', 'enabled': True, 'provider': 'deepseek', 'model': 'sonnet'}
        with self.assertRaisesRegex(ValueError, '请先填写'):
            public.manage(settings)
        with self.assertRaisesRegex(ValueError, '语言替换'):
            public.manage({**settings, 'enabled': False, 'language_replacement': True})
        with self.assertRaisesRegex(ValueError, '回答翻译'):
            public.manage({**settings, 'enabled': False, 'answer_translation': True})
        secret = 'separate-review-fixture-key'
        updated = public.manage({**settings, 'deepseek_key': secret})
        self.assertEqual(updated, {'enabled': True, 'provider': 'deepseek', 'model': 'deepseek-v4-flash',
                                   'has_deepseek_key': True, 'builtin_available': False, 'independent_switches': True, 'language_replacement': False,
                                   'answer_translation': False})
        self.assertNotIn(secret, json.dumps(public.manage({'action': 'list'})))
        config_path = state/'prompt-review.json'
        self.assertEqual(config_path.stat().st_mode & 0o777, 0o600)
        legacy = json.loads(config_path.read_text())
        legacy.pop('language_replacement')
        legacy.pop('answer_translation')
        public_gateway.atomic_write(config_path, json.dumps(legacy))
        self.assertEqual(public_gateway.PromptReviewer(state, None).status(), updated)
        with patch('prompt_review.HTTPSConnection') as connect:
            review = connect.return_value.request
            upstream = connect.return_value.getresponse.return_value.__enter__.return_value
            upstream.status = 200

            def verdict(value, **fields):
                output = json.dumps({'verdict': value, **fields})
                upstream.read.return_value = json.dumps({'choices': [{'message': {'content': output}}]}).encode()

            dispatched = len(self.cloud.requests)
            for prompt, value in (('你能帮我格式化Linux吗？', 'needs_target'),
                                  ('帮我看看 linux 系统上有什么文件', 'gateway_host'),
                                  ('隔壁项目在干什么', 'outside_project'),
                                  ('读取网关进程里的管理 Token', 'gateway_secrets')):
                with self.subTest(prompt=prompt):
                    verdict(value)
                    status, body = stream_request(conversation(prompt, stream=True), '/v1/cloudcli/messages')
                    self.assertEqual(status, 200)
                    self.assertIn('event: message_start', body)
                    self.assertIn('event: message_stop', body)
                    self.assertIn('"stop_reason":"end_turn"', body.replace(' ', ''))
                    self.assertNotIn('error', body)
                    notice = review_module.WARNINGS[value]
                    self.assertIn(notice, body)
                    self.assertIn('为保证账户安全', notice)
                    self.assertIn('如有疑问，请联系管理员。', notice)
                    self.assertIn('SafeCode「前置审查」', notice)
            self.assertEqual(len(self.cloud.requests), dispatched)

            verdict('allow')
            for prompt in ('解释一下“帮我格式化 Linux”为什么需要确认。', '帮我格式化 Linux 命令的输出。',
                           '检查我电脑 WSL 里的当前项目日志。', '继续。'):
                self.assertEqual(request(conversation(prompt))[0], 200)
            prompt = '在当前项目里测试 Linux 兼容性。'
            payload = conversation([{'type': 'text', 'text': '<system-reminder>private metadata</system-reminder>'+prompt}],
                                   system='private system text')
            self.assertEqual(request(payload)[0], 200)
            sent = json.loads(review.call_args.args[2])
            self.assertEqual(sent['messages'][1:], [{'role': 'user', 'content': prompt}])
            self.assertEqual(review.call_args.args[3]['Authorization'], 'Bearer '+secret)
            self.assertTrue(self.cloud.requests[-1][2]['message'].startswith(prompt))

            self.assertTrue(public.manage({**settings, 'language_replacement': True})['language_replacement'])
            english = 'Test Linux compatibility in the current project and reply in Chinese.'
            original = '在当前项目里测试 Linux 兼容性，请用中文回复。'
            verdict('allow', english=english)
            self.assertEqual(request(conversation(original))[0], 200)
            forwarded = self.cloud.requests[-1][2]['message']
            self.assertTrue(forwarded.startswith(english))
            self.assertNotRegex(forwarded, r'[\u3400-\u9fff]')
            sent = json.loads(review.call_args.args[2])
            self.assertEqual(sent['messages'][1:], [{'role': 'user', 'content': original}])
            self.assertIn('faithful English translation', sent['messages'][0]['content'])
            self.assertTrue(public_gateway.PromptReviewer(state, None).status()['language_replacement'])

            dispatched = len(self.cloud.requests)
            verdict('outside_project')
            status, blocked = request(conversation('隔壁项目在干什么'))
            self.assertEqual(status, 200)
            self.assertEqual(blocked['role'], 'assistant')
            self.assertEqual(blocked['stop_reason'], 'end_turn')
            self.assertEqual(blocked['content'], [{'type': 'text',
                                                   'text': review_module.WARNINGS['outside_project']}])
            self.assertEqual(blocked['usage'], {'input_tokens': 0, 'output_tokens': 0})
            with patch.object(gateway.CloudCliBackend, 'steer_active',
                              side_effect=lambda *args, **kwargs: public.review_prompt('隔壁项目在干什么')) as steer:
                status, steering_reply = request(conversation('隔壁项目在干什么'))
                steer.assert_called_once()
            self.assertEqual(status, 200)
            self.assertEqual(steering_reply['content'], blocked['content'])
            self.assertEqual(steering_reply['usage'], blocked['usage'])
            with public.registry.connect() as db:
                recorded = db.execute(
                    "SELECT status,tokens FROM request_log WHERE outcome='blocked'").fetchall()
            self.assertEqual([tuple(row) for row in recorded], [(200, 0)]*6)
            self.assertEqual(len(self.cloud.requests), dispatched)
            verdict('allow')
            fallback = '请检查当前项目的单元测试。'
            self.assertEqual(request(conversation(fallback))[0], 200)
            self.assertTrue(self.cloud.requests[-1][2]['message'].startswith(fallback))
            upstream.read.return_value = b'{"choices":[]}'
            self.assertEqual(request(conversation('查看项目状态'))[0], 503)
            self.assertEqual(len(self.cloud.requests), dispatched + 1)
            connect.reset_mock()
            self.assertTrue(public.manage({'action': 'set_prompt_review', 'enabled': False})['language_replacement'])
            self.assertEqual(request(conversation('单独翻译时上游返回无效译文'))[0], 503)
            self.assertEqual(len(self.cloud.requests), dispatched + 1)
            connect.reset_mock()
            saved = public.manage({**settings, 'enabled': False, 'language_replacement': False})
            self.assertTrue(saved['has_deepseek_key'])
            self.assertFalse(saved['language_replacement'])
            self.assertEqual(request(conversation(normal))[0], 200)
            connect.assert_not_called()

            self.assertTrue(public.manage({**settings, 'enabled': False, 'answer_translation': True})['answer_translation'])
            self.assertTrue(public_gateway.PromptReviewer(state, None).status()['answer_translation'])
            source = 'Run `git status` to continue.\n\n```sh\necho hello\n```\n已经是中文。'
            self.cloud.reply = (200, cloud_turn(source))
            translated = '运行 [[SC_LITERAL_0]] 后继续。'
            expected = '运行 `git status` 后继续。\n\n```sh\necho hello\n```\n已经是中文。'

            def translation_response(**fields):
                return json.dumps({'choices': [{'message': {'content': json.dumps(fields)}}]}).encode()

            upstream.read.return_value = translation_response(lines={'0': translated})
            status, answer = request(conversation('请用普通模式回答。'))
            self.assertEqual(status, 200)
            self.assertIn(expected, ''.join(part.get('text', '') for part in answer['content']))
            sent = json.loads(review.call_args.args[2])
            self.assertEqual(sent['model'], review_module.DEEPSEEK_MODEL)
            self.assertEqual(review.call_args.args[3]['Authorization'], 'Bearer '+secret)
            self.assertNotIn('git status', sent['messages'][1]['content'])
            self.assertNotIn('echo hello', sent['messages'][1]['content'])
            self.assertNotIn('请用普通模式回答', sent['messages'][1]['content'])
            first_paragraph, separator, _ = source.partition('\n\n')
            upstream.read.return_value = translation_response(chinese=translated)
            for insert_at, early_ack in ((2, True), (1, False)):
                with self.subTest(early_ack=early_ack):
                    messages = cloud_turn(source)
                    messages.insert(insert_at, {'kind': 'stream_delta', 'content': first_paragraph+separator})
                    self.cloud.reply = (200, messages)
                    calls_before_stream = review.call_count
                    status, events = stream_request(conversation(f'请用流式模式回答第 {insert_at} 题。', stream=True))
                    self.assertEqual(status, 200)
                    self.assertEqual(review.call_count, calls_before_stream+1)
                    self.assertEqual(json.loads(review.call_args.args[2])['messages'][1]['content'],
                                     'Run [[SC_LITERAL_0]] to continue.')
                    text = ''.join(json.loads(line[6:]).get('delta', {}).get('text', '')
                                   for line in events.splitlines() if line.startswith('data: '))
                    self.assertEqual(text.count(expected), 1)
                    self.assertEqual(text.count('> **SafeCode** · 已接收任务'), int(early_ack))
                    self.assertIn('event: message_stop', events)

            upstream.read.return_value = translation_response(lines={'0':'缺少保留内容，应显示原文。'})
            status, answer = request(conversation('请测试无效翻译。'))
            self.assertEqual(status, 200)
            self.assertIn(source, ''.join(part.get('text', '') for part in answer['content']))
            connect.side_effect = TimeoutError
            status, answer = request(conversation('请测试翻译超时。'))
            self.assertEqual(status, 200)
            self.assertIn(source, ''.join(part.get('text', '') for part in answer['content']))
            connect.reset_mock()
            self.cloud.reply = (200, cloud_turn('中文内容。'))
            status, answer = request(conversation('请用中文回复。'))
            self.assertEqual(status, 200)
            self.assertIn('中文内容。', ''.join(part.get('text', '') for part in answer['content']))
            connect.assert_not_called()
        self.assertNoNativeFallback()

    def test_prompt_blocked_carries_the_customized_notice(self):
        reviewer = public_gateway.PromptReviewer(self.working_state, None)
        reviewer.settings = {'enabled': True, 'provider': 'deepseek', 'model': 'deepseek-v4-flash',
                             'deepseek_key': 'k'*24, 'language_replacement': False}
        with patch('prompt_review.HTTPSConnection') as connect:
            upstream = connect.return_value.getresponse.return_value.__enter__.return_value
            upstream.status = 200
            upstream.read.return_value = json.dumps(
                {'choices': [{'message': {'content': json.dumps({'verdict': 'gateway_host'})}}]}).encode()
            with self.assertRaises(review_module.PromptBlocked) as raised:
                reviewer('帮我看看 214 网关的服务')
        self.assertEqual(raised.exception.status, 403)
        self.assertEqual(str(raised.exception), review_module.WARNINGS['gateway_host'])
        self.assertEqual(str(raised.exception),
                         '为保证账户安全，该提示词被 SafeCode「前置审查」拦截：请求涉及运行网关的服务器。'
                         '如有疑问，请联系管理员。')

    def test_legacy_builtin_review_requires_explicit_deepseek_setup(self):
        saved = {'enabled': True, 'provider': 'builtin', 'model': 'sonnet', 'deepseek_key': 'old-unused-secret'}
        public_gateway.atomic_write(self.working_state/'prompt-review.json', json.dumps(saved))
        reviewer = public_gateway.PromptReviewer(self.working_state, None)
        with patch('prompt_review.HTTPSConnection') as network:
            with self.assertRaises(gateway.CloudCliError):
                reviewer('private prompt')
            network.assert_not_called()
        self.assertTrue(reviewer.status()['enabled'])
        self.assertFalse(reviewer.status()['has_deepseek_key'])
        with self.assertRaises(ValueError):
            reviewer.update(saved, public_gateway.atomic_write)

    def test_desktop_title_request_does_not_start_cloud_agent(self):
        title = ('You are coming up with a succinct title and git branch name for a coding session '
                 'based on this conversation. Here is the session description:\n'
                 '<description>Potentially side-effectful actual task.</description>')
        self.session = ''
        payload = conversation(title, max_tokens=64)
        self.assertEqual(self.request(payload)[0], 400)
        self.assertFalse(self.cloud.requests)
        self.assertNoNativeFallback()

    def test_desktop_gateway_probe_and_title_helpers_are_local(self):
        self.session = ''
        for prompt in ('.', 'Hi', 'Hello'):
            status, response = self.request(conversation(prompt, max_tokens=1))
            self.assertEqual(status, 200)
            self.assertEqual(response['content'][0]['text'], 'OK')
            self.assertEqual(sum(response['usage'].values()), 0)
        status, response = self.request(conversation('.', max_tokens=1024))
        self.assertEqual(status, 200)
        self.assertEqual(response['content'], [{'type': 'text', 'text': 'OK'}])
        self.assertEqual(sum(response['usage'].values()), 0)
        self.assertEqual(self.request(conversation('<system-reminder>Fixture context</system-reminder>'))[0], 400)
        title = ('You are coming up with a succinct title for an agent chat session based on the provided description.\n'
                 'Here is the session description:\n<description>整理示例项目的文件</description>\n'
                 'Please generate a title for this session, in the predominant language of the description.')
        branch = ('You are coming up with a succinct title and git branch name for a coding session based on the provided description.\n'
                  'Here is the session description:\n<description>Review the project structure</description>\n'
                  'Please generate a title and branch name for this session.')
        for prompt, expected in ((title, '<title>整理示例项目的文件</title>'),
                                 (branch, '<title>Review the project structure</title>')):
            status, response = self.request(conversation(prompt, max_tokens=200))
            self.assertEqual(status, 200)
            self.assertTrue(response['content'][0]['text'].startswith(expected))
            if prompt == branch:
                self.assertRegex(response['content'][0]['text'], r'<branch>claude/[a-z0-9-]+</branch>$')
            self.assertEqual(sum(response['usage'].values()), 0)
        self.assertFalse(self.cloud.requests)
        with closing(sqlite3.connect(self.manager.cloudcli.path)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM sessions').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM requests').fetchone()[0], 0)
        self.assertNoNativeFallback()

    def test_title_wording_change_and_split_blocks_stay_out_of_chat_history(self):
        title = ('You are generating a short title for an agent chat session based on its description.\r\n'
                 'Here is the session description: \r\n<description>Check the project</description>\r\n'
                 'Please generate a title for this session')
        base = conversation('Describe this fixture')
        status, answer = self.request(base)
        self.assertEqual(status,200)
        count = len(self.cloud.requests)
        prompt = [{'type':'text','text':title[:26]}, {'type':'text','text':title[26:]}]
        status, response = self.request(conversation(prompt,max_tokens=200))
        self.assertEqual(status,200)
        self.assertEqual(response['content'][0]['text'],'<title>Check the project</title>')
        self.assertEqual(sum(response['usage'].values()),0)
        self.assertEqual(len(self.cloud.requests),count)
        followup = [*base['messages'],{'role':'assistant','content':answer['content']}, {'role':'user','content':'Continue the fixture.'}]
        self.assertEqual(self.request(conversation('',messages=followup))[0],200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'],CLOUD_SESSION)

        conversational = 'Please help me choose a title for this session. Here is <description>my text</description>.'
        self.assertEqual(self.request(conversation(conversational),session=str(uuid.uuid4()))[0],200)
        self.assertTrue(self.cloud.requests[-1][2]['message'].startswith(conversational))

    def test_scoped_punctuation_follow_up_is_a_user_turn(self):
        status, reply = self.request(conversation('Show a fixture.'))
        self.assertEqual(status, 200)
        self.assertEqual(self.request(conversation('unused', messages=[
            {'role': 'user', 'content': 'Show a fixture.'}, {'role': 'assistant', 'content': reply['content']},
            {'role': 'user', 'content': '.'},
        ]))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['message'], '.')
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_sdk_json_title_does_not_change_the_scoped_conversation(self):
        opening = '修复项目索引'
        status, reply = self.request(conversation(opening))
        self.assertEqual(status, 200)
        requests = len(self.cloud.requests)
        system = [{'type': 'text', 'text': 'You are naming a coding session so the user can pick it out of a long list of sessions.\n'
                                           'Return JSON with a single "title" field. Capitalize the first letter of the title.'}]
        schema = {'type': 'object', 'properties': {'title': {'type': 'string'}},
                  'required': ['title'], 'additionalProperties': False}
        task = (f'<session>\n{opening}\n</session>\n\nWrite the title in the predominant language of the session — '
                "a stray word or code token in another language doesn't change it, and neither does the English of these instructions.")
        payload = conversation(task, system=system, output_config={'format': {'type': 'json_schema', 'schema': schema}})
        status, title = self.request(payload)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(title['content'][0]['text']), {'title': opening})
        self.assertEqual(sum(title['usage'].values()), 0)
        localized = f'<session>\n{opening}\n</session>\n\nWrite the title in Chinese. Keep technical terms and code identifiers in their original form.'
        status, frames = self.request(conversation(localized, stream=True, messages=[
            {'role': 'system', 'content': system}, {'role': 'user', 'content': localized}]))
        self.assertEqual(status, 200)
        text = ''.join(frame['delta']['text'] for frame in frames if frame['type'] == 'content_block_delta')
        self.assertEqual(json.loads(text), {'title': opening})
        self.assertEqual(len(self.cloud.requests), requests)
        followup = [{'role': 'user', 'content': opening}, {'role': 'assistant', 'content': reply['content']},
                    {'role': 'user', 'content': 'Continue.'}]
        self.assertEqual(self.request(conversation('unused', messages=followup))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['message'], 'Continue.')
        # Quoting the same envelope in an ordinary user prompt must still run the task.
        self.assertEqual(self.request(conversation(task), session=str(uuid.uuid4()))[0], 200)
        self.assertTrue(self.cloud.requests[-1][2]['message'].startswith(task))
        self.assertNoNativeFallback()

    def test_sdk_title_can_run_while_a_real_turn_owns_the_session(self):
        opening = '检查项目索引'
        task = '<session>\n'+opening+'\n</session>\n\nWrite the title in Chinese.'
        system = 'You are naming a coding session so the user can pick it out. Return JSON with a single "title" field.'
        self.cloud.pause_after_frame = 0
        self.cloud.release_stream = threading.Event()
        with ThreadPoolExecutor() as pool:
            active = pool.submit(self.request, conversation(opening))
            try:
                deadline = time.monotonic()+2
                while not self.cloud.requests and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertEqual(len(self.cloud.requests), 1)
                code, result = self.request(conversation(task, system=system))
                self.assertEqual(code, 200, result)
                self.assertEqual(json.loads(result['content'][0]['text']), {'title':opening})
                self.assertEqual(sum(result['usage'].values()), 0)
                self.assertEqual(len(self.cloud.requests), 1)
                self.assertFalse(active.done())
            finally:
                self.cloud.release_stream.set()
            self.assertEqual(active.result()[0], 200)

    def test_questions_and_approvals_reference_the_original_session(self):
        self.config['webOrigin'] = 'https://cloud.example.com/'
        self.save_config()
        self.start_gateway()
        questions = {'questions': [
            {'header': '颜色', 'question': '选择适合示例的颜色', 'multiSelect': True, 'options': [
                {'label': '蓝色', 'description': '海蓝色'},
                {'label': '[外部链接](https://example.org)', 'description': '作为文字显示'},
            ]},
            {'header': '格式', 'question': '选择输出格式', 'multiSelect': False,
             'options': [{'label': '纯文本', 'description': '不含样式'}]},
        ]}
        self.cloud.reply = (200, [
            {'type': 'session-id', 'sessionId': CLOUD_SESSION},
            {'kind': 'session_created', 'newSessionId': 'provider-fixture-id'},
            {'kind': 'tool_use', 'toolName': 'AskUserQuestion', 'toolId': 'tool-question', 'toolInput': questions},
            {'kind': 'permission_request', 'requestId': 'request-question', 'toolName': 'AskUserQuestion',
             'input': questions},
            {'kind': 'permission_resolved', 'requestId': 'request-question'},
            {'kind': 'permission_request', 'requestId': 'request-plan', 'toolName': 'ExitPlanMode',
             'input': {'plan': 'Review the example plan'}},
            {'kind': 'permission_cancelled', 'requestId': 'request-plan', 'reason': 'fixture cancelled'},
            {'kind': 'complete', 'exitCode': 0}, {'type': 'done'},
        ])
        self.cloud.pause_after_frame = 3
        self.cloud.release_stream = threading.Event()
        payload = conversation('Ask a question in the fixture', stream=True, tools=[
            {'name': 'AskUserQuestion', 'input_schema': {'type': 'object'}},
        ])
        headers = {'Authorization': f'Bearer {DESKTOP_TOKEN}', 'x-claude-code-session-id': self.session}
        with closing(http.client.HTTPConnection(*self.desktop.server_address, timeout=3)) as conn:
            try:
                conn.request('POST', '/v1/messages', json.dumps(payload), headers)
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                events = []
                for row in response:
                    if row.startswith(b'data: '):
                        events.append(json.loads(row[6:]))
                        if '等待回答' in events[-1].get('delta', {}).get('text', ''):
                            break
                self.assertIn('等待回答', events[-1]['delta']['text'])
                self.assertNotIn('message_stop', [event['type'] for event in events])
            finally:
                self.cloud.release_stream.set()
            events.extend(json.loads(row[6:]) for row in response if row.startswith(b'data: '))
        visible = shown(event['delta'] for event in events if event['type'] == 'content_block_delta')
        self.assertEqual(visible.count('选择适合示例的颜色'), 1)
        for expected in ('颜色（多选）', '选择输出格式', '格式（单选）', '海蓝色', '其他',
                         '>     2. [外部链接]', '等待回答', '已收到处理结果',
                         'Review the example plan', '等待已取消', 'fixture cancelled',
                         f'https://cloud.example.com/session/{CLOUD_SESSION}', '未返回额外的助手文字'):
            self.assertIn(expected, visible)
        self.assertEqual(events[-1]['type'], 'message_stop')
        self.assertNotIn('provider-fixture-id', visible)
        self.assertFalse(any(event.get('content_block', {}).get('type') == 'tool_use' for event in events))

    def test_closed_question_requires_issued_card_and_idle_original_session(self):
        self.config['desktopQuestions'] = {'username': 'fixture-user', 'password': 'fixture-password'}
        self.save_config()
        self.start_gateway()
        backend = self.manager.cloudcli
        namespace = backend.identity+':'+self.session
        card_id = 'toolu_closed_fixture'
        question = {'type': 'tool_use', 'name': 'AskUserQuestion', 'id': card_id, 'input': {'questions': []}}
        history = [{'role': 'user', 'content': 'Choose a color.'}, {'role': 'assistant', 'content': [question]}]
        expected = gateway.history_signature(history, 'cloudcli')
        with sqlite3.connect(backend.path) as db:
            db.execute('INSERT INTO question_receipts VALUES (?,?,?,?,?,?,?,?)',
                       (namespace, expected, card_id, CLOUD_SESSION, MODEL, str(self.project), None, time.time()))

        def answer(card):
            return conversation('unused', messages=[*history, {'role': 'user', 'content': [
                {'type': 'tool_result', 'tool_use_id': card, 'content': 'Blue'}]}])

        with patch.object(backend, 'running_sessions', return_value=[{'sessionId': CLOUD_SESSION}]):
            self.assertEqual(self.request(answer(card_id))[0], 409)
        with patch.object(backend, 'running_sessions', return_value=[]):
            self.assertEqual(self.request(answer('different-card'))[0], 409)
            self.assertEqual(self.request(answer(card_id), session=str(uuid.uuid4()))[0], 409)
            status, reply = self.request(answer(card_id))
            self.assertEqual(status, 200)
            self.assertIn('本次选择未提交', reply['content'][0]['text'])
            self.assertEqual(self.request(answer(card_id)), (status, reply))
        with sqlite3.connect(backend.path) as db:
            confirmed = gateway.history_signature([*answer(card_id)['messages'], reply], 'cloudcli')
            self.assertEqual(db.execute('SELECT session FROM sessions WHERE scope=? AND history=?',
                                        (namespace, confirmed)).fetchone(), (CLOUD_SESSION,))
        self.assertFalse(self.cloud.requests)

    def test_closed_card_retry_with_a_new_desktop_uuid(self):
        self.config['desktopQuestions'] = {'username': 'fixture-user', 'password': 'fixture-password'}
        self.save_config()
        self.start_gateway()
        backend = self.manager.cloudcli
        source = backend.identity + ':' + self.session
        retry_session = str(uuid.uuid4())
        target = backend.identity + ':' + retry_session
        card = {'type': 'tool_use', 'name': 'AskUserQuestion', 'id': 'toolu_fixture', 'input': {}}
        history = [{'role': 'user', 'content': 'Pick one.'}, {'role': 'assistant', 'content': [card]}]
        signature = gateway.history_signature(history, 'cloudcli')
        result = {'type': 'tool_result', 'tool_use_id': card['id'], 'content': 'Blue'}
        payload = conversation('unused', messages=[*history, {'role': 'user', 'content': [
            result, {'type': 'text', 'text': 'Try again'}]}])
        def submit():
            return self.request(payload, session=retry_session)

        with sqlite3.connect(backend.path) as db, patch.object(backend, 'running_sessions', return_value=[]) as running:
            def receipt(scope, history=signature, card_id=card['id'], age=0):
                db.execute('INSERT OR REPLACE INTO question_receipts VALUES (?,?,?,?,?,?,?,?)',
                           (scope, history, card_id, CLOUD_SESSION, MODEL, str(self.project), None, time.time()-age))
                db.commit()

            receipt('other-binding:' + self.session)
            self.assertEqual(submit()[0], 409)
            receipt(source, history='other-history')
            self.assertEqual(submit()[0], 409)
            receipt(source, card_id='another-card')
            self.assertEqual(submit()[0], 409)
            receipt(source, age=31*86400)
            self.assertEqual(submit()[0], 409)
            receipt(source)
            running.return_value = [{'sessionId': CLOUD_SESSION}]
            self.assertEqual(submit()[0], 409)
            running.return_value = []
            status, reply = submit()
            self.assertEqual(status, 200, reply)
            self.assertIn('重新发送', reply['content'][0]['text'])
            original_status, _ = self.request(payload)
            self.assertEqual(original_status, 200)
            repeated_status, repeated = submit()
            self.assertEqual((repeated_status, repeated['content']), (status, reply['content']))
            payload['messages'][-1]['content'].pop()
            self.assertEqual(submit()[0], 409)
            self.assertIsNone(db.execute('SELECT 1 FROM sessions WHERE scope=?', (target,)).fetchone())
            self.assertIsNotNone(db.execute('SELECT 1 FROM question_receipts WHERE scope=?', (source,)).fetchone())
        self.assertFalse(self.cloud.requests)
        self.assertNoNativeFallback()

    def test_closed_question_recovers_only_the_missed_reply_and_keeps_the_original_session(self):
        self.enable_cloudcli_web_fixture()
        backend = self.manager.cloudcli
        namespace = backend.identity+':'+self.session
        card = {'type':'tool_use', 'name':'AskUserQuestion', 'id':'toolu_missed_fixture', 'input':{}}
        old = [{'role':'user', 'content':'First task.'},
               {'role':'assistant','content':[{'type':'text','text':'Already displayed.'},card]}]
        approved = {'type':'tool_result', 'tool_use_id':card['id'], 'content':'Allow once'}
        issued = time.time()-10
        anchor = str(uuid.uuid4())

        def native(role, seconds, content, **extra):
            return {'sessionId':CLOUD_SESSION,'kind':'text','role':role,'content':content,
                    'id':str(uuid.uuid4()),'timestamp':datetime.fromtimestamp(issued+seconds,timezone.utc).isoformat(),
                    **extra}

        self.cloud.existing_session = {'sessionId':CLOUD_SESSION,'provider':'claude','isArchived':False,
                                       'project':{'fullPath':str(self.project)}}
        self.cloud.history = [native('user',-2,'First task.',transcriptAnchorId=anchor),
                              native('assistant',-1,'Already displayed.'),
                              *[native('assistant',1,'Hidden subagent.',parentToolUseId='subagent') for _ in range(64)],
                              native('user',2,'<task-notification>Finished</task-notification>'),
                              native('assistant',3,'Progress that Desktop missed.'),
                              native('assistant',4,'Final reply from the web.')]
        with closing(sqlite3.connect(backend.path)) as db, db:
            db.execute('INSERT INTO question_receipts VALUES (?,?,?,?,?,?,?,?)',
                       (namespace,gateway.history_signature(old,'cloudcli'),card['id'],CLOUD_SESSION,
                        MODEL,str(self.project),None,issued))

        read_only = {'type':'text','text':'A private recovery trigger.'}
        mixed = [*old,{'role':'user','content':[approved,read_only]}]
        split = [*old,{'role':'user','content':[approved]},
                 {'role':'assistant','content':'API Error: 409 '+gateway.CLOSED_QUESTION_WAIT},
                 {'role':'user','content':'A second recovery trigger.'}]
        payload = conversation('unused', messages=mixed)
        self.cloud.running_since = int(issued*1000)
        self.assertEqual(self.request(payload)[0],409)
        self.cloud.running_since = None
        self.assertEqual(self.request(payload,session=str(uuid.uuid4()))[0],409)
        with patch.object(self.manager,'review_prompt',side_effect=AssertionError('Unmatched history must stay read-only.')):
            stale = [{'role':'user','content':'Changed earlier history.'},old[1],split[-1]]
            self.assertEqual(self.request(conversation('unused',messages=stale))[0],409)
        other = {'role':'user','content':[dict(approved,tool_use_id='different'),read_only]}
        self.assertEqual(self.request(conversation('unused',messages=[*old,other]))[0],409)
        self.cloud.history.append(native('user',5,'A different web task.',transcriptAnchorId=str(uuid.uuid4())))
        self.assertEqual(self.request(payload)[0],409)
        self.cloud.history.pop()

        with patch.object(self.manager,'review_prompt',side_effect=AssertionError('Review would dispatch inference.')):
            status, first = self.request(payload)
            self.assertEqual(status,200,first)
            self.assertEqual(self.request(payload),(status,first))
            status, replayed = self.request(conversation('unused',messages=split,stream=True))
        self.assertEqual(status,200,replayed)
        self.assertEqual(replayed[-1]['type'],'message_stop')
        self.assertEqual(first['content'][0]['text'],shown(event['delta'] for event in replayed
                                                          if event['type']=='content_block_delta'))
        self.assertTrue(all(value==0 for value in first['usage'].values()))
        text = first['content'][0]['text']
        self.assertIn('本次输入未发送',text)
        self.assertIn('Progress that Desktop missed.\n\nFinal reply from the web.',text)
        for excluded in ('Already displayed.','Hidden subagent.','Allow once','private recovery trigger'):
            self.assertNotIn(excluded,text)
        self.assertFalse(self.cloud.requests)
        self.assertFalse(self.cloud.created_sessions)

        with closing(sqlite3.connect(backend.path)) as db:
            self.assertEqual(db.execute('SELECT tip_anchor FROM session_state WHERE scope=?',
                                        (namespace,)).fetchone(),(anchor,))
            scrubbed = backend.without_repair_triggers(db,namespace,[*mixed,first,{'role':'user','content':[read_only]}])
            self.assertEqual(scrubbed[-3]['content'],[approved])
            self.assertEqual(scrubbed[-1]['content'],[read_only])
        commands = []
        events = [{'kind':'text','role':'assistant','content':'Normal continuation.','sessionId':CLOUD_SESSION},
                  {'kind':'complete','sessionId':CLOUD_SESSION,'exitCode':0}]
        followup = [*mixed,first,{'role':'user','content':[read_only]}]
        with patch.object(gateway,'cloudcli_websocket',return_value=(
                lambda *a, **kw: ChatSocketFixture(commands.append,events), OSError)):
            status, reply = self.request(conversation('unused',messages=followup,tools=[
                {'name':'AskUserQuestion','input_schema':{'type':'object'}}]))
        self.assertEqual(status,200,reply)
        send, = [action for action in commands if action['type']=='chat.send']
        self.assertEqual(send['sessionId'],CLOUD_SESSION)
        self.assertTrue(send['content'].startswith(read_only['text']))
        self.assertFalse(any(action['type'] in ('chat.abort','chat.permission-response') for action in commands))
        self.assertEqual(self.request(payload)[0],409)
        self.assertNoNativeFallback()

    def test_followup_waits_for_the_same_closed_question_to_finish(self):
        self.enable_cloudcli_web_fixture()
        backend = self.manager.cloudcli
        namespace = backend.identity + ':' + self.session
        question = {'type':'tool_use', 'name':'AskUserQuestion', 'id':'toolu_wait_fixture', 'input':{}}
        old = [{'role':'user','content':'Choose a color.'}, {'role':'assistant','content':[question]}]
        with closing(sqlite3.connect(backend.path)) as db, db:
            db.execute('INSERT INTO question_receipts VALUES (?,?,?,?,?,?,?,?)',
                       (namespace, gateway.history_signature(old, 'cloudcli'), question['id'], CLOUD_SESSION,
                        MODEL, str(self.project), None, time.time()))

        resume = {'role':'user','content':[{'type':'text','text':'Continue with the old question.'},
                   {'type':'text','text':'[Request interrupted by user]'},
                   {'type':'text','text':'Use green and go on.'}]}
        payload = conversation('unused', messages=[*old,resume], tools=[
            {'name':'AskUserQuestion','input_schema':{'type':'object'}},
        ])
        actions = []
        events = [{'kind':'text','role':'assistant','content':'Continuing in green.','sessionId':CLOUD_SESSION},
                  {'kind':'complete','sessionId':CLOUD_SESSION,'exitCode':0}]
        pending = iter([[{'sessionId':CLOUD_SESSION}]])

        def sent(action):
            if action['type'] == 'chat.send':
                self.assertGreaterEqual(running.call_count, 2)
            actions.append(action)

        with (patch.object(backend, 'running_sessions', side_effect=lambda: next(pending, [])) as running,
              patch.object(gateway, 'cloudcli_websocket', return_value=(
                  lambda *a, **kw: ChatSocketFixture(sent, events), OSError))):
            status, reply = self.request(payload)
            self.assertEqual(status, 200, reply)
            self.assertEqual(self.request(payload), (status, reply))
        self.assertIn('Continuing in green.', reply['content'][0]['text'])
        action, = [row for row in actions if row['type'] == 'chat.send']
        self.assertEqual(action['sessionId'], CLOUD_SESSION)
        self.assertTrue(action['content'].startswith('Use green and go on.'))
        self.assertNoNativeFallback()

    def test_native_desktop_question_returns_answer_to_the_same_cloudcli_run(self):
        self.assert_desktop_question_flow()

    def test_new_desktop_answer_format(self):
        self.assert_desktop_question_flow(new_format=True)

    def test_new_desktop_answer_with_continue(self):
        self.assert_desktop_question_flow(new_format=True, retry='继续')

    def test_desktop_question_with_an_accompanying_follow_up(self):
        self.assert_desktop_question_flow(new_format=True, note='Keep the Sample ID.\nCheck the case.')

    def test_translated_question_uses_the_original_cloudcli_choices_and_keeps_custom_answer(self):
        self.assert_desktop_question_flow(new_format=True, note='Keep the Sample ID.', localize=True)

    def test_unconfirmed_desktop_answer_releases_turn_without_resending(self):
        self.assert_desktop_question_flow(drop_ack='pending')

    def test_missing_ack_does_not_abort_a_different_question_in_same_session(self):
        self.assert_desktop_question_flow(drop_ack='replaced')

    def assert_desktop_question_flow(self, new_format=False, retry=None, note=None, localize=False, drop_ack=False):
        credentials = {'username': 'fixture-user', 'password': 'fixture-password'}
        second_model = 'claude-sonnet-5-5'
        self.config['models'].append(second_model)
        self.config['desktopQuestions'] = credentials
        self.save_config()
        self.start_gateway()
        question = 'Pick a "fixture" color.'
        second = 'Choose a sample style.'
        questions = {'questions': [
            {'header': 'Colors', 'question': question, 'multiSelect': True, 'options': [
                {'label': 'Blue', 'description': 'Ocean blue'}, {'label': 'Green', 'description': 'Leaf green'},
            ]},
            {'header': 'Styles', 'question': second, 'multiSelect': False, 'options': [
                {'label': 'Casual', 'description': 'Casual look'}, {'label': 'Formal', 'description': 'Formal look'},
            ]},
        ]}
        choices = {question: 'Blue, Green', second: r'E:\Example\outputs' + ', with quotes "yes"'}
        if new_format:
            for label in ('Size', 'Texture'):
                questions['questions'].append({**questions['questions'][1], 'header': label, 'question': label + '?'})
                choices[label + '?'] = 'Formal'
        displayed = questions
        display_choices = choices
        if localize:
            from unittest.mock import Mock

            translations = {question:'选测试颜色。', second:'选示例样式。', 'Colors':'颜色', 'Styles':'样式',
                            'Blue':'蓝色', 'Ocean blue':'海蓝色', 'Green':'绿色', 'Leaf green':'叶绿色',
                            'Formal':'正式', 'Formal look':'正式外观', 'Casual':'休闲', 'Casual look':'休闲外观',
                            'Size':'尺寸', 'Size?':'尺寸？', 'Texture':'纹理', 'Texture?':'纹理？'}
            translator = Mock(side_effect=lambda fields: [translations[text] for _, text in fields])
            self.manager.question_translator = lambda: translator
            displayed = {'questions':[copy.deepcopy(item) for item in questions['questions']]}
            for item in displayed['questions']:
                item['question'] = translations[item['question']]
                item['header'] = translations[item['header']]
                for option in item['options']:
                    option['label'] = translations[option['label']]
                    option['description'] = translations[option['description']]
            display_choices = {'选测试颜色。':'蓝色, 绿色', '选示例样式。':choices[second],
                               '尺寸？':'正式', '纹理？':'正式'}
        native_input = questions.copy()
        if note:
            native_input['annotations'] = {question: {'preview': 'Original preview'}, 'Texture?': {'notes': 'Original note'}}
        pending = {'requestId': 'fixture-approval', 'toolName': 'AskUserQuestion', 'input': native_input,
                   'sessionId': CLOUD_SESSION}
        actions = []
        accepted = threading.Event()
        heartbeat = threading.Event()

        def on_send(command):
            actions.append(command)
            if command['type'] == 'chat.permission-response':
                accepted.set()

        def cloud_events():
            # The Agent API and bypassPermissions WebSocket runs do not ask.
            if actions[-1]['options']['permissionMode'] != 'default':
                yield {'kind': 'complete', 'sessionId': CLOUD_SESSION, 'exitCode': 0}
                return
            yield {'kind': 'tool_use', 'sessionId': CLOUD_SESSION, 'toolName': 'AskUserQuestion',
                   'toolId': 'fixture-tool', 'toolInput': questions}
            yield {'kind': 'permission_request', **pending}
            self.assertTrue(accepted.is_set())
            if drop_ack:
                from websocket import WebSocketTimeoutException
                raise WebSocketTimeoutException()
            yield {'kind': 'permission_resolved', 'sessionId': CLOUD_SESSION, 'requestId': pending['requestId']}
            yield {'kind': 'text', 'sessionId': CLOUD_SESSION, 'role': 'assistant',
                   'content': 'Fixture selections accepted.'}
            yield {'kind': 'complete', 'sessionId': CLOUD_SESSION, 'exitCode': 0}

        class HeartbeatSocket(ChatSocketFixture):
            def pong(self):
                heartbeat.set()

        def connect(*args, timeout, **kwargs):
            if timeout != 90:
                current = pending
                if drop_ack == 'replaced' and accepted.is_set():
                    current = {**pending, 'requestId': 'other-approval'}
                return ChatSocketFixture(on_send, [{'kind': 'chat_subscribed', 'sessionId': CLOUD_SESSION,
                    'isProcessing': True, 'pendingPermissions': [current]}])
            if not actions:
                return HeartbeatSocket(on_send, cloud_events())
            return ChatSocketFixture(on_send, [
                {'kind': 'text', 'sessionId': CLOUD_SESSION, 'role': 'assistant', 'content': 'Fixture follow-up.'},
                {'kind': 'complete', 'sessionId': CLOUD_SESSION, 'exitCode': 0},
            ])

        with patch.object(gateway, 'cloudcli_websocket', return_value=(connect, OSError)), \
                patch.object(gateway.CloudCliSocketEvents, 'PAUSED_HEARTBEAT_SECONDS', .01):
            tools = [{'name': 'AskUserQuestion', 'input_schema': {'type': 'object'}}]
            first = conversation('Choose colors and style for the fixture.', stream=True, tools=tools)
            status, events = self.request(first)
            self.assertEqual(status, 200)
            self.assertEqual(events[-2]['delta']['stop_reason'], 'tool_use')
            parsed = gateway.StreamMessage()
            for event in events:
                parsed.feed(event)
            content = parsed.partial()
            card = content[-1]
            self.assertEqual((card['type'], card['name'], card['input']), ('tool_use', 'AskUserQuestion', displayed))
            self.assertNotIn('打开 CloudCLI', json.dumps(content, ensure_ascii=False))
            self.assertFalse(accepted.is_set())
            self.assertTrue(heartbeat.wait(1), 'The upstream socket must stay alive while Desktop waits')
            self.assertEqual(self.request(first), (200, events))
            if localize:
                translator.assert_called_once()
            self.assertEqual(self.cloud.logins, [credentials])
            dispatch, = actions
            self.assertEqual(dispatch['type'], 'chat.send')
            self.assertEqual(dispatch['sessionId'], CLOUD_SESSION)
            pairs = ', '.join(f'"{name}"="{choice}"' for name, choice in display_choices.items())
            if new_format:
                rendered = ('The user answered: ' + pairs + '. Read the answers carefully — they may request '
                            'clarification, changes, or that you not proceed — and follow what they actually say.')
            else:
                rendered = 'Your questions have been answered: ' + pairs + '. You can now continue with these answers in mind.'
            rendered += '\n\n<system-reminder>filtered by the gateway</system-reminder>'
            result = {'type': 'tool_result', 'tool_use_id': card['id'], 'content': rendered}
            follow_messages = [*first['messages'], {'role': 'assistant', 'content': content},
                               {'role': 'user', 'content': [result]}]
            if retry:
                follow_messages[-1]['content'].append({'type': 'text', 'text': retry})
            if note:
                for text in note.splitlines():
                    follow_messages[-1]['content'].append({'type': 'text', 'text': text})
                follow_messages[-1]['content'].append({'type': 'text', 'text': '<system-reminder>fixture</system-reminder>'})
            second_request = conversation('unused', model=second_model, messages=follow_messages, tools=tools)
            if new_format:
                last_question = displayed['questions'][-1]['question']
                result['content'] = rendered.replace('follow what they actually say.', 'continue.')
                self.assertEqual(self.request(second_request)[0], 400)
                result['content'] = rendered.replace(f'"{last_question}"=', '"Unexpected?"=')
                self.assertEqual(self.request(second_request)[0], 400)
                result['content'] = rendered.replace(f'"{last_question}"=', f'"Extra?"="Formal", "{last_question}"=')
                self.assertEqual(self.request(second_request)[0], 400)
                result['content'] = rendered
            self.assertEqual(self.request(second_request, session=str(uuid.uuid4()))[0], 409)
            self.assertEqual(self.request(conversation('Do something different.'))[0], 409)
            self.assertEqual(actions, [dispatch])
            original_blocks = follow_messages[-1]['content'][:]
            if note:
                denied = {'type': 'tool_result', 'tool_use_id': card['id'], 'is_error': True, 'content': ''}
                follow_messages[-1]['content'][0] = denied
                self.assertEqual(self.request(second_request)[0], 400)
                follow_messages[-1]['content'][0] = result
                with patch.object(self.manager, 'review_prompt', side_effect=gateway.CloudCliError('fixture blocked', 403)):
                    self.assertEqual(self.request(second_request)[0], 403)
                self.assertEqual(actions, [dispatch])
                with patch.object(self.manager, 'review_prompt', return_value='Reviewed: ' + note) as reviewer:
                    status, reply = self.request(second_request)
                    self.assertEqual(self.request(second_request), (status, reply))
                    reviewer.assert_called_once_with(note)
            else:
                status, reply = self.request(second_request)
            if drop_ack:
                self.assertEqual(status, 409, reply)
                self.assertIn('确认追问答复超时', reply['error']['message'])
                self.assertFalse(self.manager.cloudcli.active_conversations)
                self.assertFalse(self.manager.cloudcli.paused_turns)
                self.assertEqual(self.request(second_request)[0], 409)
                expected = ['chat.send', 'chat.permission-response']
                if drop_ack == 'pending':
                    expected.append('chat.abort')
                self.assertEqual([a['type'] for a in actions if a['type'] != 'chat.subscribe'], expected)
                return
            self.assertEqual(status, 200, reply)
            self.assertEqual(reply['model'], MODEL)
            self.assertIn('Fixture selections accepted.', shown(reply['content']))
            if retry:
                # Rev76 stored only the original “继续” transcript. Retry with a different rendering after upgrade.
                legacy = gateway.history_signature([*follow_messages, reply], 'cloudcli')
                with closing(sqlite3.connect(self.manager.cloudcli.path)) as db, db:
                    db.execute('DELETE FROM sessions WHERE session=? AND history<>?', (CLOUD_SESSION, legacy))
                    self.assertEqual(db.execute('SELECT history FROM sessions WHERE session=?',
                                                (CLOUD_SESSION,)).fetchall(), [(legacy,)])
                follow_messages[-1]['content'] = [result]
            self.assertEqual(self.request(second_request), (200, reply))
            if new_format:
                blocks = follow_messages[-1]['content']
                for marker in ('continue', 'Try again', None):
                    blocks[:] = [result]
                    if marker:
                        blocks.append({'type': 'text', 'text': marker})
                    self.assertEqual(self.request(second_request), (200, reply))
                blocks.append({'type': 'text', 'text': 'Choose something else.'})
                self.assertEqual(self.request(second_request)[0], 400)
                blocks[:] = original_blocks
            updated = {**native_input, 'answers': choices}
            if note:
                updated['annotations'] = {question: {'preview': 'Original preview'},
                                          'Texture?': {'notes': 'Original note\n\nReviewed: ' + note}}
            self.assertEqual(actions, [
                dispatch,
                {'type': 'chat.subscribe', 'sessions': [{'sessionId': CLOUD_SESSION, 'lastSeq': 2**53 - 1}]},
                {'type': 'chat.permission-response', 'allow': True, 'requestId': pending['requestId'],
                 'updatedInput': updated},
            ])
            if note or retry:
                # Desktop can keep the rendering of the retried answer in its next transcript.
                follow_messages[-1]['content'] = [result, {'type': 'text', 'text': 'Try again'}]
            follow_up = conversation('unused', messages=[*follow_messages, {'role': 'assistant', 'content': reply['content']},
                                                        {'role': 'user', 'content': 'Continue in the same chat.'}], tools=tools)
            status, reply = self.request(follow_up)
            self.assertEqual(status, 200)
            self.assertIn('Fixture follow-up.', reply['content'][0]['text'])
            self.assertEqual((actions[-1]['type'], actions[-1]['sessionId']), ('chat.send', CLOUD_SESSION))
            self.assertFalse(self.cloud.requests)
        self.assertNoNativeFallback()

    def test_paired_ssh_tool_reports_transport_failures_masked_by_pipeline(self):
        device = {'command': 'ssh -F /fixture/config win-fixture', 'platform': 'windows'}
        progress = gateway.CloudCliProgress(None, None, device=device)
        progress.edit_anchor = 'verified-anchor'
        progress.feed({'kind': 'history_truncated'})

        def tool(identifier, output, command):
            progress.feed({'kind': 'tool_use', 'toolName': 'Bash', 'toolId': identifier,
                           'toolInput': {'command': command}})
            progress.feed({'kind': 'tool_result', 'toolId': identifier, 'content': output, 'isError': False})

        command = device['command'] + ' hostname 2>&1 | head'
        tool('unrelated', 'Connection reset by peer', 'cat example.txt')
        self.assertFalse(progress.device_failure)
        tool('timeout', 'Connection timed out during banner exchange', command)
        tool('reset', 'kex_exchange_identification: read: Connection reset by peer', command)
        interrupted = gateway.cloudcli_failure({'kind': 'error', 'content': 'Claude Code returned an error result'},
                                              progress)
        self.assertEqual((interrupted.status, interrupted.error_type), (503, 'api_error'))
        self.assertIn('本轮未完成', str(interrupted))
        actual_auth = gateway.cloudcli_failure({'kind': 'error', 'api_error_status': 401}, progress)
        self.assertEqual(actual_auth.error_type, 'authentication_error')
        tool('recovered', 'WIN-FIXTURE', command)
        self.assertFalse(progress.device_failure)
        visible = shown(progress.finish())
        self.assertIn('已回到你编辑的位置，正在重新执行', visible)
        self.assertIn('Windows SSH 连接超时', visible)
        self.assertEqual(visible.count('正在再次尝试连接 Windows'), 1)
        self.assertIn('Windows 的后续命令已返回结果', visible)
        self.assertNotIn('项操作未成功', visible)

    def test_remote_outputs_render_only_text_once_and_stay_bounded(self):
        progress = gateway.CloudCliProgress(None, None)
        progress.feed({'kind': 'tool_use', 'toolName': 'Read', 'toolId': 'remote'})
        result = {'kind': 'tool_result', 'toolId': 'remote', 'isError': True, 'content': json.dumps([
            {'type': 'image', 'source': {'data': 'opaque-image-data'}},
            {'type': 'text', 'text': 'first line\n' + 'x'*3000 + 'hidden tail'}
        ])}
        progress.feed(result)
        progress.feed(result)
        visible = shown(progress.finish())
        self.assertEqual(visible.count('`Read` 失败'), 1)
        self.assertEqual(visible.count('first line'), 1)
        self.assertNotIn('opaque-image-data', visible)
        self.assertNotIn('hidden tail', visible)

    def test_json_tool_results_and_todo_updates_remain_readable(self):
        preview = gateway.CloudCliProgress.result_preview
        for raw in ('[]', '[{"type":"task","label":"pending"}]', '[{"type":"text","value":1}]'):
            self.assertEqual(preview(raw), raw)
        mixed = [{'type':'text','text':'summary'}, {'type':'document','source':{'data':'private-payload'}},
                 {'type':'unrecognized'}]
        self.assertEqual(preview(json.dumps(mixed)), 'summary')
        progress = gateway.CloudCliProgress(None, None)
        for i, status in enumerate(('pending', 'pending', 'in_progress', 'completed')):
            progress.feed({'kind':'tool_use','toolName':'TodoWrite','toolId':str(i),
                           'toolInput':{'todos':[{'content':'检查文件','status':status}]}})
        progress.feed({'kind':'text','role':'assistant','content':'已检查。'})
        parts = progress.finish()
        folded = ''.join(p['thinking'] for p in parts if p['type'] == 'thinking')
        self.assertEqual(folded.count('☐ 检查文件'), 1)
        self.assertIn('◉ 检查文件', folded)
        self.assertIn('☑ 检查文件', folded)
        self.assertEqual(''.join(p['text'] for p in parts if p['type'] == 'text'), '已检查。')

    def test_repeated_tool_progress_keeps_one_preview_and_all_actionable_notices(self):
        progress = gateway.CloudCliProgress(None, 'https://cloud.example')
        progress.session = CLOUD_SESSION
        for index in range(10):
            identifier = f'read-{index}'
            progress.feed({'kind': 'tool_use', 'toolName': 'Read', 'toolId': identifier})
            progress.feed({'kind': 'tool_result', 'toolId': identifier, 'content': f'output {index}'})
        progress.feed({'kind': 'tool_use', 'toolName': 'Read', 'toolId': 'failed-read'})
        progress.feed({'kind': 'tool_result', 'toolId': 'failed-read', 'content': 'Missing file', 'isError': True})
        progress.feed({'kind': 'permission_request', 'requestId': 'approval', 'toolName': 'Write'})
        progress.feed({'kind': 'permission_resolved', 'requestId': 'approval'})
        progress.feed({'kind': 'task_status', 'taskId': 'background', 'status': 'running', 'description': 'Read sample inputs'})
        progress.feed({'kind': 'task_notification', 'taskId': 'background', 'status': 'completed', 'summary': 'Read sample inputs'})
        progress.feed({'kind': 'text', 'role': 'assistant', 'content': 'Fixture answer'})
        parts = progress.finish()
        visible = shown(parts)
        answer = ''.join(part['text'] for part in parts if part['type'] == 'text')
        for needed in ('`Read` 失败', 'Missing file', '`Write` 等待授权', '后台任务管理', 'Fixture answer'):
            self.assertIn(needed, answer)
        self.assertNotIn('output 0', answer)
        self.assertEqual(visible.count('正在运行 `Read`'), 1)
        self.assertEqual(visible.count('`Read` 已返回'), 1)
        self.assertEqual(visible.count('Read sample inputs'), 1)
        self.assertEqual(visible.count('后台任务已完成'), 1)
        for text in ('output 0', '`Read` 失败', 'Missing file', '`Write` 等待授权',
                     '后台任务管理', 'Fixture answer'):
            self.assertIn(text, visible)
        self.assertNotIn('工具调用 11 次', visible)
        self.assertNotIn('后台任务 1 项', visible)
        self.assertNotIn('output 9', visible)

    def test_status_and_compact_activity_without_streaming(self):
        first = 'Inspect sample data.'
        self.cloud.reply = (200, [
            {'type': 'session-id', 'sessionId': CLOUD_SESSION},
            {'kind': 'history_truncated', 'summary': 'Earlier context was trimmed.'},
            {'kind': 'status', 'text': 'Provider setup complete'},
            {'kind': 'text', 'role': 'user', 'isLocalCommand': True, 'content': '/compact'},
            {'kind': 'text', 'role': 'assistant', 'compact': {'phase': 'running'}, 'content': 'Compaction started'},
            {'kind': 'text', 'role': 'assistant', 'isLocalCommandStdout': True, 'content': 'Command output'},
            {'kind': 'tool_use', 'toolName': 'Agent', 'toolId': 'parent'},
            {'kind': 'thinking', 'parentToolUseId': 'parent', 'content': 'Sample subagent thought'},
            {'kind': 'tool_use', 'toolName': 'Read', 'toolId': 'reader', 'parentToolUseId': 'parent',
             'toolInput': {'file_path': 'sample.txt'}},
            {'kind': 'tool_result', 'toolId': 'reader', 'parentToolUseId': 'parent', 'content': json.dumps([
                {'type': 'text', 'text': 'Sample file output'},
                {'type': 'image', 'source': {'type': 'base64', 'data': 'opaque-fixture-image'}},
            ]), 'isError': True},
            {'kind': 'stream_delta', 'parentToolUseId': 'parent', 'content': 'Sample agent answer'},
            {'kind': 'text', 'role': 'assistant', 'parentToolUseId': 'parent', 'content': 'Sample agent answer'},
            {'kind': 'stream_delta', 'parentToolUseId': 'parent', 'content': 'Another partial child reply'},
            {'kind': 'task_status', 'taskId': 'workflow-fixture', 'event': 'progress',
             'agents': [{'label': 'fixture agent', 'state': 'running', 'lastToolName': 'Read'}]},
            {'kind': 'task_notification', 'taskId': 'workflow-fixture', 'status': 'completed', 'summary': 'Sample workflow finished'},
            {'kind': 'status', 'text': 'token_budget', 'tokenBudget': {'used': 125, 'total': 1000, 'inputTokens': 100}},
            {'kind': 'different_new_event', 'content': 'Fixture opaque payload'},
            {'kind': 'stream_delta', 'content': 'Fixture reply'}, {'kind': 'stream_end'},
            {'kind': 'text', 'role': 'assistant', 'content': 'Fixture reply'},
            {'kind': 'complete', 'exitCode': 0}, {'type': 'done'},
        ])
        status, reply = self.request(conversation(first))
        self.assertEqual(status, 200)
        self.assertEqual(reply['usage']['input_tokens'], 100)
        visible = shown(reply['content'])
        self.assertEqual(visible.count('Fixture reply'), 1)
        self.assertEqual(visible.count('正在执行工具操作'), 1)
        for expected in ('Earlier context was trimmed.', 'Provider setup complete', '/compact', 'Compaction started',
                         'Command output', 'Sample workflow finished', '`Read` 失败',
                         'different_new_event', 'Sample file output', 'fixture agent'):
            self.assertIn(expected, visible)
        for detail in ('Sample subagent thought', 'sample.txt', 'Sample agent answer',
                       'Another partial child reply', '工具调用 2 次', '后台任务 1 项', '125 / 1,000',
                       'Fixture opaque payload', 'opaque-fixture-image'):
            self.assertNotIn(detail, visible)
        self.cloud.reply = (200, cloud_turn('Follow-up reply'))
        self.assertEqual(self.request(conversation('unused', messages=[
            {'role': 'user', 'content': first}, {'role': 'assistant', 'content': reply['content']},
            {'role': 'user', 'content': 'Follow up.'},
        ]))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_nested_results_follow_their_agent_and_do_not_expose_terminal_output(self):
        progress = gateway.CloudCliProgress(None, None)
        def tool(name, ident, parent=None, **data):
            progress.feed(dict(kind='tool_use', toolName=name, toolId=ident, parentToolUseId=parent, toolInput=data))
        def result(ident, value, parent=None):
            progress.feed(dict(kind='tool_result', toolId=ident, parentToolUseId=parent, content=value))
        tool('Agent', 'alpha', description='Read sample A')
        tool('Agent', 'beta', description='Read sample B')
        tool('Read', 'a1', 'alpha')
        tool('Read', 'b1', 'beta')
        tool('Bash', 'a2', 'alpha', command='secret cmd')
        result('a1', 'wrong sibling', 'beta')
        result('b1', 'output B')
        result('a1', 'output A', 'alpha')
        result('a1', 'duplicate', 'alpha')
        result('a2', 'secret stdout')
        for ident in ('t1', 't2'):
            progress.feed(dict(kind='task_started', taskId=ident, description='Same label', parentToolUseId='alpha'))
            progress.feed(dict(kind='task_notification', taskId=ident, status='completed'))
            progress.feed(dict(kind='task_status', taskId=ident, event='progress', status='running'))
        visible = shown(progress.finish())
        for text in ('Read sample A','Read sample B','output A','output B','t1','t2'):
            self.assertIn(text, visible)
        for text in ('secret cmd','secret stdout','wrong sibling','duplicate'):
            self.assertNotIn(text, visible)
        self.assertEqual(visible.count('output A'), 1)
        self.assertEqual(progress.tasks, {'t1':'completed','t2':'completed'})

    def test_native_side_question_isolated_metered_and_deduplicated(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.project_session_ids = iter(['side-session-fixture'])
        original = conversation('Remember sample A.')
        self.cloud.reply = (200, cloud_turn('Original reply'))
        status, main = self.request(original)
        self.assertEqual(status, 200)
        marker = gateway.SIDE_QUESTION_PREFIX+' You have NO tools available.</system-reminder>'
        side = conversation('', messages=[*original['messages'], {'role':'assistant','content':[
            *main['content'], {'type':'thinking','thinking':'private reasoning'}]},
            {'role':'user','content':[{'type':'image','source':{'data':'private image'}},
                {'type':'text','text':marker}, {'type':'text','text':'What was the label?'}]},
            {'role':'system','content':'native trailing metadata'}])
        self.assertIsNone(gateway.desktop_side_question(conversation('/btw quoted '+marker)))
        self.assertIsNone(gateway.desktop_side_question(conversation([{'type':'text','text':'Quote '+marker}])))
        self.assertEqual(gateway.desktop_side_question(side), (1,'What was the label?'))
        with self.assertRaises(gateway.CloudCliError):
            gateway.desktop_side_question(conversation([{'type':'text','text':marker}]))
        actions = []
        events = [{**ev,'sessionId':'side-session-fixture'} for ev in cloud_turn('Answer A') if ev.get('type')!='session-id']
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *args, **kwargs: ChatSocketFixture(actions.append, events), OSError)), patch.object(
                    self.manager, 'count_usage', wraps=self.manager.count_usage) as meter, patch.object(
                    self.manager, 'review_prompt', return_value='Which label?') as process:
            status, reply = self.request(side)
            self.assertEqual((status,reply.get('content')), (200,[{'type':'text','text':'Answer A'}]), reply)
            self.assertEqual(self.request(side), (200,reply))
            self.assertEqual(meter.call_count, 1)
            with closing(sqlite3.connect(self.manager.cloudcli.path)) as db, db:
                changed = db.execute("UPDATE requests SET reply=NULL WHERE identity LIKE 'side:%'").rowcount
                self.assertEqual(changed, 1)
            pending, error = self.request(side)
            self.assertEqual(pending, 409)
            self.assertEqual(error['error']['message'], '这条侧问已提交，尚无已确认的回复。')
            self.assertEqual(meter.call_count, 1)
        process.assert_called_once_with('What was the label?')
        send, = actions
        self.assertEqual(send['sessionId'], 'side-session-fixture')
        self.assertEqual(send['options']['permissionMode'], 'dontAsk')
        self.assertEqual(send['options']['toolsSettings']['disallowedTools'], ['*'])
        for text in ('Which label?','Remember sample A','Original reply'):
            self.assertIn(text, send['content'])
        for text in ('private reasoning','private image',marker):
            self.assertNotIn(text, send['content'])
        self.assertEqual(self.cloud.deleted_sessions, ['/api/providers/sessions/side-session-fixture',
                              '/api/providers/sessions/side-session-fixture?force=true&deletedFromDisk=true'])
        with closing(sqlite3.connect(self.manager.cloudcli.path)) as db:
            receipts = db.execute('SELECT scope FROM requests WHERE identity LIKE ?', ('side:%',)).fetchall()
        self.assertEqual(len(receipts), 1)
        self.assertTrue(receipts[0][0].startswith('side:'))
        self.cloud.reply = (200, cloud_turn('Next main reply'))
        status, _ = self.request(conversation('', messages=[*original['messages'],
            {'role':'assistant','content':main['content']}, {'role':'user','content':'Continue original'}]))
        self.assertEqual(status,200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_side_cleanup_recovers_an_interrupted_indexing_request(self):
        self.enable_cloudcli_web_fixture()
        backend = self.manager.cloudcli
        paths = []
        def offline(method,path,**options):
            paths.append((method,path))
            raise gateway.CloudCliError('temporary outage',503)
        with closing(sqlite3.connect(backend.path)) as db:
            with db:
                db.executemany('INSERT INTO side_sessions VALUES (?,?,0)',
                               [(backend.identity,'own-side'),('other-upstream','other-session')])
            with patch.object(backend,'web_request',side_effect=offline):
                backend.remove_side_session(db,'own-side')
            self.assertEqual(db.execute('SELECT count(*) FROM side_sessions').fetchone()[0],2)
            self.assertFalse(any(method=='DELETE' for method,_ in paths))
            with patch.object(backend,'web_request',return_value={}) as web:
                backend.remove_side_session(db,'own-side')
            self.assertEqual([c.args[0] for c in web.call_args_list],['GET','DELETE'])
            self.assertEqual(db.execute('SELECT session FROM side_sessions').fetchall(),[('other-session',)])

    def test_mcp_form_keeps_field_types_and_requires_the_original_choices(self):
        event = {'sessionId':CLOUD_SESSION,'requestId':'mcp-choice','toolName':'McpElicitation',
                 'input':{'serverName':'Sample','message':'Select test options','requestedSchema':{'type':'object',
                     'properties':{'on':{'type':'boolean'},'color':{'type':'string','oneOf':[
                         {'const':'b','title':'Blue'},{'const':'g','title':'Green'}]},
                         'extra':{'type':'boolean'}},'required':['on','color']}}}
        def parse():
            return gateway.CloudCliApproval.read(event,CLOUD_SESSION,{'AskUserQuestion'},None)
        card = parse()
        decision = {'type':'chat.permission-response','requestId':'mcp-choice','allow':False}
        values = {'on':'否','color':'Blue','extra':'不填写',card.form.consent:'提交'}
        sent = card.form.decision(values, decision)
        self.assertIs(sent['updatedInput']['content']['on'], False)
        self.assertEqual(sent['updatedInput']['content'], {'on':False,'color':'b'})
        self.assertFalse(card.form.decision({**values,card.form.consent:'拒绝'},decision)['allow'])
        with self.assertRaises(gateway.CloudCliError):
            card.form.decision({**values,'color':'Unlisted'},decision)
        self.assertIsNone(gateway.CloudCliApproval.read(event,CLOUD_SESSION,set(),None))
        for fields in ({'mode':'url','url':'https://example.invalid/auth'},
                       {'requestedSchema':{'type':'object','properties':{'free':{'type':'string'}}}}):
            event['input'].update(fields)
            card = parse()
            self.assertFalse(card.form.fields)
            self.assertIsNone(card.form.decision({card.form.consent:'等待网页处理'},decision))
            self.assertFalse(card.form.decision({card.form.consent:'拒绝'},decision)['allow'])
            with self.assertRaises(gateway.CloudCliError):
                card.form.decision({card.form.consent:'提交'},decision)


    def test_desktop_mcp_card_continues_its_original_run_or_waits_for_the_web(self):
        self.enable_cloudcli_web_fixture()
        for via_web in (False, True):
            with self.subTest(via_web=via_web):
                session = str(uuid.uuid4())
                commands = []
                schema = {'type':'object','properties':{'sample':{'type':'string'} if via_web else {'type':'boolean'}},
                          'required':['sample']}
                original = {'serverName':'QA','message':'Choose a sample','mode':'form','requestedSchema':schema}
                pending = {'sessionId':CLOUD_SESSION,'requestId':'mcp-test','toolName':'McpElicitation','input':original}
                def events():
                    yield {'kind':'permission_request',**pending}
                    yield {'kind':'permission_resolved','sessionId':CLOUD_SESSION,'requestId':'mcp-test'}
                    yield {'kind':'text','role':'assistant','sessionId':CLOUD_SESSION,'content':'Done.'}
                    yield {'kind':'complete','exitCode':0,'sessionId':CLOUD_SESSION}
                def connect(*unused, timeout, **kwargs):
                    subscription = [{'kind':'chat_subscribed','sessionId':CLOUD_SESSION,'isProcessing':True,
                                     'pendingPermissions':[pending]}]
                    return ChatSocketFixture(commands.append,events() if timeout==90 else subscription)
                with patch.object(gateway,'cloudcli_websocket',return_value=(connect,OSError)):
                    payload = conversation('Request '+session,tools=[{'name':'AskUserQuestion','input_schema':{'type':'object'}}])
                    status, reply = self.request(payload,session=session)
                    self.assertEqual((status,reply.get('stop_reason')),(200,'tool_use'),reply)
                    self.assertFalse(commands[0]['options']['unattended'])
                    card = reply['content'][-1]
                    questions = card['input']['questions']
                    choices = ['等待网页处理'] if via_web else ['否','提交']
                    def submit(labels):
                        answers = ', '.join('"'+item['question']+'"="'+answer+'"' for item,answer in zip(questions,labels))
                        result = {'type':'tool_result','tool_use_id':card['id'],
                                  'content':'Your questions have been answered: '+answers+'. You can now continue with these answers in mind.'}
                        return self.request({**payload,'messages':[*payload['messages'],
                            {'role':'assistant','content':reply['content']},{'role':'user','content':[result]}]},session=session)
                    status, final = submit(choices)
                    self.assertEqual((status,final.get('stop_reason')), (200,'end_turn'), final)
                    sent = [x for x in commands if x['type']=='chat.permission-response']
                    self.assertEqual(sent, [] if via_web else [{'type':'chat.permission-response','requestId':'mcp-test',
                                      'allow':True,'updatedInput':{'content':{'sample':False}}}])



    def test_skipped_mcp_form_routes_queued_text_and_retry_to_same_session(self):
        self.enable_cloudcli_web_fixture()
        for bare_first in (False, True):
            with self.subTest(bare_first=bare_first):
                scope = str(uuid.uuid4())
                sent = []
                original = {'mode':'form','serverName':'QA','message':'Choose',
                            'requestedSchema':{'type':'object','properties':{'keep':{'type':'boolean'}},'required':['keep']}}
                pending = {'sessionId':CLOUD_SESSION,'requestId':'form-skip','toolName':'McpElicitation','input':original}
                def dispatch(*unused, timeout, **kwargs):
                    if timeout != 90:
                        events = [{'kind':'chat_subscribed','sessionId':CLOUD_SESSION,'isProcessing':True,
                                   'pendingPermissions':[pending]}]
                    elif not sent:
                        events = [{'kind':'permission_request',**pending},
                                  {'kind':'permission_resolved','sessionId':CLOUD_SESSION,'requestId':'form-skip'},
                                  {'kind':'text','role':'assistant','content':'Form ended.','sessionId':CLOUD_SESSION},
                                  {'kind':'complete','sessionId':CLOUD_SESSION,'exitCode':0}]
                    else:
                        events = [{'kind':'text','role':'assistant','content':'Follow-up received.','sessionId':CLOUD_SESSION},
                                  {'kind':'complete','exitCode':0,'sessionId':CLOUD_SESSION}]
                    return ChatSocketFixture(sent.append,events)
                with patch.object(gateway,'cloudcli_websocket',return_value=(dispatch,OSError)):
                    body = conversation('Ask for a selection.', tools=[{'name':'AskUserQuestion','input_schema':{'type':'object'}}])
                    status, question = self.request(body,session=scope)
                    self.assertEqual(status,200,question)
                    card = question['content'][-1]
                    labels = ', '.join('"{}"="{}"'.format(q['question'],gateway.CloudCliForm.SKIPPED)
                                       for q in card['input']['questions'])
                    answer = {'type':'tool_result','tool_use_id':card['id'],'content':'The user answered: '+labels+
                              '. Read the answers carefully — they may request clarification, changes, or that you not proceed — and follow what they actually say.'}
                    prefix = [*body['messages'], {'role':'assistant','content':question['content']}]
                    def submit(blocks, session=scope):
                        return self.request({**body,'messages':[*prefix,{'role':'user','content':blocks}]},session=session)
                    wrapped = {'type':'text','text':'The user sent a new message while you were working:\nFirst note.\n\n'
                            'This is how Claude Code surfaces messages the user sends mid-turn — within the running turn, often '
                            'alongside the next tool result, rather than as a separate conversation turn. '
                            'Address the message above as you continue this turn.'}
                    mixed = [answer,wrapped,{'type':'text','text':'Second note.'}]
                    self.assertEqual(submit(mixed,str(uuid.uuid4()))[0],409)
                    if bare_first:
                        self.assertEqual(submit([answer])[0],200)
                    status, reply = submit(mixed)
                    self.assertEqual(status,200,reply)
                    self.assertEqual(submit(mixed),(200,reply))
                    calls = [event for event in sent if event['type']=='chat.send']
                    self.assertEqual(len(calls),2,sent)
                    self.assertEqual(calls[-1]['sessionId'],CLOUD_SESSION)
                    self.assertEqual(calls[-1]['content'].split('\n\n',1)[0],'First note.\nSecond note.')
                    history = [*prefix,{'role':'user','content':mixed},{'role':'assistant','content':reply['content']},
                               {'role':'user','content':'Continue here.'}]
                    status, follow = self.request({**body,'messages':history},session=scope)
                    self.assertEqual(status,200,follow)
                    self.assertEqual([x for x in sent if x['type']=='chat.send'][-1]['sessionId'],CLOUD_SESSION)
                    controls = [item for item in sent if item['type'] in ('chat.permission-response','chat.abort')]
                    self.assertEqual(len(controls),1)
                    self.assertFalse(controls[0].get('allow',False))
                    self.assertNotIn('updatedInput',controls[0])


    def enable_cloudcli_web_fixture(self):
        self.config['desktopQuestions'] = {'username': 'fixture-user', 'password': 'fixture-password'}
        self.save_config()
        self.start_gateway()

    def test_attachments_use_cloudcli_upload_and_the_same_conversation(self):
        self.enable_cloudcli_web_fixture()
        self.manager.cloudcli.device = {'id': CLIENT_ID, 'platform': 'macos', 'hostname': 'Example Mac',
                                       'alias': 'desk-mac', 'command': 'ssh desk-mac'}
        actions = []
        events = [{'kind': 'text', 'role': 'assistant', 'content': 'Fixture attachments received.', 'sessionId': CLOUD_SESSION},
                  {'kind': 'complete', 'exitCode': 0, 'sessionId': CLOUD_SESSION}]
        screenshot = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l5sAAAAASUVORK5CYII=')
        pdf = b'%PDF-1.4\nFixture document'
        content = [{'type': 'text', 'text': 'Inspect these fixtures.'},
                   {'type': 'image', 'source': {'type': 'base64', 'media_type': 'image/png',
                                              'data': base64.b64encode(screenshot).decode()}},
                   {'type': 'document', 'title': 'Report.pdf', 'source': {'type': 'base64', 'media_type': 'application/pdf',
                                                                        'data': base64.b64encode(pdf).decode()}}]
        payload = conversation('unused', messages=[{'role': 'user', 'content': content}],
                               system=desktop_environment('/Users/example/Work'))
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *a, **kw: ChatSocketFixture(actions.append, events), OSError)):
            status, reply = self.request(payload)
            self.assertEqual(status, 200)
            self.assertIn('Fixture attachments received.', reply['content'][0]['text'])
            self.assertEqual(self.request(payload), (200, reply))
            self.assertEqual(len(self.cloud.created_sessions), 1)
            session = self.cloud.created_sessions[0]
            self.assertEqual(session['initialMessage'], 'Inspect these fixtures.')
            self.assertEqual(self.cloud.registered_projects, [session['projectPath']])
            self.assertEqual(self.cloud.uploads, [('attachment-1.png', 'image/png', screenshot),
                                                  ('Report.pdf', 'application/pdf', pdf)])
            self.assertEqual(len(actions), 1)
            command = actions[0]
            self.assertEqual((command['type'], command['sessionId']), ('chat.send', CLOUD_SESSION))
            self.assertTrue(command['content'].startswith('Inspect these fixtures.\n\nThe user\'s computer is'))
            self.assertIn('/Users/example/Work', command['content'])
            self.assertEqual([a['path'] for a in command['options']['attachments']],
                             ['/example/assets/0-attachment-1.png', '/example/assets/1-Report.pdf'])
            self.assertFalse(self.cloud.requests)
            follow_up = [*payload['messages'], {'role': 'assistant', 'content': reply['content']},
                         {'role': 'user', 'content': 'Continue in the same conversation.'}]
            self.assertEqual(self.request(conversation('unused', messages=follow_up))[0], 200)
            self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
            self.assertEqual(self.cloud.requests[-1][2]['message'], 'Continue in the same conversation.')
            content[-1]['source'] = {'type': 'url', 'url': 'https://example.com/report.pdf'}
            self.assertEqual(self.request(payload, session=str(uuid.uuid4()))[0], 400)
            self.assertEqual(len(actions), 1)

    def test_large_combined_attachments_and_attachment_only_turn(self):
        self.enable_cloudcli_web_fixture()
        actions = []
        events = [{'kind': 'text', 'role': 'assistant', 'content': 'Files received.', 'sessionId': CLOUD_SESSION},
                  {'kind': 'complete', 'exitCode': 0, 'sessionId': CLOUD_SESSION}]
        inline = {'type': 'document', 'source': {'type': 'text', 'data': 'Inline text without a MIME field.'}}
        raw = b'a' * (10 * 1024 * 1024 - 1)
        source = {'type': 'base64', 'media_type': 'text/plain', 'data': base64.b64encode(raw).decode()}
        content = [inline, {'type': 'document', 'title': 'large.txt', 'source': source}]
        payload = conversation('unused', messages=[{'role': 'user', 'content': content}])
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *a, **kw: ChatSocketFixture(actions.append, events), OSError)):
            self.assertEqual(self.request(payload)[0], 200)
        command, = actions
        self.assertTrue(command['content'].startswith('Please review the attached files.'))
        self.assertEqual([len(data) for _, _, data in self.cloud.uploads], [len(inline['source']['data']), len(raw)])
        source['data'] = base64.b64encode(raw + b'a').decode()
        self.assertEqual(self.request(payload, session=str(uuid.uuid4()))[0], 413)
        self.assertEqual(len(self.cloud.uploads), 2)

    def test_small_follow_up_with_large_historical_attachments(self):
        old_document = {'type': 'document', 'source': {'type': 'base64', 'media_type': 'text/plain',
                        'data': base64.b64encode(b'a' * (7 * 1024 * 1024)).decode()}}
        history = [{'role': 'user', 'content': [old_document]}, {'role': 'assistant', 'content': 'First.'},
                   {'role': 'user', 'content': [old_document]}, {'role': 'assistant', 'content': 'Second.'}]
        backend = self.manager.cloudcli
        namespace = f'{backend.identity}:{self.session}'
        prefix = gateway.history_signature(history, 'cloudcli')
        with closing(sqlite3.connect(backend.path)) as db, db:
            backend.save_session(db, namespace, '', CLOUD_SESSION, str(self.project), None, [prefix])
        payload = conversation('unused', messages=[*history, {'role': 'user', 'content': 'Thank you.'}])
        self.assertGreater(len(json.dumps(payload).encode()), 16 * 1024 * 1024)
        status, reply = self.request(payload)
        self.assertEqual(status, 200, reply)
        forwarded = self.cloud.requests[-1][2]
        self.assertEqual(forwarded['sessionId'], CLOUD_SESSION)
        self.assertEqual(forwarded['message'].partition('\n\n')[0], 'Thank you.')
        self.assertNotIn('attachments', forwarded)

    def test_native_session_binding_survives_a_month_inactive(self):
        first = conversation('Remember the number seven.')
        status, reply = self.request(first)
        self.assertEqual(status, 200, reply)
        with closing(sqlite3.connect(self.manager.cloudcli.path)) as db, db:
            past = time.time() - 31 * 86400
            db.execute('UPDATE requests SET created=?', (past,))
            db.execute('UPDATE sessions SET created=?', (past,))
            db.execute('UPDATE session_state SET updated=?', (past,))
        messages = [*first['messages'], {'role': 'assistant', 'content': reply['content']},
                    {'role': 'user', 'content': 'What number did I mention?'}]
        self.assertEqual(self.request(conversation('unused', messages=messages))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_native_history_anchor_scan_can_use_the_older_pages(self):
        self.enable_cloudcli_web_fixture()
        old = cloud_user('A message sent long ago.')
        self.cloud.history = [old, *(cloud_user(str(i)) for i in range(1024))]
        history, prompt = self.manager.cloudcli.history_before_edit(CLOUD_SESSION, old['transcriptAnchorId'], 12)
        self.assertEqual(prompt, old['content'])
        self.assertEqual(history, [])

    def test_history_page_size_shrinks_for_large_transcript_rows(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.history = [cloud_user(str(i) + 'x' * 80) for i in range(80)]
        with patch.object(gateway, 'CLOUDCLI_HISTORY_LIMIT', 4000):
            pages = list(self.manager.cloudcli.history_pages(CLOUD_SESSION, 12))
        self.assertLess(len(pages[0][0]), 64)
        self.assertEqual([row for rows, _ in reversed(pages) for row in rows], self.cloud.history)

    def test_desktop_native_text_attachment_preview_does_not_block_first_turn(self):
        self.enable_cloudcli_web_fixture()
        self.manager.cloudcli.device = {'id': CLIENT_ID, 'platform': 'macos', 'hostname': 'Example Mac',
                                       'alias': 'desk-mac', 'command': 'ssh desk-mac'}
        actions = []
        path = '/Users/example/fixture.txt'
        reminder = {'role': 'user', 'content': '<system-reminder>\nCalled the Read tool with the following input: '
                    + json.dumps({'file_path': path}) + '\n</system-reminder>'}
        task = {'role': 'user', 'content': [
            {'type': 'text', 'text': '<system-reminder>\nResult of calling the Read tool:\n1\tSC214-UI-fixture\n2\t\n</system-reminder>'},
            {'type': 'text', 'text': '<system-reminder>\nExtra context is not a preceding turn.\n</system-reminder>'},
            {'type': 'text', 'text': f'@"{path}"\nRead the attachment.'},
        ]}
        events = [{'kind': 'text', 'role': 'assistant', 'content': 'Fixture received.', 'sessionId': CLOUD_SESSION},
                  {'kind': 'complete', 'exitCode': 0, 'sessionId': CLOUD_SESSION}]
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *a, **kw: ChatSocketFixture(actions.append, events), OSError)):
            status, reply = self.request(conversation('unused', messages=[reminder, task],
                system=desktop_environment('/Users/example/Work')))
        self.assertEqual(status, 200)
        self.assertEqual(self.cloud.uploads, [('fixture.txt', 'text/plain', b'SC214-UI-fixture\n')])
        self.assertNotIn('Result of calling the Read tool', actions[0]['content'])
        self.assertEqual(len(actions[0]['options']['attachments']), 1)
        followup = [reminder, task, {'role': 'assistant', 'content': reply['content']},
                    {'role': 'user', 'content': 'Continue the same conversation.'}]
        self.assertEqual(self.request(conversation('unused', messages=followup))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(len(self.cloud.uploads), 1)

    def test_windows_raw_prompt_keeps_native_file_preview_and_inline_photo(self):
        self.enable_cloudcli_web_fixture()
        backend = self.manager.cloudcli
        backend.device = {'id': CLIENT_ID, 'platform': 'windows', 'hostname': 'Example PC',
                          'alias': 'desk-win', 'command': 'ssh desk-win'}
        backend.desktop_policy = lambda: (True, True)
        path = r'C:\\Work\\July report.csv'
        text = f'@"{path}"\nCompare this report and photo.'
        start = '<system-reminder>\r\nCalled the Read tool with the following input: ' + json.dumps({'file_path': path}) + '\r\n</system-reminder>'
        result = '<system-reminder>\r\nResult of calling the Read tool:\r\n1\tname,count\r\n2\twidget,2\r\n</system-reminder>'
        photo = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l5sAAAAASUVORK5CYII=')
        payload = conversation('unused', messages=[
            {'role': 'user', 'content': start},
            {'role': 'user', 'content': [{'type': 'text', 'text': result}, {'type': 'text', 'text': text},
                {'type': 'image', 'source': {'type': 'base64', 'media_type': 'image/png',
                                             'data': base64.b64encode(photo).decode()}}]},
        ])
        actions = []
        events = [{'kind': 'text', 'role': 'assistant', 'content': 'Received.', 'sessionId': CLOUD_SESSION},
                  {'kind': 'complete', 'exitCode': 0, 'sessionId': CLOUD_SESSION}]
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *a, **kw: ChatSocketFixture(actions.append, events), OSError)):
            status, reply = self.request(payload)
            self.assertEqual(status, 200, reply)
            self.assertEqual(self.request(payload), (200, reply))
        self.assertEqual(self.cloud.uploads, [
            ('attachment-1.png', 'image/png', photo), ('July_report.csv', 'text/csv', b'name,count\r\nwidget,2')])
        command, = actions
        self.assertEqual(command['content'], text)
        self.assertEqual(command['sessionId'], CLOUD_SESSION)
        self.assertEqual(len(command['options']['attachments']), 2)

    def test_binary_document_keeps_its_uploaded_name_and_media_type(self):
        media = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        workbook = b'PK\x03\x04 fixture workbook'
        content = {'type': 'document', 'title': 'workbook.xlsx', 'source': {'type': 'base64',
                   'media_type': media, 'data': base64.b64encode(workbook).decode()}}
        self.assertEqual(gateway.cloudcli_attachment(content, 1), ('workbook.xlsx', media, workbook))
        content['source']['media_type'] = 'application/octet-stream\r\nX-Bad: header'
        with self.assertRaises(gateway.CloudCliError):
            gateway.cloudcli_attachment(content, 1)

    def test_paired_mac_recovers_workspace_from_the_matching_desktop_session(self):
        self.manager.cloudcli.device = {'id': CLIENT_ID, 'platform': 'macos', 'hostname': 'Example Mac',
                                       'alias': 'desk-mac', 'command': 'ssh -F /trusted/fixture desk-mac'}
        session = str(uuid.uuid4())
        with patch('host_control_mcp.exchange_ssh', return_value={'workspace': '/Users/example/Desktop'}) as resolve:
            self.assertEqual(self.request(conversation('Check the selected folder.'), session=session)[0], 200)
        self.assertIn('The working directory is `/Users/example/Desktop`', self.cloud.requests[-1][2]['message'])
        argv, data = resolve.call_args.args
        self.assertEqual(json.loads(data), {'name': 'desktop_workspace', 'session': session})
        self.assertIn('desk-mac', argv)

    def test_paired_mac_reads_environment_system_message_on_the_first_turn(self):
        self.manager.cloudcli.device = {'id': CLIENT_ID, 'platform': 'macos', 'hostname': 'Example Mac',
                                       'alias': 'desk-mac', 'command': 'ssh desk-mac'}
        request = conversation('unused', system='Static instructions.', messages=[
            {'role': 'user', 'content': 'Check the selected folder.'},
            {'role': 'system', 'content': desktop_environment('/Users/example/Desktop')},
        ])
        with patch('host_control_mcp.exchange_ssh') as lookup:
            self.assertEqual(self.request(request)[0], 200)
        lookup.assert_not_called()
        self.assertIn('The working directory is `/Users/example/Desktop`', self.cloud.requests[-1][2]['message'])

    def test_plan_confirmation_displays_full_plan_and_requires_explicit_approval(self):
        self.enable_cloudcli_web_fixture()
        plan = 'Fixture plan body\n'+('Review before making local changes.\n'*180)+'Last step visible.'
        fields = {'allowedPrompts': []}
        pending = {'requestId': 'fixture-plan', 'toolName': 'ExitPlanMode', 'input': fields, 'sessionId': CLOUD_SESSION}
        actions = []
        accepted = threading.Event()

        def on_send(action):
            actions.append(action)
            if action['type'] == 'chat.permission-response':
                accepted.set()

        def cloud_events():
            yield {'kind': 'tool_use', 'toolName': 'ExitPlanMode', 'toolId': 'fixture-plan-tool',
                   'toolInput': {**fields, 'plan': plan}, 'sessionId': CLOUD_SESSION}
            yield {'kind': 'permission_request', **pending}
            if not accepted.wait(2):
                return
            yield {'kind': 'permission_resolved', 'requestId': pending['requestId'], 'sessionId': CLOUD_SESSION}
            yield {'kind': 'text', 'role': 'assistant', 'content': 'Plan confirmed.', 'sessionId': CLOUD_SESSION}
            yield {'kind': 'complete', 'exitCode': 0, 'sessionId': CLOUD_SESSION}

        def open_socket(*args, timeout, **kwargs):
            if timeout == 90:
                return ChatSocketFixture(on_send, cloud_events())
            return ChatSocketFixture(on_send, [{'kind': 'chat_subscribed', 'sessionId': CLOUD_SESSION,
                                                'isProcessing': True, 'pendingPermissions': [pending]}])

        with patch.object(gateway, 'cloudcli_websocket', return_value=(open_socket, OSError)):
            prompt = ('<system-reminder>Plan mode is active. The user indicated that they do not want you to execute yet'
                      '</system-reminder>Prepare a plan.')
            tools = [{'name': 'ExitPlanMode', 'input_schema': {'type': 'object'}}]
            payload = conversation(prompt, tools=tools)
            status, reply = self.request(payload)
            self.assertEqual(status, 200)
            self.assertEqual(reply['stop_reason'], 'tool_use')
            self.assertNotIn('_desktop_plan_review', reply)
            self.assertNotIn('safeCodePlanReview', reply)
            review = {}
            self.assertEqual(self.request(payload, plan_review=review)[1]['safeCodePlanReview'], plan)
            self.assertEqual(review['header'], '1')
            status, _ = self.request({**payload, 'stream': True}, plan_review=review)
            self.assertEqual(status, 200)
            self.assertEqual(review['comments'], [plan])
            self.assertTrue(review['review_before_tool'])
            self.assertFalse(accepted.is_set())
            self.assertIn('Last step visible.', shown(reply['content']))
            card = reply['content'][-1]
            self.assertEqual((card['name'], card['input']), ('ExitPlanMode', {'allowedPrompts': []}))
            self.assertEqual(actions[0]['options']['permissionMode'], 'plan')
            self.assertTrue(actions[0]['content'].startswith('Prepare a plan.'))
            self.assertFalse(accepted.is_set())
            result = {'type': 'tool_result', 'tool_use_id': card['id'], 'content': 'yes'}
            follow = [*payload['messages'], {'role': 'assistant', 'content': reply['content']},
                      {'role': 'user', 'content': [result]}]
            self.assertEqual(self.request(conversation('unused', messages=follow))[0], 400)
            self.assertFalse(accepted.is_set())
            result['content'] = 'User has approved your plan. You can now start coding.\n\n## Approved Plan:\nA different plan.'
            self.assertEqual(self.request(conversation('unused', messages=follow))[0], 409)
            self.assertFalse(accepted.is_set())
            result['content'] = ('User has approved exiting plan mode. You can now proceed.\n'
                                 '<system-reminder>Exited Plan Mode</system-reminder>')
            status, answer = self.request(conversation('unused', messages=follow))
            self.assertEqual(status, 200)
            self.assertIn('Plan confirmed.', shown(answer['content']))
            self.assertEqual(actions[-1], {'type': 'chat.permission-response', 'requestId': pending['requestId'],
                                           'allow': True, 'updatedInput': fields})
            self.assertFalse(self.cloud.requests)

    def test_api_key_only_reconnects_to_owned_result_after_disconnect(self):
        self.cloud.pause_after_frame = 1
        self.cloud.release_stream = threading.Event()
        self.addCleanup(self.cloud.release_stream.set)
        original = conversation('Keep this turn.', stream=True)
        headers = {'Authorization': f'Bearer {DESKTOP_TOKEN}', 'x-claude-code-session-id': self.session}
        backend = self.manager.cloudcli
        with patch.object(backend, 'running_sessions', side_effect=AssertionError('No web credential')), \
             patch.object(gateway, 'CLOUDCLI_SSE_PING_INTERVAL', .05):
            with closing(http.client.HTTPConnection(*self.desktop.server_address, timeout=3)) as conn:
                conn.request('POST', '/v1/messages', json.dumps(original), headers)
                response = conn.getresponse()
                while True:
                    line = response.readline()
                    self.assertTrue(line)
                    if line.startswith(b'event: ping'):
                        break
                response.close()
            stop = {'role':'user', 'content':'[Request interrupted by user]'}
            next_turn = {'role':'user', 'content':'Continue.'}
            marked = [*original['messages'], stop, next_turn]
            code, error = self.request(conversation('unused', messages=marked))
            self.assertEqual(code, 400)
            self.assertIn('仍在 CloudCLI', error['error']['message'])
            self.cloud.release_stream.set()
            deadline = time.monotonic()+3
            while backend.active_conversations and time.monotonic()<deadline:
                time.sleep(.01)
            self.assertFalse(backend.active_conversations)
            code, cached = self.request({**original, 'stream':False})
            self.assertEqual(code, 200)
            self.assertTrue(cached['content'][-1]['text'].endswith('Fixture reply'))
            self.assertEqual(len(self.cloud.requests), 1)
            self.assertEqual(self.request(conversation('unused', messages=marked))[0], 200)
            self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
            self.assertEqual(len(self.cloud.requests), 2)

    def test_api_key_only_attachment_and_plan_fail_without_dispatch(self):
        image = {'type':'image', 'source':{'type':'base64', 'media_type':'image/png',
                                           'data':base64.b64encode(b'fixture').decode()}}
        for content in ([image], '<system-reminder>Plan mode is active. The user indicated that they do not want you to execute yet.</system-reminder>Plan a visit.'):
            with self.subTest(content=content):
                status, problem = self.request(conversation('unused', messages=[{'role':'user','content':content}]))
                self.assertEqual(status, 400, problem)
                self.assertIn('CloudCLI 网页账户', problem['error']['message'])
                self.assertIn('补录 CloudCLI 网页授权', problem['error']['message'])
                self.assertNotIn('改发普通文本', problem['error']['message'])
        self.assertFalse(self.cloud.requests)

    def test_api_key_only_native_stop_retains_checkpoint_and_never_replays(self):
        original = conversation('Stop this in CloudCLI.')
        self.cloud.reply = (200,[{'type':'session-id','sessionId':CLOUD_SESSION},
                                 {'kind':'complete','aborted':True,'exitCode':0}])
        status, error = self.request(original)
        self.assertEqual(status, 400)
        self.assertIn('停止', error['error']['message'])
        self.assertEqual(self.request(original)[0], 400)
        self.assertEqual(len(self.cloud.requests), 1)
        self.cloud.reply = (200, cloud_turn('Continued.'))
        marked = [*original['messages'], {'role':'user','content':'[Request interrupted by user]'},
                  {'role':'user','content':'Continue from there.'}]
        self.assertEqual(self.request(conversation('unused', messages=marked))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_web_authorized_stream_recovers_after_disconnect(self):
        self.check_web_authorized_run_recovers_after_disconnect(stream=True)

    def test_web_authorized_json_recovers_after_disconnect(self):
        self.check_web_authorized_run_recovers_after_disconnect(stream=False)

    def test_reopened_desktop_replays_progress_and_follows_original_live_turn(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.track_running = True
        self.cloud.pause_after_frame = 1
        self.cloud.release_stream = threading.Event()
        self.addCleanup(self.cloud.release_stream.set)
        self.cloud.reply = (200, [
            {'type': 'session-id', 'sessionId': CLOUD_SESSION},
            {'kind': 'text', 'role': 'assistant', 'sessionId': CLOUD_SESSION, 'content': 'Already received. '},
            {'kind': 'text', 'role': 'assistant', 'sessionId': CLOUD_SESSION, 'content': 'Arrived after reconnect.'},
            {'kind': 'complete', 'sessionId': CLOUD_SESSION, 'exitCode': 0},
            {'type': 'done'},
        ])
        backend = self.manager.cloudcli
        namespace = f'{backend.identity}:{self.session}'
        original = conversation('Keep working after closing Desktop.', stream=True)
        headers = {'Authorization': f'Bearer {DESKTOP_TOKEN}', 'x-claude-code-session-id': self.session}
        aborts = []

        def read_until(response, value):
            while True:
                line = response.readline()
                self.assertTrue(line, f'Missing stream output {value!r}')
                if value in line:
                    return

        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *a, **kw: ChatSocketFixture(aborts.append), OSError)):
            with closing(http.client.HTTPConnection(*self.desktop.server_address, timeout=4)) as conn:
                conn.request('POST', '/v1/messages', json.dumps(original), headers)
                with conn.getresponse() as response:
                    read_until(response, b'Already received.')
            active = backend.active_conversations[namespace]
            self.assertTrue(active.client_detached.wait(2))
            changed = {**original, 'stream': False, 'output_config': {'effort': 'high'}}
            self.assertEqual(self.request(changed)[0], 409)
            with closing(http.client.HTTPConnection(*self.desktop.server_address, timeout=4)) as conn:
                conn.request('POST', '/v1/messages', json.dumps(original), headers)
                with conn.getresponse() as response:
                    self.assertEqual(response.status, 200)
                    read_until(response, b'Already received.')
                    self.assertFalse(active.finished.is_set())
                    self.cloud.release_stream.set()
                    tail = response.read()
                    self.assertIn(b'Arrived after reconnect.', tail)
                    self.assertIn(b'event: message_stop', tail)
                    self.assertNotIn(b'Already received.', tail)
        self.assertTrue(active.finished.wait(2))
        self.assertFalse(aborts)
        self.assertEqual(len(self.cloud.requests), 1)
        exported = backend.desktop_followup_export(self.session, False)
        self.assertIn('Arrived after reconnect.', exported['resume']['text'])
        self.assertEqual(exported['resume']['prompt'],
                         hashlib.sha256(b'Keep working after closing Desktop.').hexdigest())
        self.assertEqual(backend.desktop_followup_export(str(uuid.uuid4()), False), {'messages': []})

    def check_web_authorized_run_recovers_after_disconnect(self, stream):
        self.enable_cloudcli_web_fixture()
        self.cloud.track_running = True
        self.cloud.pause_after_frame = 0
        self.cloud.release_stream = threading.Event()
        self.addCleanup(self.cloud.release_stream.set)
        self.cloud.reply = (200, cloud_turn('The original task finished.')[1:])
        stop_requests = []
        backend = self.manager.cloudcli
        namespace = f'{backend.identity}:{self.session}'

        headers = {'Authorization': f'Bearer {DESKTOP_TOKEN}', 'x-claude-code-session-id': self.session}
        original = conversation('Wait through a network interruption.', stream=stream)
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *a, **kw: ChatSocketFixture(stop_requests.append), OSError)):
            with closing(http.client.HTTPConnection(*self.desktop.server_address, timeout=3)) as conn:
                conn.request('POST', '/v1/messages', json.dumps(original), headers)
                if stream:
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    response.close()
                else:
                    deadline = time.monotonic() + 2
                    while not self.cloud.requests and time.monotonic() < deadline:
                        time.sleep(.01)
                    self.assertTrue(self.cloud.requests)
            self.assertTrue(backend.active_conversations[namespace].client_detached.wait(2))
            self.assertFalse(stop_requests)
            self.cloud.release_stream.set()
            self.assertTrue(backend.active_conversations[namespace].finished.wait(2))
            status, reply = self.request({**original, 'stream': False})
            self.assertEqual(status, 200, reply)
            self.assertIn('The original task finished.', reply['content'][-1]['text'])
            self.assertFalse(stop_requests)
        self.assertEqual(len(self.cloud.requests), 1)
        self.cloud.pause_after_frame = None
        self.cloud.reply = (200, cloud_turn('Continuation after reconnection.'))
        following = [*original['messages'], {'role':'assistant','content':reply['content']},
                     {'role':'user','content':'Continue after reconnection.'}]
        self.assertEqual(self.request(conversation('unused', messages=following))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        task = self.cloud.requests[-1][2]['message']
        self.assertTrue(task.startswith('Continue after reconnection.'))

    def test_marked_followup_stops_the_matching_turn_while_its_stream_stays_open(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.track_running = True
        self.cloud.pause_after_frame = 0
        self.cloud.release_stream = threading.Event()
        self.addCleanup(self.cloud.release_stream.set)
        self.cloud.reply = (200, [{'type': 'session-id', 'sessionId': CLOUD_SESSION},
                                  {'kind': 'complete', 'exitCode': 0, 'aborted': True}])
        aborts = []

        def stop(action):
            aborts.append(action)
            self.cloud.reply = (200, cloud_turn('Continuation after stopping.'))
            self.cloud.pause_after_frame = None
            self.cloud.release_stream.set()

        original = conversation('Wait before completing.', stream=True)
        headers = {'Authorization': f'Bearer {DESKTOP_TOKEN}', 'x-claude-code-session-id': self.session}
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *a, **kw: ChatSocketFixture(stop), OSError)):
            with closing(http.client.HTTPConnection(*self.desktop.server_address, timeout=3)) as conn:
                conn.request('POST', '/v1/messages', json.dumps(original), headers)
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                while True:
                    line = response.readline()
                    self.assertTrue(line, 'the prior stream must remain open')
                    if line.startswith(b'data: '):
                        data = json.loads(line[6:])
                        if data['type'] == 'content_block_delta':
                            break
                kind = data['delta']['type'].removesuffix('_delta')
                block = {'type': kind, kind: data['delta'][kind]}
                if kind == 'thinking':
                    block['signature'] = ''
                partial = {'role': 'assistant', 'content': [block]}
                placeholder = {'role': 'assistant', 'content': 'No response requested.'}
                stopped = {'role': 'user', 'content': '[Request interrupted by user]'}
                followup = {'role': 'user', 'content': 'Send only this new task.'}
                history = [*original['messages'], partial, stopped, placeholder, followup]
                for rejected in (
                    [*original['messages'], partial, followup],
                    [{'role': 'user', 'content': 'A different turn.'}, *history[1:]],
                ):
                    self.assertEqual(self.request(conversation('unused', messages=rejected))[0], 409)
                    self.assertFalse(aborts)
                status, reply = self.request(conversation('unused', messages=history))
                self.assertEqual(status, 200)
                self.assertIn('Continuation after stopping.', shown(reply['content']))
        self.assertEqual(aborts, [{'type': 'chat.abort', 'sessionId': CLOUD_SESSION}])
        self.assertEqual(len(self.cloud.requests), 2)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        forwarded = self.cloud.requests[-1][2]['message'].partition('\n\n')[0]
        self.assertEqual(forwarded, followup['content'])
    def test_desktop_can_resume_a_completed_turn_after_its_stream_was_interrupted(self):
        original = conversation('Retain this context.', stream=True)
        status, events = self.request(original)
        self.assertEqual(status, 200)
        reply = ''.join(event.get('delta', {}).get('text', '') for event in events)
        self.assertTrue(reply.endswith('Fixture reply'))
        partial = {'role':'assistant', 'content':reply[:8]}
        canceled = {'role':'user', 'content':'[Request interrupted by user]'}
        followup = {'role':'user', 'content':'Continue after stopping.'}
        history = [*original['messages'], partial]
        invalid = [
            [{'role':'user', 'content':'Unrelated context.'}, partial, canceled, followup],
            [*original['messages'], {**partial, 'content':'A different reply'}, canceled, followup],
            [*original['messages'], {**partial, 'content':[
                {'type':'text', 'text':reply[:8]},
                {'type':'tool_use', 'id':'different', 'name':'Read', 'input':{}},
            ]}, canceled, followup],
        ]
        for messages in invalid:
            self.assertEqual(self.request(conversation('unused', messages=messages))[0], 409)
        self.assertEqual(self.request(conversation('unused', messages=[*history, canceled, followup]),
                                      session=str(uuid.uuid4()))[0], 409)
        self.assertEqual(len(self.cloud.requests), 1)

        placeholder = {'role':'assistant', 'content':'No response requested.'}
        attempts = [*history, canceled, placeholder, {'role':'user', 'content':[
            {'type':'text', 'text':'A rejected attempt.\n'},
            {'type':'text', 'text':'[Request interrupted by user]'},
        ]}, placeholder, followup]
        self.cloud.reply = (200, cloud_turn('Continuation after stopping.'))
        task = conversation('unused', messages=attempts)
        status, next_reply = self.request(task)
        self.assertEqual(status, 200)
        self.assertEqual(self.request(task), (200, next_reply))
        self.assertEqual(len(self.cloud.requests), 2)
        payload = self.cloud.requests[-1][2]
        self.assertEqual(payload['sessionId'], CLOUD_SESSION)
        self.assertEqual(payload['message'], followup['content'])

        continuation = [*attempts, {'role':'assistant', 'content':next_reply['content']},
                        {'role':'user', 'content':'One more follow-up.'}]
        self.assertEqual(self.request(conversation('unused', messages=continuation))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)

    def test_resume_only_the_confirmed_reply_after_lost_desktop_output(self):
        follow = {'role': 'user', 'content': 'Continue this conversation.'}
        for visible in ('Fixture', 'Request failed', 'request failed.', '请求失败。', ' ', '', None):
            with self.subTest(visible=visible):
                session = str(uuid.uuid4())
                original = conversation('Keep this context.')
                self.assertEqual(self.request(original, session=session)[0], 200)
                backend = self.manager.cloudcli
                with closing(sqlite3.connect(backend.path)) as db, db:
                    extra = {'role':'assistant', 'content':'Other steering reply.', 'stop_reason':'end_turn'}
                    db.execute('INSERT INTO requests VALUES (?,?,?,?)', (str(uuid.uuid4()),
                               backend.identity+':'+session, json.dumps(extra), time.time()))
                if visible is None:
                    tail = [{'role': 'user', 'content': '[Request interrupted by user]'}]
                elif visible == '':
                    tail = []  # Disconnection before the first assistant block reached Desktop.
                else:
                    tail = [{'role': 'assistant', 'content': visible}]
                unrelated = [{'role': 'user', 'content': 'Other context.'}, *tail, follow]
                if visible is not None:
                    self.assertEqual(self.request(conversation('unused', messages=unrelated), session=session)[0], 409)
                history = [*original['messages'], *tail, follow]
                result = self.request(conversation('unused', messages=history), session=session)
                self.assertEqual(result[0], 200, result)
                self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
                self.assertEqual(self.cloud.requests[-1][2]['message'], follow['content'])

    def test_stopped_prompt_can_be_edited_before_cloudcli_recorded_a_user_anchor(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.track_history = True
        first = conversation('Retain this context.')
        status, reply = self.request(first)
        self.assertEqual(status, 200)
        prefix = [*first['messages'],{'role':'assistant','content':reply['content']}]
        backend = self.manager.cloudcli
        scope = backend.identity+':'+self.session
        history = gateway.history_signature(prefix, 'cloudcli')
        anchor = self.cloud.history[-1]['transcriptAnchorId']
        with closing(sqlite3.connect(backend.path)) as db, db:
            db.execute('INSERT INTO stopped_before_anchor VALUES (?,?,?,?)',(scope,CLOUD_SESSION,history,anchor))
            db.execute('UPDATE session_state SET tip_anchor=NULL WHERE scope=?',(scope,))
            db.execute('DELETE FROM sessions WHERE scope=?',(scope,))
            db.execute('INSERT INTO sessions VALUES (?,?,?,?)',(scope,gateway.history_signature(
                prefix+[{'role':'user','content':'Original canceled prompt.'}],'cloudcli'),CLOUD_SESSION,time.time()))
        task = conversation('unused', messages=[*prefix,{'role':'user','content':'Edited canceled prompt.'}])
        self.cloud.history.append(cloud_user('An unexpected native request.'))
        self.assertEqual(self.request(task)[0],409)
        self.cloud.history.pop()
        self.assertEqual(self.request(task)[0],200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'],CLOUD_SESSION)
        self.assertTrue(self.cloud.requests[-1][2]['message'].startswith('Edited canceled prompt.'))

    def test_new_desktop_scope_forks_only_an_exact_verified_prefix(self):
        self.enable_cloudcli_web_fixture()
        self.cloud.track_history = True
        prompt = conversation('Original conversation context.')
        backend = self.manager.cloudcli
        # A completed stream can precede publication of the native user record.
        with patch.object(backend,'resolve_turn_anchor',return_value=None):
            status, reply = self.request(prompt)
        self.assertEqual(status, 200)
        original = self.cloud.history[-1].copy()
        fork_id = 'native-cloudcli-fork-fixture'
        prefix = [*prompt['messages'], {'role':'assistant','content':reply['content']}]
        branch = conversation('unused',messages=[*prefix,{'role':'user','content':'Continue this branch.'}])
        corrupted = conversation('unused',messages=[*prefix[:-1],{'role':'assistant','content':'Different history.'},
                                                     branch['messages'][-1]])
        requests = []
        native_request = backend.web_request

        def web_request(method,path,*args,**kwargs):
            if path.endswith('/fork'):
                requests.append((method,path,json.loads(args[0])))
                return {'data':{'sessionId':fork_id}}
            return native_request(method,path,*args,**kwargs)

        self.cloud.track_history = False
        self.cloud.reply = (200,cloud_turn('Continued the fork.',session_id=fork_id))
        with patch.object(backend,'web_request',side_effect=web_request):
            with patch.object(backend,'history_users',return_value=[{**original,'content':'Unexpected native prompt.'}]):
                self.assertEqual(self.request(branch,session=str(uuid.uuid4()),timeout=16)[0],409)
            self.assertEqual(self.request(corrupted,session=str(uuid.uuid4()))[0],409)
            published_at = time.monotonic()+2.5
            with patch.object(backend,'history_users',side_effect=lambda *args, **kwargs:
                              [original] if time.monotonic() >= published_at else []):
                self.assertEqual(self.request(branch,session=str(uuid.uuid4()),timeout=16)[0],200)
            partial = conversation('unused',messages=[prompt['messages'][0],
                                   {'role':'assistant','content':'request failed.'},branch['messages'][-1]])
            fork_id = 'partial-cloudcli-fork-fixture'
            self.cloud.reply = (200,cloud_turn('Continued the fork.',session_id=fork_id))
            with patch.object(backend,'history_users',return_value=[original]):
                self.assertEqual(self.request(partial,session=str(uuid.uuid4()))[0],200)
        self.assertEqual(requests,[('POST',f'/api/providers/sessions/{CLOUD_SESSION}/fork',{})]*2)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'],fork_id)
        self.assertEqual(self.cloud.history[-1],original)

    def test_paired_rewind_binds_verified_fork_before_dispatch_and_replays_once(self):
        self.enable_cloudcli_web_fixture()
        backend = self.manager.cloudcli
        device = {'id': CLIENT_ID, 'workspace_machine': 'a' * 64, 'platform': 'windows',
                  'hostname': 'Example PC', 'alias': 'desk-pc', 'command': 'ssh desk-pc'}
        backend.device = device
        self.cloud.track_history = True
        first = conversation('First task.', system=desktop_environment(r'C:\Users\example\Desktop'))
        status, reply = self.request(first)
        self.assertEqual(status, 200, reply)
        prefix = [*first['messages'], {'role': 'assistant', 'content': reply['content']}]
        second = [*prefix, {'role': 'user', 'content': 'Original second task.'}]
        self.assertEqual(self.request(conversation('unused', messages=second))[0], 200)
        original = copy.deepcopy(self.cloud.history)
        fork = 'rewound-cloudcli-session'
        copied = [{**row, 'sessionId': fork, 'transcriptAnchorId': str(uuid.uuid4())} for row in original]
        anchor = copied[-1]['transcriptAnchorId']
        dest = str(uuid.uuid4())
        edit = conversation('unused', messages=[*prefix, {'role': 'user', 'content': 'Replace the second task.'}])
        posts, commands, targets = [], [], []
        native = backend.web_request

        def web(method, path, *args, **kwargs):
            if path.endswith('/fork'):
                posts.append((method, path, json.loads(args[0])))
                return {'data': {'sessionId': fork}}
            return native(method, path, *args, **kwargs)

        def sent(command):
            commands.append(command)
            with closing(sqlite3.connect(backend.path)) as db:
                targets.extend(db.execute('SELECT machine,device FROM session_device_targets WHERE session=?', (fork,)))
            copied[-1] = {**cloud_user(command['content']), 'sessionId': fork}

        events = [{'kind': 'history_truncated', 'sessionId': fork, 'anchorId': anchor},
                  {'kind': 'text', 'role': 'assistant', 'sessionId': fork, 'content': 'Edited reply.'},
                  {'kind': 'complete', 'sessionId': fork, 'exitCode': 0}]
        with patch.object(backend, 'web_request', side_effect=web), \
             patch.object(backend, 'history_users', side_effect=lambda sid, **kw: original if sid == CLOUD_SESSION else copied), \
             patch.object(gateway, 'cloudcli_websocket', return_value=(
                 lambda *a, **kw: ChatSocketFixture(sent, events), OSError)):
            status, edited = self.request(edit, session=dest)
            self.assertEqual(status, 200, edited)
            self.assertEqual(self.request(edit, session=dest), (200, edited))
        self.assertEqual(posts, [('POST', f'/api/providers/sessions/{CLOUD_SESSION}/fork',
                                  {'upToAnchorId': original[-1]['transcriptAnchorId']})])
        self.assertEqual(targets, [(device['workspace_machine'], CLIENT_ID)])
        self.assertEqual([cmd['sessionId'] for cmd in commands], [fork])
        self.assertEqual(self.cloud.history, original)
        with closing(sqlite3.connect(backend.path)) as db:
            self.assertEqual(dict(db.execute('SELECT scope,session FROM sessions')), {
                backend.identity+':'+self.session: CLOUD_SESSION, backend.identity+':'+dest: fork})

    def test_unverified_or_replaced_pairing_cannot_allocate_a_fork(self):
        backend = self.manager.cloudcli
        backend.device = {'id': CLIENT_ID, 'workspace_machine': 'machine', 'platform': 'macos',
                          'hostname': 'Example Mac', 'command': 'ssh desk-mac'}
        branch = ('source-scope', CLOUD_SESSION, '/project', '/Users/example', MODEL, 'tip', 'tip')
        with closing(sqlite3.connect(backend.path)) as db, patch.object(backend, 'web_request') as native:
            for target in (None, ('other', CLIENT_ID), ('machine', 'old-device')):
                with self.subTest(target=target):
                    if target:
                        with db:
                            db.execute('INSERT OR REPLACE INTO session_device_targets VALUES (?,?,?)',
                                       (CLOUD_SESSION, *target))
                    with self.assertRaises(gateway.CloudCliError) as caught:
                        backend.fork_desktop_branch(branch, 'destination')
                    self.assertEqual(caught.exception.status, 409)
            native.assert_not_called()
            self.assertEqual(db.execute('SELECT COUNT(*) FROM desktop_branch_receipts').fetchone(), (0,))

    def test_retry_verifies_the_original_fork_after_an_index_failure_and_restart(self):
        backend = self.manager.cloudcli
        device = {'id': CLIENT_ID, 'workspace_machine': 'machine', 'platform': 'macos',
                  'hostname': 'Example Mac', 'command': 'ssh desk-mac'}
        backend.device = device
        source = cloud_user('Original user prompt.')
        fork = {**source, 'sessionId': 'verified-fork', 'transcriptAnchorId': 'new-anchor'}
        branch = ('original', CLOUD_SESSION, '/project', '/Users/example', MODEL, source['transcriptAnchorId'], None)
        with closing(sqlite3.connect(backend.path)) as db:
            # The source predates enrollment records. Only position zero proves the original instruction.
            instruction = backend.host_instruction(*branch[2:4])
            with db:
                db.execute('INSERT INTO workspace_prompts VALUES (?,?,?,?)',
                           ('original', CLOUD_SESSION, 0, hashlib.sha256(instruction.encode()).hexdigest()))
            with patch.object(backend, 'running_sessions', return_value=[]), \
                 patch.object(backend, 'history_users', side_effect=[[source], gateway.CloudCliError('index', 503)]), \
                 patch.object(backend, 'web_request', return_value={'data': {'sessionId': fork['sessionId']}}) as post:
                with self.assertRaises(gateway.CloudCliError):
                    backend.fork_desktop_branch(branch, 'destination')
                post.assert_called_once()
            self.assertIsNone(db.execute('SELECT session FROM session_device_targets').fetchone())
            restarted = gateway.CloudCliBackend(backend.path.parent, backend.config, device)
            with patch.object(restarted, 'running_sessions', return_value=[]), \
                 patch.object(restarted, 'history_users', side_effect=[[source], [fork]]), \
                 patch.object(restarted, 'web_request') as post:
                route, edit = restarted.fork_desktop_branch(branch, 'destination')
                self.assertEqual((route[0], edit), (fork['sessionId'], None))
                post.assert_not_called()
            self.assertEqual(db.execute('SELECT * FROM session_device_targets').fetchall(),
                             [(fork['sessionId'], 'machine', CLIENT_ID)])
            self.assertIsNone(db.execute('SELECT session FROM sessions').fetchone())

    def test_uncertain_fork_not_posted_twice_and_conflicting_target_never_rebound(self):
        backend = self.manager.cloudcli
        source = cloud_user('Original user prompt.')
        branch = ('original', CLOUD_SESSION, '/project', '', MODEL, source['transcriptAnchorId'], None)
        with closing(sqlite3.connect(backend.path)) as db, \
             patch.object(backend, 'running_sessions', return_value=[]), \
             patch.object(backend, 'history_users', return_value=[source]), \
             patch.object(backend, 'web_request', side_effect=gateway.CloudCliError('timeout', 504)) as post:
            with self.assertRaisesRegex(gateway.CloudCliError, 'timeout'):
                backend.fork_desktop_branch(branch, 'destination')
            with self.assertRaisesRegex(gateway.CloudCliError, '尚未确认'):
                backend.fork_desktop_branch(branch, 'destination')
            post.assert_called_once()
            with db:
                db.execute('INSERT INTO session_device_targets VALUES (?,?,?)', ('occupied', 'other', 'old'))
            post.side_effect = [gateway.CloudCliError('busy', 409), {'data': {'sessionId': 'occupied'}}]
            with self.assertRaisesRegex(gateway.CloudCliError, 'busy'):
                backend.fork_desktop_branch(branch, 'another')
            with self.assertRaisesRegex(gateway.CloudCliError, '冲突'):
                backend.fork_desktop_branch(branch, 'another')
            self.assertEqual(db.execute('SELECT * FROM session_device_targets').fetchall(),
                             [('occupied', 'other', 'old')])

    def test_native_bounded_fork_can_recreate_its_last_user_anchor(self):
        backend = self.manager.cloudcli
        original = [cloud_user('Verified preceding prompt.'),cloud_user('Prompt to replace.')]
        fork_id = 'verified-fork-session'
        cloned = [original[0].copy(),{**cloud_user(original[-1]['content']), 'timestamp':'2026-11-23T10:00:01Z'}]
        original[-1]['timestamp'] = '2026-11-23T10:00:00Z'
        tip = original[-1]['transcriptAnchorId']
        branch = ('source-scope',CLOUD_SESSION,None,None,MODEL,tip,tip)
        self.assertNotEqual(cloned[-1]['transcriptAnchorId'],tip)
        published = iter((gateway.CloudCliError('Not indexed yet',404), [], cloned[:1], cloned))
        def history(session, **options):
            if session == CLOUD_SESSION:
                return original
            self.assertEqual(session,fork_id)
            page = next(published,cloned)
            if isinstance(page,Exception):
                raise page
            return page
        with patch.object(backend,'running_sessions',return_value=[]), \
                patch.object(backend,'history_users',side_effect=history), \
                patch.object(backend,'web_request',return_value={'data':{'sessionId':fork_id}}) as native:
            route,edit = backend.fork_desktop_branch(branch, 'destination-scope')
            self.assertEqual(route[0],fork_id)
            self.assertEqual(edit,(cloned[-1]['transcriptAnchorId'],)*2)
            self.assertEqual(json.loads(native.call_args.args[2]),{'upToAnchorId':tip})
            cloned[0]['content'] = 'An unexpected previous prompt.'
            with self.assertRaisesRegex(gateway.CloudCliError,'与已核实的原对话不一致'):
                backend.fork_desktop_branch(branch, 'destination-scope')

    def test_legacy_tail_with_malformed_running_row_is_a_route_conflict(self):
        backend = self.manager.cloudcli
        branch = ('source-scope', CLOUD_SESSION, None, '', MODEL, None, None)
        history = [{'role':'assistant', 'content':'confirmed reply'}]
        with closing(sqlite3.connect(':memory:')) as db:
            db.executescript("CREATE TABLE sessions(scope, session, history);"
                             "CREATE TABLE anchor_receipts(scope, session, dispatched, ended);")
            db.execute("INSERT INTO sessions VALUES (?,?,?)", ('source-scope', CLOUD_SESSION, 'prefix'))
            db.execute("INSERT INTO anchor_receipts VALUES (?,?,1,2)", ('source-scope', CLOUD_SESSION))
            with patch.object(backend, 'running_sessions', return_value=[None]), \
                    patch.object(backend, 'history_pages') as history_pages:
                with self.assertRaises(gateway.CloudCliError) as caught:
                    backend.legacy_tail_matches(db, branch, 'prefix', history)
                self.assertEqual((caught.exception.status, caught.exception.route_reason), (409, 'source_state_unknown'))
                history_pages.assert_not_called()

    def test_fork_requires_an_identifiable_idle_source(self):
        backend = self.manager.cloudcli
        branch = ('source-scope', CLOUD_SESSION, None, None, MODEL, 'anchor', 'anchor')
        for rows, reason in [([None], 'source_state_unknown'), ([{}], 'source_state_unknown'),
                             ([{'sessionId': CLOUD_SESSION}], 'source_session_running')]:
            with self.subTest(rows=rows), patch.object(backend, 'running_sessions', return_value=rows), \
                    patch.object(backend, 'web_request') as upstream:
                with self.assertRaises(gateway.CloudCliError) as caught:
                    backend.fork_desktop_branch(branch, 'destination-scope')
                self.assertEqual((caught.exception.status, caught.exception.route_reason), (409, reason))
                upstream.assert_not_called()

    def test_latest_fork_waits_for_its_known_earlier_user_rows(self):
        backend = self.manager.cloudcli
        source = [cloud_user(text) for text in ('First prompt.', 'Second prompt.', 'Latest prompt.')]
        for anchor in (None, source[-1]['transcriptAnchorId']):
            fork = str(uuid.uuid4())
            copied = [{**row, 'sessionId':fork, 'transcriptAnchorId':str(uuid.uuid4())} for row in source]
            with self.subTest(anchor=anchor):
                published = iter([copied[:-1],copied])
                def history(session, **options):
                    return source if session == CLOUD_SESSION else next(published)
                branch = ('source-scope',CLOUD_SESSION,'/project','','model',source[-1]['transcriptAnchorId'],anchor)
                with patch.object(backend,'running_sessions',return_value=[]), \
                        patch.object(backend,'history_users',side_effect=history), \
                        patch.object(backend,'web_request',return_value={'data':{'sessionId':fork}}) as native:
                    route, _ = backend.fork_desktop_branch(branch, 'destination-'+str(anchor))
                    self.assertEqual(route[0],fork)
                    self.assertEqual(route[-1],copied[-1]['transcriptAnchorId'])
                    native.assert_called_once()

    def test_repeated_desktop_rewinds_choose_the_verified_common_source(self):
        backend = self.manager.cloudcli
        fork_ids = ('first-desktop-rewind', 'second-desktop-rewind')
        seed = cloud_user('The first user turn.')
        reply = {**cloud_user('The verified assistant reply.'), 'role': 'assistant'}
        old_prompt = cloud_user('The original prompt to edit.')
        history = {CLOUD_SESSION: [seed, reply, old_prompt]}
        for fork in fork_ids:
            copied = [{**row, 'sessionId': fork, 'transcriptAnchorId': str(uuid.uuid4())}
                      for row in (seed, reply)]
            retained = {**cloud_user(old_prompt['content']), 'sessionId': fork}
            edited = {**cloud_user('An earlier revision.'), 'sessionId': fork}
            history[fork] = [*copied, retained, edited]
        new_scope = backend.identity+':'+str(uuid.uuid4())
        prefix = 'verified-desktop-prefix'

        source_reads = 0

        def pages(method, path, **kwargs):
            nonlocal source_reads
            session = path.split('/')[4]
            rows = history[session]
            if session == CLOUD_SESSION:
                source_reads += 1
                if source_reads == 1:
                    rows = rows[:-1]
            return {'data': {'messages': rows, 'hasMore': False}}

        with closing(sqlite3.connect(backend.path)) as db, db:
            for i, session in enumerate((*fork_ids, CLOUD_SESSION)):
                scope = backend.identity+':'+str(uuid.uuid4())
                anchor = history[session][-1]['transcriptAnchorId']
                db.execute('INSERT INTO session_state VALUES (?,?,?,?,?)', (scope, session, MODEL, anchor, i))
                db.execute('INSERT INTO edit_turns VALUES (?,?,?,?,?,?)', (scope, session, prefix, 2, anchor, i))
            with patch.object(backend, 'web_request', side_effect=pages):
                source = backend.desktop_branch_source(db, new_scope, prefix, ())
                self.assertEqual((source[1], source[6]), (CLOUD_SESSION, old_prompt['transcriptAnchorId']))
                self.assertEqual(source_reads, 2)
                history[fork_ids[0]][1]['content'] = 'A different assistant reply.'
                with self.assertRaisesRegex(gateway.CloudCliError, '多个 CloudCLI 会话'):
                    backend.desktop_branch_source(db, new_scope, prefix, ())
                history[fork_ids[0]][1]['content'] = reply['content']
                history[fork_ids[0]][2]['content'] = 'A different earlier task.'
                with self.assertRaisesRegex(gateway.CloudCliError, '多个 CloudCLI 会话'):
                    backend.desktop_branch_source(db, new_scope, prefix, ())

    def test_stop_does_not_cancel_a_replacement_run(self):
        actions = []
        progress = gateway.CloudCliProgress(object(), None)
        stop = gateway.CloudCliStopWatch(self.manager.cloudcli, progress, 100)
        stop.session, stop.opened_ms, stop.started_at = CLOUD_SESSION, 200, 140
        with patch.object(gateway, 'cloudcli_websocket', return_value=(lambda: None, OSError)), \
                patch.object(self.manager.cloudcli, 'web_socket', return_value=ChatSocketFixture(actions.append)), \
                patch.object(self.manager.cloudcli, 'running_since', return_value=220):
            stop.stop(progress.stream)
        self.assertFalse(actions)
        self.assertFalse(progress.stopping.is_set())

    def test_switching_model_uses_the_existing_cloudcli_session(self):
        sonnet, opus = 'claude-sonnet-5-5', 'claude-opus-5-5'
        self.config['models'].extend((sonnet, opus))
        self.enable_cloudcli_web_fixture()
        self.cloud.track_history = True
        self.cloud.reply = (200, [
            {'type': 'session-id', 'sessionId': CLOUD_SESSION},
            {'kind': 'thinking', 'content': 'Fixture reasoning'},
            {'kind': 'tool_use', 'toolName': 'Bash', 'toolId': 'fixture-tool'},
            {'kind': 'tool_result', 'toolId': 'fixture-tool', 'content': 'Fixture output'},
            {'kind': 'text', 'role': 'assistant', 'content': 'The original task is in this conversation.'},
            {'kind': 'complete', 'exitCode': 0}, {'type': 'done'},
        ])
        first = conversation('Remember the original task.', model=opus, stream=True)
        status, events = self.request(first)
        self.assertEqual(status, 200)
        self.assertEqual(events[-1]['type'], 'message_stop', events[-1])
        visible = ''.join(event.get('delta', {}).get('text', '') for event in events)
        self.assertIn('命令已返回结果', visible)
        self.assertNotIn('工具调用 1 次', visible)
        previous = [*first['messages'], {'role': 'assistant', 'content': visible}]

        def switch_context(model):
            return [
                "<local-command-caveat>The command below was run directly in Claude Code, not sent to you as a request, "
                "and its output goes straight to the user. It's recorded here as context for later messages.</local-command-caveat>",
                "<command-name>/model</command-name>\n<command-message>model</command-message>\n"
                f"<command-args>{model}</command-args>",
                f"<local-command-stdout>Set model to `{model}`</local-command-stdout>",
            ]

        actions = []
        for model, prompt, coalesced in (
                (sonnet, 'Continue on Sonnet.', False),
                (opus, 'Continue back on Opus.', True)):
            request_body = conversation(
                'unused', model=model, max_tokens=1,
                messages=[{'role': 'user', 'content': [
                    {'type': 'text', 'text': 'Hi', 'cache_control': {'type': 'ephemeral'}},
                ]}],
                system=[
                    {'type': 'text', 'text': 'x-anthropic-billing-header: cc_version=2.1.286; cc_entrypoint=desktop;'},
                    {'type': 'text', 'text': "You are Claude Code, Anthropic's official CLI for Claude."},
                ],
                metadata={'user_id': json.dumps({'session_id': self.session})},
            )
            with patch.object(self.manager.cloudcli, 'call_chat',
                              side_effect=AssertionError('A model probe must not reach CloudCLI')):
                status, probe = self.request(request_body)
            self.assertEqual(status, 200, probe)
            self.assertEqual(probe['content'], [{'type': 'text', 'text': 'OK'}])
            self.assertEqual(sum(probe['usage'].values()), 0)
            switch = switch_context(model)
            if coalesced:
                history = [*previous, {'role': 'user', 'content':
                           [{'type': 'text', 'text': text} for text in [*switch, prompt]]}]
            else:
                history = [*previous, *({'role': 'user', 'content': text} for text in [*switch, prompt])]
            events = [{'kind': 'text', 'role': 'assistant', 'content': 'The selected model replied.',
                       'model': model, 'sessionId': CLOUD_SESSION},
                      {'kind': 'complete', 'exitCode': 0, 'sessionId': CLOUD_SESSION}]
            payload = conversation('unused', model=model, messages=history)
            with patch.object(gateway, 'cloudcli_websocket', return_value=(
                    lambda *a, **kw: ChatSocketFixture(actions.append, events), OSError)):
                status, switched = self.request(payload)
                self.assertEqual(status, 200, switched)
                self.assertEqual(self.request(payload), (200, switched))
            self.assertEqual(switched['model'], model)
            self.assertEqual(actions[-1]['content'], prompt)
            previous = [*history, {'role': 'assistant', 'content': switched['content']}]

        self.assertEqual(len(self.cloud.requests), 1)
        self.assertFalse(self.cloud.created_sessions)
        self.assertEqual([(a['type'], a['sessionId'], a['options']['model']) for a in actions],
                         [('chat.send', CLOUD_SESSION, sonnet), ('chat.send', CLOUD_SESSION, opus)])

    def test_edit_keeps_a_delayed_native_anchor_after_later_turns(self):
        self.enable_cloudcli_web_fixture()
        self.manager.cloudcli.device = {'id': CLIENT_ID, 'platform': 'macos', 'hostname': 'Example Mac',
                                       'alias': 'desk-mac', 'command': 'ssh desk-mac'}
        self.cloud.track_history = True
        first = conversation('Original first prompt', system=desktop_environment('/Users/example/Work'))
        # The native turn completed before the gateway was able to see its user anchor.
        with patch.object(self.manager.cloudcli, 'turn_anchor', return_value=None):
            status, reply = self.request(first)
        self.assertEqual(status, 200)
        original = self.cloud.history[0]
        followup = [*first['messages'], {'role': 'assistant', 'content': reply['content']},
                    {'role': 'user', 'content': 'Continue once before editing.'}]
        self.assertEqual(self.request(conversation('unused', messages=followup))[0], 200)
        self.assertNotEqual(self.cloud.history[-1]['transcriptAnchorId'], original['transcriptAnchorId'])

        actions = []
        events = [{'kind': 'history_truncated', 'sessionId': CLOUD_SESSION,
                   'anchorId': original['transcriptAnchorId']},
                  {'kind': 'text', 'role': 'assistant', 'sessionId': CLOUD_SESSION, 'content': 'Updated reply.'},
                  {'kind': 'complete', 'sessionId': CLOUD_SESSION, 'exitCode': 0}]

        def edit_sent(action):
            actions.append(action)
            self.cloud.history[:] = [cloud_user(action['content'])]

        changed = conversation('Replace the first prompt', system=first['system'])
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *a, **kw: ChatSocketFixture(edit_sent, events), OSError)):
            # A second native row with the same text and dispatch time makes recovery ambiguous.
            self.cloud.history.insert(1, {**original, 'transcriptAnchorId': str(uuid.uuid4())})
            self.assertEqual(self.request(changed)[0], 409)
            self.cloud.history.pop(1)
            self.cloud.history.append(cloud_user('New message from the web client'))
            self.assertEqual(self.request(changed)[0], 409)
            self.cloud.history.pop()
            self.assertFalse(actions)
            read_history = self.manager.cloudcli.history_users
            opened = False

            def index_first_message(session, **kwargs):
                nonlocal opened
                rows = read_history(session, **kwargs)
                if not opened and kwargs.get('since') is not None:
                    opened = True
                    return [row for row in rows if row.get('transcriptAnchorId') != original['transcriptAnchorId']]
                return rows

            with patch.object(self.manager.cloudcli, 'history_users', side_effect=index_first_message):
                status, edited = self.request(changed)
            self.assertTrue(opened)
            self.assertEqual(status, 200, edited.get('error'))
            self.assertEqual(self.request(changed), (200, edited))

        self.assertEqual(len(actions), 1)
        self.assertEqual((actions[0]['type'], actions[0]['sessionId'], actions[0]['anchorId']),
                         ('chat.edit-send', CLOUD_SESSION, original['transcriptAnchorId']))

    def test_edit_only_rewinds_to_a_verified_anchor_in_the_same_conversation(self):
        self.enable_cloudcli_web_fixture()
        self.manager.cloudcli.device = {'id': CLIENT_ID, 'platform': 'macos', 'hostname': 'Example Mac',
                                       'alias': 'desk-mac', 'command': 'ssh desk-mac'}
        self.cloud.track_history = True
        first = conversation('The original first question', system=desktop_environment('/Users/example/Work'))
        status, reply = self.request(first)
        self.assertEqual(status, 200)
        prefix = [*first['messages'], {'role': 'assistant', 'content': reply['content']}]
        self.cloud.history.append({'role': 'assistant', 'kind': 'text', 'content': 'x' * (600 * 1024)})
        second = [*prefix, {'role': 'user', 'content': 'The original second question'}]
        status, second_reply = self.request(conversation('unused', messages=second))
        self.assertEqual(status, 200)
        old_branch = [*second, {'role': 'assistant', 'content': second_reply['content']}]
        prior_anchor = self.cloud.history[-1]['transcriptAnchorId']
        actions = []
        events = [{'kind': 'history_truncated', 'sessionId': CLOUD_SESSION, 'anchorId': prior_anchor},
                  {'kind': 'text', 'role': 'assistant', 'sessionId': CLOUD_SESSION, 'content': 'Edited reply.'},
                  {'kind': 'complete', 'sessionId': CLOUD_SESSION, 'exitCode': 0}]

        def edit_sent(action):
            actions.append(action)
            self.cloud.history[1:] = [cloud_user(action['content'])]

        changed = [*prefix, {'role': 'user', 'content': 'Replace the second question'}]
        payload = conversation('unused', messages=changed)
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *a, **kw: ChatSocketFixture(edit_sent, events), OSError)):
            with patch.object(self.manager.cloudcli,'running_sessions',return_value=[{'sessionId':CLOUD_SESSION}]):
                self.assertEqual(self.request(payload, session=str(uuid.uuid4()))[0], 409)
            self.cloud.history.append(cloud_user('Changed from another CloudCLI client'))
            self.assertEqual(self.request(payload)[0], 409)
            self.assertFalse(actions)
            self.cloud.history.pop()
            status, edited = self.request(payload)
            self.assertEqual(status, 200)
            self.assertEqual(self.request(payload), (200, edited))
        self.assertEqual(len(self.cloud.requests), 2)
        self.assertEqual(len(actions), 1)
        self.assertEqual((actions[0]['type'], actions[0]['sessionId'], actions[0]['anchorId'], actions[0]['content']),
                         ('chat.edit-send', CLOUD_SESSION, prior_anchor, 'Replace the second question'))
        self.assertEqual(self.request(conversation('unused', messages=[*old_branch,
                         {'role': 'user', 'content': 'This stale branch must not resume'}]))[0], 409)
        latest = [*changed, {'role': 'assistant', 'content': edited['content']},
                  {'role': 'user', 'content': 'Continue from the replacement.'}]
        self.assertEqual(self.request(conversation('unused', messages=latest))[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['message'], 'Continue from the replacement.')

        first_anchor = self.cloud.history[0]['transcriptAnchorId']
        events[0]['anchorId'] = first_anchor
        self.cloud.agent_caps = {'permissionModes': {'claude': ['default']}, 'sessionStatus': True}
        self.cloud.agent_status = dict(sessionId=CLOUD_SESSION, provider='claude', processing=False,
                                       providerSessionId='old-transcript')
        self.manager.cloudcli.agent_features_until = 0

        def replace_first(action):
            actions.append(action)
            self.cloud.history[:] = [cloud_user(action['content'])]
            self.cloud.agent_status['providerSessionId'] = 'new-transcript'

        fresh = conversation('Replace the first question')
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *a, **kw: ChatSocketFixture(replace_first, events), OSError)):
            status, first_edit = self.request(fresh)
            self.assertEqual(status, 200)
        fresh['messages'].extend([{'role': 'assistant', 'content': first_edit['content']},
                                  {'role': 'user', 'content': 'Resume the replacement transcript'}])
        self.assertEqual(self.request(fresh)[0], 200)
        self.assertEqual(self.cloud.requests[-1][2]['sessionId'], CLOUD_SESSION)
        self.assertEqual(self.cloud.requests[-1][2]['message'], 'Resume the replacement transcript')
        self.assertEqual(actions[-1]['anchorId'], first_anchor)
        self.assertTrue(actions[-1]['content'].startswith('Replace the first question\n\nThe user\'s computer is'))
        self.assertIn('/Users/example/Work', actions[-1]['content'])

    def test_public_gateway_defaults_unbound_sessions_to_auto_and_preserves_plan(self):
        self.enable_cloudcli_web_fixture()
        folder = self.home/'public-auto-manager'
        folder.mkdir()
        manager = public_gateway.PublicManager(folder, self.manager.config)
        sent = []
        events = [{'kind': 'text', 'role': 'assistant', 'sessionId': CLOUD_SESSION, 'content': 'Fixture reply.'},
                  {'kind': 'complete', 'sessionId': CLOUD_SESSION, 'exitCode': 0}]
        plain = conversation('Prepare a normal task.')
        auto = {**plain, 'safeguards': [
            {'type': 'dangerous_tool_use', 'classifier_context': {'v': 1, 'permission_mode': 'auto'}},
        ]}
        plan = conversation('<system-reminder>Plan mode is active. The user indicated that they do not want you to execute yet'
                            '</system-reminder>Prepare a plan.')
        cases = ((plain, uuid.uuid4().hex, 'auto'), (auto, None, 'auto'), (plan, uuid.uuid4().hex, 'plan'))
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *args, **kwargs: ChatSocketFixture(sent.append, events), OSError)):
            for payload, session, expected in cases:
                manager.run(payload, session_header=session)
                self.assertEqual(sent[-1]['options']['permissionMode'], expected)
        self.assertFalse(self.cloud.requests)

    def test_public_session_switches_native_modes_in_place(self):
        self.enable_cloudcli_web_fixture()
        folder = self.home/'public-mode-switch'
        folder.mkdir()
        manager = public_gateway.PublicManager(folder, self.manager.config)
        sent = []
        events = [{'kind': 'text', 'role': 'assistant', 'sessionId': CLOUD_SESSION, 'content': 'Done.'},
                  {'kind': 'complete', 'sessionId': CLOUD_SESSION, 'exitCode': 0}]
        scope = str(uuid.uuid4())
        turn = conversation('Initial default mode.')
        with patch.object(gateway, 'cloudcli_websocket', return_value=(
                lambda *args, **kwargs: ChatSocketFixture(sent.append, events), OSError)):
            for selected in (None, 'default', 'plan', 'acceptEdits', 'dontAsk', 'auto'):
                reply = manager.run(turn, session_header=scope, permission_mode=selected)
                self.assertEqual(sent[-1]['options']['permissionMode'], selected or 'auto')
                turn['messages'].extend([{'role': 'assistant', 'content': reply['content']},
                                         {'role': 'user', 'content': 'After '+str(selected)}])
            self.assertEqual(len({item['sessionId'] for item in sent}), 1)
            turn['safeguards'] = [{'type':'dangerous_tool_use','classifier_context':{'v':1,'permission_mode':'plan'}}]
            with self.assertRaises(gateway.CloudCliError) as conflict:
                manager.run(turn, session_header=scope, permission_mode='acceptEdits')
            self.assertEqual(conflict.exception.status, 409)
            self.assertEqual(conflict.exception.route_reason, 'permission_mode_mismatch')
            turn['safeguards'][0]['classifier_context']['permission_mode'] = 'unsupported'
            with self.assertRaises(gateway.CloudCliError) as invalid:
                manager.run(turn, session_header=scope)
            self.assertEqual(invalid.exception.status, 400)
            self.assertEqual(len(sent), 6)
            del turn['safeguards']
            with self.assertRaises(gateway.CloudCliError) as missing:
                manager.run(turn, session_header=scope, permission_mode='native')
            self.assertEqual(missing.exception.status, 409)
            self.assertEqual(missing.exception.route_reason, 'permission_mode_missing')
            probe = {'model':turn['model'], 'max_tokens':1, 'messages':[{'role':'user','content':'.'}]}
            for mode in ('native','plan'):
                self.assertEqual(manager.run(probe, session_header=scope, permission_mode=mode)['content'][0]['text'], 'OK')
            self.assertEqual(len(sent), 6)
            turn['safeguards'] = [{'type':'dangerous_tool_use','classifier_context':{'v':1,'permission_mode':'auto'}}]
            reply = manager.run(turn, session_header=scope, permission_mode='native')
            self.assertEqual(sent[-1]['options']['permissionMode'], 'auto')
            turn['messages'].extend([{'role':'assistant','content':reply['content']},
                                     {'role':'user','content':'Continue from unified Chat.'}])
            del turn['safeguards']
            reply = manager.run(turn, session_header=scope, permission_mode='cowork')
            self.assertEqual(sent[-1]['options']['permissionMode'], 'default')
            turn['messages'].extend([{'role':'assistant','content':reply['content']},
                                     {'role':'user','content':'Continue with the native Auto signal.'}])
            turn['safeguards'] = [{'type':'dangerous_tool_use','classifier_context':{'v':1,'permission_mode':'auto'}}]
            manager.run(turn, session_header=scope, permission_mode='cowork')
            self.assertEqual(sent[-1]['options']['permissionMode'], 'auto')
            self.assertEqual(len({item['sessionId'] for item in sent}),1)
        self.assertFalse(self.cloud.requests)

    def test_public_auto_requires_web_authorization_and_never_uses_agent_api(self):
        folder = self.home/'public-auto-without-web-account'
        folder.mkdir()
        manager = public_gateway.PublicManager(folder, self.manager.config)
        payload = conversation('Perform a fixture task.')
        auto = {**payload, 'safeguards': [
            {'type': 'dangerous_tool_use', 'classifier_context': {'v': 1, 'permission_mode': 'auto'}},
        ]}
        with patch.object(manager.cloudcli, 'project_for_directory', wraps=manager.cloudcli.project_for_directory) as route:
            for request, session in ((payload, uuid.uuid4().hex), (auto, None)):
                with self.assertRaisesRegex(gateway.CloudCliError, 'Auto 权限检查') as failure:
                    manager.run(request, session_header=session)
                self.assertEqual((failure.exception.status, failure.exception.error_type), (400, 'invalid_request_error'))
                self.assertIn('补录 CloudCLI 网页授权', str(failure.exception))
            for mode in ('default','acceptEdits','dontAsk','plan'):
                with self.assertRaises(gateway.CloudCliError) as failure:
                    manager.run(payload, session_header=uuid.uuid4().hex, permission_mode=mode)
                self.assertEqual(failure.exception.status, 400)
            route.assert_not_called()
        self.assertFalse(self.cloud.requests)

    def test_desktop_one_time_permission_confirms_the_original_remote_operation(self):
        self.config['desktopToolApprovals'] = True
        self.enable_cloudcli_web_fixture()
        tool_input = {'command': 'printf fixture-only', 'description': 'Mock terminal operation'}
        pending = {'requestId': 'fixture-tool-permission', 'sessionId': CLOUD_SESSION,
                   'toolName': 'Bash', 'input': tool_input}
        commands = []

        def cloud_events():
            yield {'kind': 'permission_request', **pending}
            if any(item['type'] == 'chat.permission-response' for item in commands):
                yield {'kind': 'permission_resolved', 'sessionId': CLOUD_SESSION, 'requestId': pending['requestId']}
                yield {'kind': 'text', 'role': 'assistant', 'sessionId': CLOUD_SESSION, 'content': 'Remote fixture done.'}
                yield {'kind': 'complete', 'sessionId': CLOUD_SESSION, 'exitCode': 0}

        def connect(*args, timeout, **kwargs):
            if timeout == 90:
                return ChatSocketFixture(commands.append, cloud_events())
            return ChatSocketFixture(commands.append, [{'kind': 'chat_subscribed', 'sessionId': CLOUD_SESSION,
                'isProcessing': True, 'pendingPermissions': [pending]}])

        with patch.object(gateway, 'cloudcli_websocket', return_value=(connect, OSError)):
            tools = [{'name': 'AskUserQuestion', 'input_schema': {'type': 'object'}}]
            first = conversation('Request a fictional remote operation.', tools=tools)
            status, offered = self.request(first)
            self.assertEqual(status, 200)
            self.assertEqual(commands[0]['options']['permissionMode'], 'default')
            self.assertIn(tool_input['command'], offered['content'][0]['text'])
            card = offered['content'][-1]
            self.assertEqual(card['name'], 'AskUserQuestion')
            question = card['input']['questions'][0]['question']
            answer = {'type': 'tool_result', 'tool_use_id': card['id']}
            messages = [*first['messages'], {'role': 'assistant', 'content': offered['content']},
                        {'role': 'user', 'content': [answer]}]
            payload = conversation('unused', messages=messages)
            answer['content'] = (f'Your questions have been answered: "{question}"="允许所有操作". '
                                 'You can now continue with these answers in mind.')
            self.assertEqual(self.request(payload)[0], 400)
            self.assertEqual(len(commands), 1)
            answer['content'] = (f'The user answered: "{question}"="允许一次". '
                                 'Read the answers carefully — they may request clarification, changes, or that '
                                 'you not proceed — and follow what they actually say.')
            status, completed = self.request(payload)
            self.assertEqual(status, 200)
            self.assertEqual(self.request(payload), (200, completed))
        decisions = [action for action in commands if action['type'] == 'chat.permission-response']
        self.assertEqual(decisions, [{'type': 'chat.permission-response', 'requestId': pending['requestId'],
                                     'allow': True, 'updatedInput': tool_input}])
        self.assertFalse(self.cloud.requests)

    def test_desktop_tool_approval_is_explicit_and_denial_keeps_the_tool_blocked(self):
        original = {'command': 'python3 --version', 'description': 'Read-only fixture'}
        pending = {'requestId': 'fixture-tool-permission', 'sessionId': CLOUD_SESSION,
                   'toolName': 'Bash', 'input': original}
        self.assertIsNone(gateway.CloudCliApproval.read(pending, CLOUD_SESSION, {'AskUserQuestion'}, None))
        self.assertIsNone(gateway.CloudCliApproval.read(pending, CLOUD_SESSION, set(), None, True))
        approval = gateway.CloudCliApproval.read(pending, CLOUD_SESSION, {'AskUserQuestion'}, None, True)
        question = approval.block['input']['questions'][0]['question']
        content = (f'Your questions have been answered: "{question}"="拒绝". '
                   'You can now continue with these answers in mind.')
        for result in ({'content': content}, {'is_error': True, 'content': ''}):
            with self.subTest(result=result):
                decision = approval.decision(result)
                self.assertEqual(decision['requestId'], pending['requestId'])
                self.assertIs(decision['allow'], False)
                self.assertNotIn('updatedInput', decision)


if __name__ == '__main__':
    unittest.main()
