"""Local SSH agent only. Never run firewall commands from the public API."""
import datetime
import hashlib
import ipaddress
import json
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import time
from urllib.parse import urlsplit

TRIAL_SECONDS = 60
UNIT = 'safe-code-desktop-api.service'
PENDING = 'gateway-firewall-trial.json'
OWNED = 'gateway-firewall.json'


def command(*args, codes=(0,)):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=5,
                           env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        raise RuntimeError('未能检查服务器防火墙，请稍后重试或联系平台支持。') from None
    if p.returncode not in codes:
        raise RuntimeError('服务器未能应用网关防火墙规则，请稍后重试或联系平台支持。')
    return p.stdout.strip()


def listener(settings, port, pin):
    # Neither a desktop-supplied port nor the work account's settings alone
    # are authority to open a root-managed port. Check the live unit and TLS.
    if (type(port) is not int or not 1024 <= port <= 65535 or
            type(settings.get('port')) is not int or settings['port'] != port or
            not isinstance(pin, str) or not re.fullmatch('[0-9a-f]{64}', pin)):
        raise ValueError('网关端口或证书已变更，请重新连接网关后重试。')
    try:
        bind = ipaddress.ip_address(settings['bind'])
        origin = settings.get('origin')
        if origin:
            check_origin(origin, bind, port)
        if bind.is_loopback or bind.is_multicast or bind.is_link_local or '%' in str(bind):
            raise ValueError()
    except (ValueError, KeyError):
        raise ValueError('当前网关使用本地监听或转发地址，无法直接放行，请联系平台支持核对公网入口。') from None
    pid = command('systemctl', 'show', '-p', 'MainPID', '--value', UNIT)
    rows = command('ss', '-H', '-lntp', 'sport = :' + str(port)).splitlines()
    for row in rows:
        fields = row.split()
        if len(fields) < 6:
            continue
        local, _, number = fields[3].rpartition(':')
        if number == str(port) and local.strip('[]') in ('*', str(bind)):
            if (pid.isdecimal() and int(pid) > 1 and re.findall(r'pid=(\d+),', row) == [pid]
                    and len(rows) == 1):
                break
    else:
        raise ValueError('无法确认监听端口由 Safe Code 网关独占，未调整防火墙。请稍后重试。')
    host = ('127.0.0.1' if bind.version == 4 else '::1') if bind.is_unspecified else str(bind)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Compare the exact DER fingerprint supplied over SSH.
    try:
        with socket.create_connection((host, port), timeout=2) as conn, ctx.wrap_socket(conn) as tls:
            if secrets.compare_digest(hashlib.sha256(tls.getpeercert(True)).hexdigest(), pin):
                return bind
    except OSError:
        pass
    raise ValueError('网关本机 HTTPS 证书核验失败，未调整防火墙。请重新连接后重试。')


def check_origin(origin, bind, port, *, detected=False):
    if not isinstance(origin, str) or not re.fullmatch(r'https://[^\s/\\?#@]+/?', origin):
        raise ValueError('网关公网地址无效，请重新连接后重试。')
    url = urlsplit(origin)
    if not url.hostname or url.port != port or url.hostname.rstrip('.').split('.')[-1] == 'localhost':
        raise ValueError('公网入口与监听端口不一致，未调整防火墙，请联系平台支持。')
    try:
        ip = ipaddress.ip_address(url.hostname)
    except ValueError:
        if not detected:
            return  # A previously configured DNS name.
    else:
        if (ip.version == bind.version and ip.is_global and not ip.is_multicast
                and not getattr(ip, 'ipv4_mapped', None) and '%' not in url.hostname):
            return
    raise ValueError('未能核对网关公网地址，请重新连接后重试。')


def firewalld_zone(bind):
    if bind.is_unspecified:
        routes = json.loads(command('ip', '-j', '-' + str(bind.version), 'route', 'show', 'default'))
        devices = {r.get('dev') for r in routes}
    else:
        devices = {i['ifname'] for i in json.loads(command('ip', '-j', 'address', 'show'))
                   if any(a.get('local') == str(bind) for a in i.get('addr_info', []))}
    if len(devices) != 1 or None in devices:
        raise ValueError('无法确定网关对应的防火墙区域，已保留现有配置，请联系平台支持。')
    zone = command('firewall-cmd', '--get-zone-of-interface=' + devices.pop(), codes=(0, 1))
    if zone in ('', 'no zone'):
        zone = command('firewall-cmd', '--get-default-zone')
    if not re.fullmatch(r'[\w.-]+', zone):
        raise ValueError('未能确认防火墙区域，未更改规则，请联系平台支持。')
    return zone


def ufw_rules(rule):
    status = command('ufw', 'status')
    if not status.startswith('Status: active'):
        return None
    # Keep explicit restrictions and existing rules (including their comments).
    port = rule['port']
    rows = []
    for row in status.splitlines():
        parts = re.split(r'\s+(?:ALLOW|REJECT|DENY|LIMIT)\b', row, maxsplit=1)
        if len(parts) != 2 or ('(v6)' in parts[0]) != (':' in rule['bind']):
            continue
        for spec in re.findall(r'(?<!\S)([0-9,:]+)(?:/tcp)?(?=\s|$)', parts[0]):
            for span in spec.split(','):
                limits = span.split(':')
                if len(limits) <= 2 and all(n.isdecimal() for n in limits) and int(limits[0]) <= port <= int(limits[-1]):
                    rows.append(row)
    return rows


def tag(rule):
    return 'SafeCode-Gateway-' + rule['id']


def ufw_args(rule):
    any_ip = '::/0' if ':' in rule['bind'] else '0.0.0.0/0'
    dst = any_ip if ipaddress.ip_address(rule['bind']).is_unspecified else rule['bind']
    return ['allow', 'in', 'proto', 'tcp', 'from', any_ip, 'to', dst, 'port', str(rule['port'])]


def ufw_trial(rule, operation):
    # Append to UFW's user chain, after existing policy. The kernel expires
    # this match even if the desktop disconnects before the second SSH call.
    v6 = ':' in rule['bind']
    tool = 'ip6tables' if v6 else 'iptables'
    chain = 'ufw6-user-input' if v6 else 'ufw-user-input'
    expires = datetime.datetime.fromtimestamp(rule['until'], datetime.timezone.utc)
    match = ['-p', 'tcp', '--dport', str(rule['port'])]
    if not ipaddress.ip_address(rule['bind']).is_unspecified:
        match += ['-d', rule['bind']]
    match += ['-m', 'time', '--datestop', expires.strftime('%Y-%m-%dT%H:%M:%S'),
              '-m', 'comment', '--comment', tag(rule), '-j', 'ACCEPT']
    command(tool, '-w', '2', operation, chain, *match, codes=(0, 1) if operation == '-D' else (0,))


def rich_spec(rule, trial):
    bind = ipaddress.ip_address(rule['bind'])
    # A positive priority runs after the zone's normal rules. A distinct
    # priority keeps a timed trial separate from the committed rule.
    priority = 10000 + int(rule['id'][:4], 16) % 10000 + (10000 if trial else 0)
    spec = f'rule family="ipv{bind.version}" priority="{priority}"'
    if not bind.is_unspecified:
        spec += f' destination address="{bind}"'
    spec += f' port port="{rule["port"]}" protocol="tcp" accept'
    return spec


def rich(rule, action, *, trial=False, permanent=False):
    args = ['firewall-cmd', '--zone=' + rule['zone'], '--' + action + '-rich-rule=' + rich_spec(rule, trial)]
    if trial and action == 'add':
        args.append('--timeout=' + str(TRIAL_SECONDS))
    if permanent:
        args.append('--permanent')
    return command(*args, codes=(0, 1) if action == 'query' else (0,)) == 'yes'


def zone_has_rule(rule, *, committing=False):
    # A pre-existing source-specific rule must never be widened to all clients.
    port = rule['port']
    for permanent in (False, True):
        args = ['firewall-cmd', '--zone=' + rule['zone']]
        if permanent:
            args.append('--permanent')
        if command(*args, f'--query-port={port}/tcp', codes=(0, 1)) == 'yes':
            return True
        for row in command(*args, '--list-rich-rules').splitlines():
            if committing and not permanent and sorted(row.split()) == sorted(rich_spec(rule, True).split()):
                continue
            for lo, hi in re.findall(r'\bport="(\d+)(?:-(\d+))?"', row):
                if int(lo) <= port <= int(hi or lo):
                    return True
    return False


def remove(rule, *, trial):
    if rule['backend'] == 'ufw':
        if trial:
            ufw_trial(rule, '-D')
        else:
            rows = ufw_rules(rule)
            if rows is None:
                raise RuntimeError('原防火墙服务未运行，暂时无法撤回旧端口规则，请联系平台支持。')
            if any(row.rstrip().endswith('# ' + tag(rule)) for row in rows):
                command('ufw', '--force', 'delete', *ufw_args(rule))
    else:
        for permanent in ([False] if trial else [False, True]):
            if rich(rule, 'query', trial=trial, permanent=permanent):
                rich(rule, 'remove', trial=trial, permanent=permanent)


def clear(path, *, trial):
    if path.exists():
        remove(json.loads(path.read_text()), trial=trial)
        path.unlink()


def cleanup(root):
    clear(root / PENDING, trial=True)
    clear(root / OWNED, trial=False)


def ensure_no_trial(root):
    try:
        until = json.loads((root / PENDING).read_text())['until']
    except FileNotFoundError:
        return
    if until >= time.time():
        raise ValueError('网关正在验证公网连接，请稍后重试。')


def begin(root, settings, port, pin, write):
    bind = listener(settings, port, pin)
    pending = root / PENDING
    ensure_no_trial(root)
    clear(pending, trial=True)
    rule = dict(id=secrets.token_hex(16), port=port, bind=str(bind), pin=pin, origin=settings.get('origin'),
                until=int(time.time()) + TRIAL_SECONDS)
    rows = ufw_rules(rule) if shutil.which('ufw') else None
    if rows is not None:
        if rows:
            return {}
        rule['backend'] = 'ufw'
    elif (shutil.which('firewall-cmd') and
          command('systemctl', 'is-active', 'firewalld.service', codes=(0, 3, 4)) == 'active'):
        rule.update(backend='firewalld', zone=firewalld_zone(bind))
        if zone_has_rule(rule):
            return {}
    else:
        return {}
    write(pending, json.dumps(rule), 0o600)
    try:
        if rule['backend'] == 'ufw':
            ufw_trial(rule, '-A')
        else:
            rich(rule, 'add', trial=True)
    except Exception:
        clear(pending, trial=True)
        raise
    return {'trial': rule['id']}


def finish(root, token, proof, settings, write):
    pending = root / PENDING
    if not pending.exists() or not isinstance(token, str):
        raise ValueError('网关端口验证已过期，请重试。')
    rule = json.loads(pending.read_text())
    if token != rule['id']:
        raise ValueError('网关端口验证已变化，请重试。')
    try:
        if proof is None:
            return
        if (not isinstance(proof, dict) or rule['until'] <= time.time() or
                proof.get('port') != rule['port'] or proof.get('pin') != rule['pin'] or
                settings.get('origin') != rule['origin'] or
                (rule['origin'] and proof.get('origin') != rule['origin'].rstrip('/')) or
                str(listener(settings, rule['port'], rule['pin'])) != rule['bind']):
            raise ValueError('网关端口或证书已变化，请重试。')
        bind = ipaddress.ip_address(rule['bind'])
        check_origin(proof.get('origin'), bind, rule['port'], detected=not rule['origin'])
        if rule['backend'] == 'ufw':
            if ufw_rules(rule) != []:
                raise ValueError('防火墙规则已变化，请重试。')
        elif firewalld_zone(bind) != rule['zone'] or not rich(rule, 'query', trial=True) or zone_has_rule(rule, committing=True):
            raise ValueError('防火墙区域规则已变化，请重试。')
        clear(root / OWNED, trial=False)
        write(root / OWNED, json.dumps(rule), 0o600)
        try:
            if rule['backend'] == 'ufw':
                command('ufw', *ufw_args(rule), 'comment', tag(rule))
                if not any(r.rstrip().endswith('# ' + tag(rule)) for r in ufw_rules(rule) or []):
                    raise RuntimeError('未能核对网关的防火墙规则，请重试。')
            else:
                for permanent in (False, True):
                    rich(rule, 'add', permanent=permanent)
                    if not rich(rule, 'query', permanent=permanent):
                        raise RuntimeError('未能核对网关的防火墙区域规则，请重试。')
        except Exception:
            clear(root / OWNED, trial=False)
            raise
    finally:
        clear(pending, trial=True)
