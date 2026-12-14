"""SafeCode device enrolment and the private FRP authorization callback."""
import argparse
from contextlib import closing, contextmanager
import fcntl
import hashlib
import hmac
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time


PROOF = re.compile(r'[A-Za-z0-9_-]{43}')
DEVICE = re.compile(r'[0-9a-f]{20}')
SSH_DEVICE = re.compile(r'ssh-[0-9a-f]{20}')
KEY_ID = re.compile(r'[0-9a-f]{64}')
PORTS = range(45300, 45332)
MAX_JSON = 4096
LEASE_SECONDS = 120
SSH_HEALTH_SECONDS = 10
SSH_RETRY_SECONDS = 2


class DeviceError(ValueError):
    pass


class DeviceAlreadyBound(DeviceError):
    """The Key already belongs to another Safe Code device."""


class DeviceOffline(DeviceError):
    """An authorized device whose return connection is unavailable."""


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


@contextmanager
def pairing_lock(state, owner):
    if not isinstance(owner, str) or not KEY_ID.fullmatch(owner):
        raise DeviceError('Key ID 无效。')
    folder = state/'device-locks'
    folder.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(folder/owner, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _allows_ssh_binding(state, owner, row):
    return (row is None or not row[1]) and not (state/'device-required'/owner).is_file()


def _ssh_bindings(state, owners):
    bindings = {}
    if not owners:
        return bindings
    pattern = next(iter(owners))+'-ssh-*' if len(owners) == 1 else '*-ssh-*'
    for path in (state/'ssh-devices').glob(pattern):
        owner, _, suffix = path.name.rpartition('-ssh-')
        device = 'ssh-'+suffix
        if owner in owners and SSH_DEVICE.fullmatch(device) and not path.is_symlink():
            if owner not in bindings or device < bindings[owner]:
                bindings[owner] = device
    return bindings


def paired_device(state, owner, db=None):
    """Honor one existing verified binding across both device transports."""
    database = state/'device-bridge.sqlite3'
    if db is None and database.is_file():
        with closing(sqlite3.connect(database)) as connection:
            return paired_device(state, owner, connection)
    row = None if db is None else db.execute(
        'SELECT id, ready FROM devices WHERE owner=? AND (ready=1 OR expires>?) '
        'ORDER BY ready DESC,expires DESC,rowid LIMIT 1',
        (owner, int(time.time())),
    ).fetchone()

    if _allows_ssh_binding(state, owner, row):
        legacy = _ssh_bindings(state, {owner}).get(owner)
        if legacy:
            return legacy
    return row[0] if row else None


def listed_devices(state, owners):
    """Read the device table and legacy SSH markers once per admin list."""
    owners = set(owners)
    if not owners:
        return {}
    rows = {}
    database = state/'device-bridge.sqlite3'
    if database.is_file():
        with closing(sqlite3.connect(database)) as db:
            for owner, device, ready in db.execute(
                'SELECT owner,id,ready FROM devices WHERE ready=1 OR expires>? '
                'ORDER BY ready DESC,expires DESC,rowid', (int(time.time()),)
            ):
                if owner in owners:
                    rows.setdefault(owner, (device, ready))

    devices = {owner: row[0] for owner, row in rows.items()}
    eligible = {owner for owner in owners if _allows_ssh_binding(state, owner, rows.get(owner))}
    devices.update(_ssh_bindings(state, eligible))
    return devices


def require_paired_device(state, owner, device):
    if paired_device(state, owner) != device:
        raise DeviceAlreadyBound('这把 Key 已绑定其他 Safe Code 设备，请先解除原设备绑定。')


def workspace_machine(platform, username, host_key):
    """Identify the already verified SSH host account across device enrollments."""
    if not username or not isinstance(host_key, str) or not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]+', host_key):
        return None
    if platform == 'windows':
        username = username.casefold()
    return hashlib.sha256(json.dumps([platform, username, host_key]).encode()).hexdigest()


def write_file(path, content):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as stream:
        staged = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            staged.replace(path)
        finally:
            staged.unlink(missing_ok=True)


def device_service_problem(config):
    port = config.get('deviceFrpPort')
    if type(port) is not int or not 1024 <= port <= 65535:
        return 'device_not_configured'
    if config.get('managedDeviceService'):
        auth_port = config.get('deviceAuthPort')
        callback = config.get('deviceAuthCallback')
        if (type(auth_port) is not int or not 1024 <= auth_port <= 65535
                or not isinstance(callback,str) or not re.fullmatch(r'/[a-f0-9]{48}',callback)):
            return 'device_auth_unavailable'
        try:
            with closing(HTTPConnection('127.0.0.1',auth_port,timeout=.8)) as http:
                http.request('GET',callback)
                if http.getresponse().status != 204:
                    return 'device_auth_unavailable'
        except (OSError, HTTPException):
            return 'device_auth_unavailable'
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=.8):
            return None
    except OSError:
        return 'device_frp_unavailable'


class OwnerHosts:
    """Bind a Key to an existing Safe Code SSH tunnel via the VPS management channel."""
    def __init__(self, state, *, home=None):
        self.state = Path(state)
        self.home = Path.home() if home is None else Path(home)

    def path(self, owner, device):
        if not isinstance(owner, str) or not KEY_ID.fullmatch(owner) or not self.active_key(owner):
            raise DeviceError('此 Key 无法复用该 SSH 设备。')
        if not isinstance(device, str) or not SSH_DEVICE.fullmatch(device):
            raise DeviceError('SSH 设备无效。')
        return self.state/'ssh-devices'/(owner+'-'+device)

    def active_key(self, owner):
        return (self.state/'keys'/owner).is_file() and not (self.state/'device-required'/owner).is_file()

    def identity(self, device):
        client_id = device[4:]
        folder = self.home/'.ssh/safe-code-host'/client_id
        def read_private(name):
            with os.fdopen(os.open(folder/name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                    raise DeviceError('SSH 设备配置无效。')
                return stream.read(8193)
        try:
            lines = read_private('config').decode().splitlines()
            public_key = read_private('identity.pub')
            if len(lines) < 4 or lines[0] != '# Safe Code host bridge '+client_id or not public_key.startswith(b'ssh-ed25519 '):
                raise ValueError()
            alias = re.fullmatch(r'Host ([a-z][a-z0-9_-]{0,31})', lines[1])
            if alias is None or lines[2].strip() != 'HostName 127.0.0.1':
                raise ValueError()
            login = next((m[1] for line in lines if (m := re.fullmatch(r'\s*User\s+([\w.@\\-]{1,128})\s*', line))), None)
            return alias[1], hashlib.sha256(public_key).hexdigest(), shlex.join(['ssh', '-F', str(folder/'config'), alias[1]]), login
        except (OSError, ValueError):
            raise DeviceOffline('已验证的 SSH 隧道不可用，请检查连接。') from None

    def bind(self, owner, client_id, hostname):
        device = 'ssh-'+client_id if isinstance(client_id, str) else ''
        target = self.path(owner, device)
        if not isinstance(hostname, str) or not re.fullmatch(r'[\w .-]{1,48}', hostname) or not hostname.strip():
            raise DeviceError('SSH 设备名称无效。')
        alias, identity, _, _ = self.identity(device)
        proof = secrets.token_urlsafe(32)
        with pairing_lock(self.state, owner):
            target = self.path(owner, device)
            current = paired_device(self.state, owner)
            if current not in (None, device):
                raise DeviceAlreadyBound('这把 Key 已绑定其他 Safe Code 设备，请先解除原设备绑定。')
            target.parent.mkdir(mode=0o700, exist_ok=True)
            write_file(target, json.dumps({'proof':digest(proof),'identity':identity,'hostname':hostname.strip()}))
        return {'deviceId':device,'deviceProof':proof,'alias':alias}

    def authenticate(self, owner, platform, device, proof, *, missing_ok=False):
        target = self.path(owner, device)
        if platform not in ('windows', 'macos') or not isinstance(proof, str) or not PROOF.fullmatch(proof):
            raise DeviceError('SSH 设备的验证凭据无效，请重新验证设备。')
        try:
            with os.fdopen(os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
                record = json.loads(stream.read(4096))
            if not hmac.compare_digest(record['proof'], digest(proof)):
                raise ValueError()
        except FileNotFoundError:
            if not missing_ok:
                raise DeviceError('SSH 设备的验证凭据无效，请重新验证设备。') from None
            return target, None
        except (OSError, KeyError, TypeError, ValueError):
            raise DeviceError('SSH 设备的验证凭据无效，请重新验证设备。') from None
        return target, record

    def chat_binding(self, owner, platform, device, proof):
        _, record = self.authenticate(owner, platform, device, proof)
        require_paired_device(self.state, owner, device)
        alias, identity, command, login = self.identity(device)
        if not hmac.compare_digest(identity, record['identity']):
            raise DeviceError('SSH 设备已变更，请重新验证。')
        return {'id':device,'platform':platform,'hostname':record['hostname'],'username':login,'alias':alias,
                'command':command,'workspace_machine':self.workspace_machine(device, platform, login)}

    def workspace_machine(self, device, platform, username):
        path = self.home/'.ssh/safe-code-host'/device[4:]/'known_hosts'
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                    return None
                entry = stream.read(1024).decode().strip().split()
            if len(entry) == 3 and entry[0] == 'safe-code-host-'+device[4:]:
                return workspace_machine(platform, username, ' '.join(entry[1:]))
        except (OSError, UnicodeError):
            pass
        return None

    def revoke(self, owner, platform, device, proof):
        with pairing_lock(self.state, owner):
            target, record = self.authenticate(owner, platform, device, proof, missing_ok=True)
            if record is not None:
                target.unlink(missing_ok=True)


class Devices:
    def __init__(self, state, *, home=None):
        self.state = Path(state)
        self.home = Path.home() if home is None else Path(home)
        self.database = self.state/'device-bridge.sqlite3'
        # A port belongs to one enrollment at a time. Bound locks/cache size to
        # the local port pool; never block unrelated devices on SSH network I/O.
        self._ssh_locks = {port: threading.Lock() for port in PORTS}
        self._ssh_health = {}
        with closing(self.connect()) as db, db:
            db.execute('''CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY, owner TEXT NOT NULL, proof TEXT NOT NULL,
                platform TEXT NOT NULL, hostname TEXT NOT NULL, alias TEXT NOT NULL UNIQUE,
                port INTEGER NOT NULL UNIQUE, expires INTEGER NOT NULL, ready INTEGER NOT NULL DEFAULT 0,
                username TEXT, hostkey TEXT)''')

    def connect(self):
        db = sqlite3.connect(self.database)
        db.row_factory = sqlite3.Row
        return db

    def permitted(self, owner):
        return bool(KEY_ID.fullmatch(owner) and (self.state/'keys'/owner).is_file())

    def clear_pairings(self, owner):
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            for row in db.execute('SELECT id FROM devices WHERE owner=?',(owner,)):
                self.remove_identity(row['id'])
            db.execute('DELETE FROM devices WHERE owner=?',(owner,))

    def ssh_folder(self, device):
        return self.home/'.ssh/safe-code-devices'/device

    @staticmethod
    def proof_matches(row, proof):
        return (isinstance(proof, str) and PROOF.fullmatch(proof)
                and hmac.compare_digest(row['proof'], digest(proof)))

    def enrolled(self, owner, platform, device, proof, *, require_current=True, missing_ok=False):
        if not isinstance(device, str) or not DEVICE.fullmatch(device) or not self.permitted(owner):
            raise DeviceError('设备配对服务暂不可用。')
        with closing(self.connect()) as db:
            row = db.execute('SELECT * FROM devices WHERE id=? AND owner=? AND platform=?',
                             (device, owner, platform)).fetchone()
            if row is None and missing_ok and isinstance(proof, str) and PROOF.fullmatch(proof):
                return None
            if row is None or not self.proof_matches(row, proof):
                raise DeviceError('找不到该设备的配对记录。')
            if require_current and paired_device(self.state, owner, db) != device:
                raise DeviceAlreadyBound('这把 Key 已绑定其他 Safe Code 设备，请先解除原设备绑定。')
        return row

    def prepare(self, owner, platform, hostname):
        if not self.permitted(owner):
            raise DeviceError('设备配对服务暂不可用。')
        if (platform not in ('macos', 'windows') or not isinstance(hostname, str)
            or not re.fullmatch(r'[\w .-]{1,48}', hostname) or not hostname.strip()):
            raise DeviceError('设备名称无效。')
        device = secrets.token_hex(10)
        alias = ('win-' if platform == 'windows' else 'mac-')+device
        proof = secrets.token_urlsafe(32)
        folder = self.ssh_folder(device)
        with pairing_lock(self.state, owner), closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            if not self.permitted(owner):
                raise DeviceError('设备配对服务暂不可用。')
            pending = db.execute('SELECT * FROM devices WHERE owner=? AND ready=0 AND expires<=?',
                                 (owner, int(time.time()))).fetchall()
            for row in pending:
                self.remove_identity(row['id'])
                db.execute('DELETE FROM devices WHERE id=?', (row['id'],))
            if paired_device(self.state, owner, db) is not None:
                raise DeviceAlreadyBound('这把 Key 已绑定其他 Safe Code 设备，请先解除原设备绑定。')
            occupied = {row[0] for row in db.execute('SELECT port FROM devices')}
            port = next((p for p in PORTS if p not in occupied), None)
            if port is None:
                raise DeviceError('已达到设备配对数量上限。')
            folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            folder.mkdir(mode=0o700)
            key = folder/'identity'
            try:
                subprocess.run(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)],
                               capture_output=True, check=True, timeout=8)
                public = key.with_suffix('.pub').read_text().strip().split()
                db.execute('''INSERT INTO devices(id,owner,proof,platform,hostname,alias,port,expires)
                              VALUES (?,?,?,?,?,?,?,?)''',
                           (device, owner, digest(proof), platform, hostname.strip(), alias, port,
                            int(time.time())+LEASE_SECONDS))
            except (OSError, subprocess.SubprocessError):
                for name in ('identity', 'identity.pub'):
                    (folder/name).unlink(missing_ok=True)
                folder.rmdir()
                raise DeviceError('无法准备设备身份凭据。') from None
        return {'deviceId': device, 'deviceProof': proof, 'alias': alias, 'port': port,
                'publicKey': ' '.join(public[:2]), 'proxyName': alias}

    @staticmethod
    def _check_ssh(config, alias, username):
        # Use the same host-pinned, public-key-only login as enrollment. A bare
        # SSH greeting followed by a close counts as an unauthenticated client.
        try:
            result = subprocess.run(['/usr/bin/ssh', '-F', str(config), alias, 'whoami'],
                                    stdin=subprocess.DEVNULL, capture_output=True, check=True,
                                    timeout=8, encoding='utf-8', errors='replace')
            # The Windows computer name may use an OEM code page. Only the
            # ASCII login after the last domain separator identifies the user.
            return result.stdout.strip().split('\\')[-1].casefold() == username.casefold()
        except (OSError, ValueError, subprocess.SubprocessError):
            return False

    @staticmethod
    def _ssh_identity(row):
        return tuple(row[k] for k in ('owner', 'platform', 'id', 'proof', 'port', 'alias', 'username', 'hostkey'))

    def _remember_ssh(self, row, online):
        lifetime = SSH_HEALTH_SECONDS if online else SSH_RETRY_SECONDS
        until = time.monotonic() + min(lifetime, row['expires'] - time.time())
        self._ssh_health[row['port']] = self._ssh_identity(row), until, online

    def configure(self, row, username, key):
        # A client-requested verification after a reconnect must always be fresh.
        if row['port'] not in self._ssh_locks:
            raise DeviceError('设备回连端口无效，请重新配对。')
        with self._ssh_locks[row['port']]:
            self._ssh_health.pop(row['port'], None)
            return self._configure(row, username, key)

    def _configure(self, row, username, key):
        if (not isinstance(username, str) or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,128}', username)
            or not isinstance(key, str) or not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]{40,128}', key)):
            raise DeviceError('SSH 登录信息或主机公钥无效。')
        if row['ready']:
            if row['username'] != username or row['hostkey'] != key:
                raise DeviceError('设备的 SSH 身份已变更，请核对设备后重新配对。')
        if row['expires'] <= time.time():
            raise DeviceError('配对在验证完成前已过期，请重新配对。')
        folder = self.ssh_folder(row['id'])
        pin = 'safecode-device-'+row['id']
        config = folder/'config'
        known = folder/'known_hosts'
        write_file(known, pin+' '+key+'\n')
        write_file(config, f'''Host {row["alias"]}
  HostName 127.0.0.1
  Port {row["port"]}
  User {username}
  IdentityFile "{folder/'identity'}"
  UserKnownHostsFile "{known}"
  GlobalKnownHostsFile /dev/null
  HostKeyAlias {pin}
  HostKeyAlgorithms ssh-ed25519
  StrictHostKeyChecking yes
  IdentitiesOnly yes
  IdentityAgent none
  BatchMode yes
  ForwardAgent no
  ClearAllForwardings yes
  ProxyCommand none
  PermitLocalCommand no
  ConnectTimeout 5
''')
        if not self._check_ssh(config, row['alias'], username):
            raise DeviceError('无法验证专用 SSH 连接。')
        with closing(self.connect()) as db, db:
            changed = db.execute('UPDATE devices SET ready=1,username=?,hostkey=? WHERE id=? AND proof=? AND expires>?',
                                 (username, key, row['id'], row['proof'], int(time.time()))).rowcount
        if not changed:
            raise DeviceError('配对在验证完成前已过期，请重新配对。')
        self._remember_ssh(dict(row, username=username, hostkey=key), True)
        return self.command(row)

    def command(self, row):
        return shlex.join(['ssh', '-F', str(self.ssh_folder(row['id'])/'config'), row['alias']])

    def renew(self, row):
        with closing(self.connect()) as db, db:
            db.execute('UPDATE devices SET expires=? WHERE id=? AND proof=?',
                       (int(time.time())+LEASE_SECONDS, row['id'], row['proof']))

    def revoke(self, row):
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('DELETE FROM devices WHERE id=? AND proof=?', (row['id'], row['proof'])).rowcount:
                self.remove_identity(row['id'])

    def remove_identity(self, device):
        parent = self.ssh_folder(device)
        if not parent.exists():
            return
        for name in ('config', 'known_hosts', 'identity', 'identity.pub'):
            (parent/name).unlink(missing_ok=True)
        parent.rmdir()

    def permit_frp(self, request):
        op = request.get('op')
        payload = request.get('content')
        if not isinstance(payload, dict):
            return False
        user = payload if op == 'Login' else payload.get('user')
        if not isinstance(user, dict):
            return False
        metadata = user.get('metas')
        if not isinstance(metadata, dict):
            return False
        device, proof = metadata.get('device'), metadata.get('proof')
        if not isinstance(device, str) or not DEVICE.fullmatch(device):
            return False
        with closing(self.connect()) as db:
            row = db.execute('SELECT * FROM devices WHERE id=? AND expires>?',
                             (device, int(time.time()))).fetchone()
        if row is None or not self.permitted(row['owner']) or not self.proof_matches(row, proof):
            return False
        if paired_device(self.state, row['owner']) != device:
            return False
        if op == 'NewProxy':
            return (payload.get('proxy_type') == 'tcp' and payload.get('proxy_name') == row['alias']
                    and payload.get('remote_port') == row['port'] and not payload.get('group'))
        if op == 'NewUserConn':
            return payload.get('proxy_type') == 'tcp' and payload.get('proxy_name') == row['alias']
        return op in ('Login', 'Ping', 'NewWorkConn')

    def chat_binding(self, owner, platform, device, proof):
        # Only an SSH liveness result is shared, never the authorization.
        def current():
            row = self.enrolled(owner, platform, device, proof)
            if not row['ready'] or row['expires'] <= time.time() or row['port'] not in self._ssh_locks:
                raise DeviceOffline('SafeCode 设备控制已离线。')
            return row

        row = current()
        identity = self._ssh_identity(row)
        with self._ssh_locks[row['port']]:
            cached = self._ssh_health.get(row['port'])
            if cached and cached[0] == identity and time.monotonic() < cached[1]:
                online = cached[2]
            else:
                # An earlier verification can have occupied the lock until
                # after the lease expired. Do not probe a reassigned port.
                row = current()
                if self._ssh_identity(row) != identity:
                    raise DeviceOffline('SafeCode 设备控制已离线。')
                config = self.ssh_folder(device)/'config'
                online = self._check_ssh(config, row['alias'], row['username'])
                self._remember_ssh(row, online)
        # A lease may expire or the user may unpair while we wait for the
        # shared check. Never send a command using a replacement enrollment.
        row = current()
        if not online or self._ssh_identity(row) != identity:
            raise DeviceOffline('SafeCode 设备控制已离线。')
        return {'id': row['id'], 'platform': row['platform'], 'hostname': row['hostname'],
                'username': row['username'], 'alias': row['alias'], 'command': self.command(row),
                'workspace_machine':workspace_machine(row['platform'], row['username'], row['hostkey'])}

    def workspace_machine(self, owner, platform, device):
        with closing(self.connect()) as db:
            row = db.execute('SELECT username, hostkey FROM devices WHERE owner=? AND platform=? AND id=? AND ready=1',
                             (owner, platform, device)).fetchone()
        return workspace_machine(platform, row['username'], row['hostkey']) if row else None


def read_json(handler):
    length = int(handler.headers.get('Content-Length', '0'))
    if handler.headers.get('Transfer-Encoding') or not 0 < length <= MAX_JSON:
        raise DeviceError('设备请求无效。')
    body = json.loads(handler.rfile.read(length))
    if not isinstance(body, dict):
        raise DeviceError('设备请求无效。')
    return body


class FrpAuthorization(BaseHTTPRequestHandler):
    timeout = 3

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(204 if hmac.compare_digest(self.path,self.server.callback) else 404)
        self.end_headers()

    def do_POST(self):
        try:
            valid = (self.path.partition('?')[0] == self.server.callback
                     and self.server.devices.permit_frp(read_json(self)))
        except (ValueError, OSError, sqlite3.Error):
            valid = False
        response = json.dumps({'reject': not valid, 'unchange': True,
                               'reject_reason': '' if valid else 'Device authorization required'}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(response)))
        self.end_headers()
        self.wfile.write(response)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--callback-file', type=Path, required=True)
    args = parser.parse_args()
    callback = args.callback_file.read_text().strip()
    if not re.fullmatch(r'/[a-f0-9]{48}', callback):
        parser.error('回调路径无效。')
    with ThreadingHTTPServer(('127.0.0.1', args.port), FrpAuthorization) as server:
        server.callback = callback
        server.devices = Devices(args.state)
        server.serve_forever()
