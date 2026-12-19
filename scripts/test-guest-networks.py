#!/usr/bin/env python3
"""Guest Chat network list from the admin panel: verified TLS, per-network WEBIRC,
edits that end only the affected sessions, persistence, and host-managed lock.

Needs CRYPTIRC_BIN, CRYPTIRC_CORE_BIN, Python `websockets` and OpenSSL. Everything
binds to 127.0.0.1 and uses throwaway data, certificates and passwords."""
import asyncio
import json
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from contextlib import suppress
from pathlib import Path

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus

WEB = os.environ['CRYPTIRC_BIN']
CORE = os.environ['CRYPTIRC_CORE_BIN']
LAB_NAME = 'netlab.lab.invalid'


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


async def wait(fn, label, tries=200):
    for _ in range(tries):
        if await fn():
            return
        await asyncio.sleep(.05)
    raise AssertionError('timed out: ' + label)


def ok(message):
    print('ok ' + message, flush=True)


class Fixture:
    """A small TLS IRC server: welcomes, echoes the JOIN, records every line."""

    def __init__(self, context):
        self.context = context
        self.sessions = []  # one list of received lines per connection (after TLS)
        self.closed = []    # whether that connection has ended
        self.accepts = 0    # TCP connections accepted, including any that never finish TLS
        self.stall = False  # if set: never answer TLS, only notice when the client hangs up
        self.hung_up = 0    # stalled connections the client closed
        self.server = None

    async def start(self, host='127.0.0.1'):
        # Plain TCP first, then TLS, so every accepted connection is counted.
        self.server = await asyncio.start_server(self.handle, host, 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def handle(self, reader, writer):
        self.accepts += 1
        if self.stall:
            with suppress(ConnectionError):
                while await reader.read(65536):
                    pass
            self.hung_up += 1
            writer.close()
            return
        try:
            await writer.start_tls(self.context)
        except (ConnectionError, ssl.SSLError, OSError, asyncio.IncompleteReadError):
            writer.close()
            return
        lines = []
        self.sessions.append(lines)
        self.closed.append(False)
        index = len(self.sessions) - 1
        nick = '*'
        try:
            while line := await reader.readline():
                text = line.decode(errors='replace').rstrip('\r\n')
                lines.append(text)
                verb, _, rest = text.partition(' ')
                if verb == 'NICK':
                    nick = rest.strip()
                elif verb == 'USER':
                    writer.write(f':lab 001 {nick} :Welcome\r\n'.encode())
                elif verb == 'JOIN':
                    writer.write(f':{nick}!guest@lab.invalid JOIN :{rest.strip()}\r\n'.encode())
                elif verb == 'PING':
                    writer.write(f'PONG {rest}\r\n'.encode())
                await writer.drain()
        except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError):
            pass
        finally:
            self.closed[index] = True
            writer.close()
            with suppress(ConnectionError, ssl.SSLError):
                await writer.wait_closed()

    def close(self):
        self.server.close()


class Relay:
    """Plain TCP in front of a fixture: records the raw bytes each client sends."""

    def __init__(self, upstream_port, host='127.0.0.1', port=0):
        self.upstream_port = upstream_port
        self.host, self.listen_port = host, port
        self.streams = []

    async def start(self):
        self.server = await asyncio.start_server(self.handle, self.host, self.listen_port)
        self.port = self.server.sockets[0].getsockname()[1]

    async def handle(self, reader, writer):
        raw = bytearray()
        self.streams.append(raw)
        up_reader, up_writer = await asyncio.open_connection('127.0.0.1', self.upstream_port)

        async def pipe(src, dst, record):
            try:
                while data := await src.read(65536):
                    if record is not None:
                        record.extend(data)
                    dst.write(data)
                    await dst.drain()
            except ConnectionError:
                pass
            finally:
                dst.close()
        await asyncio.gather(pipe(reader, up_writer, raw), pipe(up_reader, writer, None))

    def close(self):
        self.server.close()


async def run(tmp):
    root = Path(tmp)
    cert, key = root / 'lab.pem', root / 'lab.key'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=' + LAB_NAME, '-addext', 'subjectAltName=DNS:' + LAB_NAME,
                    '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    ip_cert, ip_key = root / 'ip.pem', root / 'ip.key'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
                    '-keyout', str(ip_key), '-out', str(ip_cert)], check=True, capture_output=True)
    ip_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ip_context.load_cert_chain(ip_cert, ip_key)
    # Same hostname, but issued by nobody the server trusts.
    rogue_cert, rogue_key = root / 'rogue.pem', root / 'rogue.key'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=' + LAB_NAME, '-addext', 'subjectAltName=DNS:' + LAB_NAME,
                    '-keyout', str(rogue_key), '-out', str(rogue_cert)], check=True, capture_output=True)
    rogue_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    rogue_context.load_cert_chain(rogue_cert, rogue_key)
    trusted = root / 'trusted.pem'
    trusted.write_bytes(cert.read_bytes() + ip_cert.read_bytes())
    lab_a, lab_b, lab_ip = Fixture(context), Fixture(context), Fixture(ip_context)
    lab_stall = Fixture(context)
    lab_stall.stall = True
    await lab_stall.start()
    await lab_a.start()
    await lab_b.start()
    await lab_ip.start()
    relay = Relay(lab_b.port)
    await relay.start()
    relay_a = Relay(lab_a.port)  # counts every TCP connection to Lab A, even ones refused before TLS
    await relay_a.start()
    # "localhost" has two addresses: an untrusted server on the one the resolver returns
    # first and a good one on the other, same port, whatever this machine's order is.
    # (On a machine where localhost has one address, only that multi-address case is skipped.)
    order = list(dict.fromkeys(a[4][0] for a in socket.getaddrinfo('localhost', 0, type=socket.SOCK_STREAM)))
    two_loopbacks = len(order) >= 2
    lab_rogue = Fixture(rogue_context)
    await lab_rogue.start()
    lab_good = Fixture(context)
    await lab_good.start(order[1] if two_loopbacks else order[0])
    rogue_first = Relay(lab_rogue.port, host=order[0], port=lab_good.port if two_loopbacks else 0)
    await rogue_first.start()
    rogue_ip = order[0]
    secret_a = secrets.token_urlsafe(24)
    secret_b = secrets.token_urlsafe(24)
    secret_c = secrets.token_urlsafe(24)
    secret_d = secrets.token_urlsafe(24)
    password = 'Test-only-' + secrets.token_hex(12)
    data = root / 'data'
    data.mkdir()
    (data / 'admin_settings.json').write_text(json.dumps(
        {'registration_open': True, 'captcha_enabled': False, 'email_required': False}))
    port = free_port()
    base = f'http://127.0.0.1:{port}/cryptirc'
    ws_base = 'ws' + base[4:] + '/guest/ws2'  # joins that choose a network
    ws_legacy = 'ws' + base[4:] + '/guest/ws'  # 0.5.51 pages: host operator's fixed server only
    env = dict(os.environ, CRYPTIRC_DATA=str(data), CRYPTIRC_PORT=str(port),
               CRYPTIRC_BASE_PATH='/cryptirc', CRYPTIRC_BASE_URL=base, CRYPTIRC_HSTS='off',
               CRYPTIRC_REAL_IP_HEADER='x-real-ip', SSL_CERT_FILE=str(trusted),
               # Connection pacing has its own tests; this one opens many sessions quickly.
               CRYPTIRC_GUEST_CONNECTS_PER_MINUTE='120',
               # Everything the servers log is kept and checked for credentials at the end.
               RUST_LOG='debug,axum::rejection=trace')
    web_log, core_log = root / 'web.log', root / 'core.log'
    for name in ('CRYPTIRC_GUEST_IRC_ADDR', 'CRYPTIRC_GUEST_IRC_TLS_NAME', 'CRYPTIRC_GUEST_WEBIRC_PASSWORD_FILE'):
        env.pop(name, None)
    children = []
    web = None
    admin_bodies = []  # every /admin/settings response, checked for passwords at the end

    def request(route, body=None, token=None, method=None):
        req = urllib.request.Request(base + route, method=method or ('PUT' if body is not None else 'GET'),
                                     data=None if body is None else body if isinstance(body, bytes) else json.dumps(body).encode())
        if body is not None:
            req.add_header('content-type', 'application/json')
        if token:
            req.add_header('authorization', 'Bearer ' + token)
        try:
            with urllib.request.urlopen(req, timeout=5) as res:
                raw = res.read().decode()
                if route == '/admin/settings':
                    admin_bodies.append(raw)
                return res.status, (json.loads(raw) if raw else None), raw
        except urllib.error.HTTPError as err:
            raw = err.read().decode()
            if route == '/admin/settings':
                admin_bodies.append(raw)
            with suppress(ValueError):
                return err.code, json.loads(raw), raw
            return err.code, None, raw

    async def call(*args, **kwargs):
        return await asyncio.to_thread(request, *args, **kwargs)

    async def boot(extra=None):
        nonlocal web
        child_env = dict(env, **(extra or {}))
        for name, value in list(child_env.items()):
            if value is None:
                child_env.pop(name)
        with web_log.open('ab') as log:
            web = await asyncio.create_subprocess_exec(WEB, env=child_env, stdout=log, stderr=log)
        children.append(web)

        async def up():
            try:
                return (await call('/auth/status'))[0] == 200
            except OSError:
                return False
        await wait(up, 'web ready')

    async def stop_web():
        web.terminate()
        await web.wait()

    async def login(username):
        status, body, _ = await call('/auth/login', {'username': username, 'password': password}, method='POST')
        assert status == 200, status
        return body['token']

    async def rev_of(network):
        listed = (await call('/auth/status'))[1]['guest_networks']
        return next(n['rev'] for n in listed if n['id'] == network)

    async def guest(network, nick, ip):
        uri = ws_base + f'?network={network}&rev={await rev_of(network)}'
        ws = await connect(uri, additional_headers={'X-Real-IP': ip}, proxy=None)
        await ws.send(json.dumps({'type': 'connect', 'nick': nick, 'channel': '#netlab'}))
        message = json.loads(await asyncio.wait_for(ws.recv(), 6))
        return ws, message

    async def ended_with(ws, text, lab, index):
        message = json.loads(await asyncio.wait_for(ws.recv(), 4))
        assert message['type'] == 'error' and text in message['message'], message
        try:
            extra = await asyncio.wait_for(ws.recv(), 4)
            raise AssertionError(f'the session kept going after its notice: {extra}')
        except ConnectionClosed:
            pass
        await wait(lambda: asyncio.sleep(0, lab.closed[index]), 'the IRC connection ends too')

    async def still_open(ws, lab, index):
        with suppress(asyncio.TimeoutError):
            message = await asyncio.wait_for(ws.recv(), .7)
            raise AssertionError(f'session should be unaffected: {message}')
        # ... and still carries chat to the IRC connection it had.
        text = 'still here ' + secrets.token_hex(4)
        await ws.send(json.dumps({'type': 'msg', 'text': text}))
        reply = json.loads(await asyncio.wait_for(ws.recv(), 4))
        assert reply['type'] == 'queued' and reply['text'] == text, reply
        await wait(lambda: asyncio.sleep(0, any(text in line for line in lab.sessions[index])),
                   'a message after the edit reaches the original IRC connection')

    async def refused(uri, code):
        try:
            async with connect(uri, additional_headers={'X-Real-IP': '192.0.2.1'}, proxy=None):
                raise AssertionError('upgrade admitted')
        except InvalidStatus as exc:
            assert exc.response.status_code == code, exc.response.status_code

    try:
        with core_log.open('ab') as log:
            children.append(await asyncio.create_subprocess_exec(CORE, env=env, stdout=log, stderr=log))
        await boot()
        admin = 'a' + secrets.token_hex(3)
        status, _, _ = await call('/auth/register', {'username': admin, 'password': password}, method='POST')
        assert status == 200, status
        record = data / 'users' / (admin + '.json')
        fixture = record.with_suffix('.fixture')
        fixture.write_text(json.dumps({**json.loads(record.read_text()), 'admin': True}))
        fixture.chmod(0o600)
        fixture.rename(record)
        token = await login(admin)
        edit = lambda op: call('/admin/settings', {'guest_network': op}, token=token)
        settings = lambda: call('/admin/settings', token=token)

        async def switch(on):
            # As the panel does: a switch-on names the network list it was shown.
            body = {'guest_chat_enabled': on}
            if on:
                body['guest_networks_rev'] = (await settings())[1]['guest_networks_rev']
            return await call('/admin/settings/guest-on' if on else '/admin/settings', body, token=token)

        async def offered():
            # Whether this version's guest page offers Guest Chat (older pages read guest_chat_enabled).
            return bool((await call('/auth/status'))[1]['guest_networks'])

        async def form_rev(network):
            # The rev an admin form opened now would send back.
            return next(n['rev'] for n in (await settings())[1]['guest_networks'] if n['id'] == network)

        status, body, _ = await settings()
        assert status == 200 and body['guest_networks'] == [] and body['guest_webirc_ready'] is True
        assert body['guest_real_ip_header'] == 'x-real-ip' and body['guest_networks_locked'] is False
        status, body, _ = await edit({'op': 'add', 'name': 'Lab A', 'host': '127.0.0.1', 'port': relay_a.port,
                                      'webirc_password': secret_a})
        assert status == 400 and 'certificate name' in body['message'], body
        status, _, _ = await edit({'op': 'add', 'name': 'Lab A', 'host': '127.0.0.1', 'port': relay_a.port,
                                   'tls_name': LAB_NAME, 'webirc_password': secret_a})
        assert status == 200
        version = (await settings())[1]['guest_settings_version']
        status, body, _ = await edit({'op': 'add', 'name': 'Lab B', 'host': 'localhost', 'port': lab_b.port,
                                      'tls_name': LAB_NAME})
        assert status == 200 and body['guest_network_saved'] is True, 'this server confirms a network change'
        assert body['settings']['guest_settings_version'] > version, 'every saved change has a newer version'
        assert (await settings())[1]['guest_settings_version'] == body['settings']['guest_settings_version']
        status, body, raw = await settings()
        assert secret_a not in raw, 'the admin view never returns a WEBIRC password'
        nets = {n['name']: n for n in body['guest_networks']}
        assert nets['Lab A']['webirc_set'] and not nets['Lab B']['webirc_set']
        assert nets['Lab A']['host'] == '127.0.0.1' and nets['Lab A']['tls_name'] == LAB_NAME
        id_a, id_b = nets['Lab A']['id'], nets['Lab B']['id']
        saved = data / 'admin_settings.json'
        assert saved.stat().st_mode & 0o077 == 0, 'the settings file holding WEBIRC passwords is private'
        assert secret_a in saved.read_text()
        ok('admin adds custom networks by IP or hostname; WEBIRC password is write-only and kept in the private settings file')

        status, body, _ = await call('/admin/settings', {'guest_network': {'op': 'add', 'name': 'With code', 'host': 'irc.lab.example'},
                                                         'registration_open': True, 'registration_code': 'old-panel'}, token=token)
        assert status == 400 and 'on its own' in body['message'], body
        assert 'With code' not in [n['name'] for n in (await settings())[1]['guest_networks']], 'refused before saving'
        status, body, raw = await edit({'op': 'add', 'name': 'Typed wrong', 'host': 'irc.lab.example', 'webirc_password': 987654321})
        assert status == 400 and '987654321' not in raw, raw
        ok('a malformed request is refused with a fixed message that never quotes it')

        status, body, _ = await call('/admin/settings', {'guest_chat_enabled': True}, token=token)
        assert status == 409 and 'Check the list' in body['message'], 'a switch-on must name the list it was shown'
        shown_rev = (await settings())[1]['guest_networks_rev']
        assert (await edit({'op': 'update', 'id': id_b, 'rev': await form_rev(id_b), 'name': 'Lab B', 'host': 'localhost',
                            'port': lab_b.port, 'tls_name': LAB_NAME, 'webirc': 'keep'}))[0] == 200
        status, _, _ = await call('/admin/settings', {'guest_chat_enabled': True, 'guest_networks_rev': shown_rev}, token=token)
        assert status == 409, 'nor a list another admin changed since'
        assert await offered() is False
        rev_now = (await settings())[1]['guest_networks_rev']
        for wrong in ({'guest_chat_enabled': False}, {'guest_chat_enabled': True, 'guest_uploads_enabled': True,
                                                       'guest_networks_rev': rev_now},
                      {'guest_chat_enabled': True, 'guest_networks_rev': rev_now, 'registration_open': True},
                      {'guest_chat_enabled': True, 'guest_uploads_enabled': None, 'guest_networks_rev': rev_now},
                      [True, None, rev_now],
                      {'guest_chat_enabled': True}):
            status, _, _ = await call('/admin/settings/guest-on', wrong, token=token)
            assert status == 400, ('the switch-on path takes one switch-on and its list token only', wrong)
        repeated = ('{"guest_chat_enabled": false, "guest_chat_enabled": true, "guest_networks_rev": %s}'
                    % json.dumps(rev_now)).encode()
        assert (await call('/admin/settings/guest-on', repeated, token=token))[0] == 400, 'a repeated member is refused'
        assert await offered() is False, 'and refuses before changing anything'
        status, body, _ = await switch(True)
        assert status == 200 and body['settings']['guest_chat_enabled'] is True, 'a switch-on is confirmed with the new view'
        status, body, raw = await call('/auth/status')
        assert [{k: n[k] for k in ('id', 'name', 'webirc')} for n in body['guest_networks']] == [
            {'id': id_a, 'name': 'Lab A', 'webirc': True}, {'id': id_b, 'name': 'Lab B', 'webirc': False}], body
        assert all(set(n) == {'id', 'name', 'webirc', 'rev'} for n in body['guest_networks'])
        assert '127.0.0.1' not in raw and LAB_NAME not in raw and secret_a not in raw
        assert body['guest_chat_enabled'] is False and body['guest_webirc_enabled'] is False, \
            'pages before 0.5.52 join only through /guest/ws, which never joins a panel network: they offer nothing'
        ok('the public status lists only id, name and whether a network receives the guest IP')

        # Switching off changes live state before the file is written. If the write fails,
        # the view still moves on, so a slower older response can never show it on again.
        version = (await settings())[1]['guest_settings_version']
        mode = data.stat().st_mode & 0o777
        data.chmod(0o500)
        # Root (or CAP_DAC_OVERRIDE) writes through the mode: then this case cannot be set up.
        probe = data / 'write-probe'
        try:
            probe.touch()
            writable = True
            probe.unlink()
        except PermissionError:
            writable = False
        try:
            if not writable:
                status, body, _ = await call('/admin/settings', {'guest_chat_enabled': False}, token=token)
        finally:
            data.chmod(mode)
        if writable:
            print('skip a switch-off whose save fails: this user can write to a read-only directory')
        else:
            assert status == 500, (status, body)
            status, body, _ = await settings()
            assert body['guest_chat_enabled'] is False and body['guest_chat_unsaved'] is True, body
            assert body['guest_settings_version'] > version, 'a failed save that changed live state gives a newer view'
            assert json.loads(saved.read_text())['guest_chat_enabled'] is True, 'the settings file was not written'
            assert not (data / 'guest-chat.disabled').exists(), 'nor was the restart marker'
            # Storage works again. The next save of anything (a network edit here) also saves
            # the switch-off, so a restart cannot open Guest Chat with the edited network.
            assert (await edit({'op': 'update', 'id': id_b, 'rev': await form_rev(id_b), 'name': 'Lab B', 'host': 'localhost',
                                'port': lab_b.port, 'tls_name': LAB_NAME, 'webirc': 'keep'}))[0] == 200
            assert json.loads(saved.read_text())['guest_chat_enabled'] is False
            status, body, _ = await settings()
            assert body['guest_chat_enabled'] is False and body['guest_chat_unsaved'] is False, body
            assert (await switch(True))[0] == 200
            assert (await settings())[1]['guest_chat_unsaved'] is False
            ok('a switch-off whose save fails is newer than every earlier view, and the next successful save keeps it')

        ws_a, ready = await guest(id_a, 'guesta', '10.1.0.44')
        assert ready['type'] == 'ready', ready
        a_index = len(lab_a.sessions) - 1
        lines = lab_a.sessions[-1]
        assert lines[0].split() == ['WEBIRC', secret_a, 'cgiirc', '10.1.0.44', '10.1.0.44'], 'WEBIRC goes first'
        assert lines[1].startswith('NICK ') and lines[2].startswith('USER ')
        ws_b, ready = await guest(id_b, 'guestb', '10.2.0.55')
        assert ready['type'] == 'ready', ready
        b_index = len(lab_b.sessions) - 1
        assert not any(l.startswith('WEBIRC') for l in lab_b.sessions[-1]), 'no WEBIRC to a network without one'
        assert all(secret_a not in l for s in lab_b.sessions for l in s)
        ok('each network gets its own WEBIRC setting: the visitor IP goes only where configured')

        rev_a = await rev_of(id_a)
        dials = len(relay_a.streams), lab_b.accepts
        await refused(ws_base, 409)
        await refused(ws_base + '?network=' + id_a, 409)
        await refused(ws_base + f'?network={id_a}&rev={rev_a}x', 409)
        await refused(ws_base + f'?network=nmissing&rev={rev_a}', 404)
        await refused(ws_base + '?network=' + id_a + f'%0d%0a&rev={rev_a}', 404)
        await refused(ws_base + '?network=' + id_b, 409)
        await refused(ws_legacy + f'?network={id_a}&rev={rev_a}', 409)
        await refused(ws_legacy, 409)
        await asyncio.sleep(.2)
        assert (len(relay_a.streams), lab_b.accepts) == dials, 'refused joins never open a TCP connection'
        ok('a guest can only join a listed network with the exact settings the page showed; the older endpoint never takes a network choice')

        assert (await edit({'op': 'update', 'id': id_b, 'rev': await form_rev(id_b), 'name': 'Lab B renamed', 'host': 'localhost',
                            'port': lab_b.port, 'tls_name': LAB_NAME, 'webirc': 'keep'}))[0] == 200
        await still_open(ws_a, lab_a, a_index)
        await still_open(ws_b, lab_b, b_index)
        # Moving Lab A to Lab B's server without entering a password: saved without it.
        stale_a = await form_rev(id_a)
        status, body, _ = await edit({'op': 'update', 'id': id_a, 'rev': stale_a, 'name': 'Lab A', 'host': '127.0.0.1',
                                      'port': lab_b.port, 'tls_name': LAB_NAME, 'webirc': 'keep'})
        assert status == 200 and body['webirc_removed'] is True, body
        await ended_with(ws_a, 'changed or removed this IRC network', lab_a, a_index)
        moved = next(n for n in (await settings())[1]['guest_networks'] if n['id'] == id_a)
        assert moved['webirc_set'] is False and moved['port'] == lab_b.port
        mv, ready = await guest(id_a, 'guestmv', '10.8.0.8')
        assert ready['type'] == 'ready', ready
        assert lab_b.sessions[-1][0].startswith('NICK '), 'the new server gets no WEBIRC line'
        assert all(secret_a not in line for line in lab_b.sessions[-1])
        await mv.close()
        status, _, _ = await edit({'op': 'update', 'id': id_a, 'rev': stale_a, 'name': 'Lab A', 'host': '127.0.0.1',
                                   'port': relay_a.port, 'tls_name': LAB_NAME, 'webirc': 'set', 'webirc_password': secret_b})
        assert status == 409, 'a form opened before the move cannot write its older values back'
        assert (await edit({'op': 'update', 'id': id_a, 'rev': await form_rev(id_a), 'name': 'Lab A', 'host': '127.0.0.1',
                            'port': relay_a.port, 'tls_name': LAB_NAME, 'webirc': 'set',
                            'webirc_password': secret_b}))[0] == 200
        renamed_rev = await form_rev(id_b)
        assert (await edit({'op': 'update', 'id': id_b, 'rev': renamed_rev, 'name': 'Lab B', 'host': 'localhost',
                            'port': lab_b.port, 'tls_name': LAB_NAME, 'webirc': 'keep'}))[0] == 200
        assert (await edit({'op': 'update', 'id': id_b, 'rev': renamed_rev, 'name': 'Lab B old form', 'host': 'localhost',
                            'port': lab_b.port, 'tls_name': LAB_NAME, 'webirc': 'keep'}))[0] == 409, 'a rename is not undone by an older form'
        assert (await edit({'op': 'remove', 'id': id_b, 'rev': renamed_rev}))[0] == 409, 'nor removed from an older list'
        ok('moving a network saves it without its WEBIRC password and the new server gets none; older forms cannot undo edits')

        await still_open(ws_b, lab_b, b_index)
        await refused(ws_base + f'?network={id_a}&rev={rev_a}', 409)
        ws_a, ready = await guest(id_a, 'guesta2', '10.4.0.45')
        assert ready['type'] == 'ready' and lab_a.sessions[-1][0].split()[1] == secret_b
        a2_index = len(lab_a.sessions) - 1
        # Only the password changes, with sessions live on both networks.
        await still_open(ws_b, lab_b, b_index)
        assert (await edit({'op': 'update', 'id': id_a, 'rev': await form_rev(id_a), 'name': 'Lab A', 'host': '127.0.0.1',
                            'port': relay_a.port, 'tls_name': LAB_NAME, 'webirc': 'set',
                            'webirc_password': secret_c}))[0] == 200
        await ended_with(ws_a, 'changed or removed this IRC network', lab_a, a2_index)
        await still_open(ws_b, lab_b, b_index)
        ws_a, ready = await guest(id_a, 'guesta2b', '10.4.1.45')
        assert ready['type'] == 'ready' and lab_a.sessions[-1][0].split()[1] == secret_c
        a3_index = len(lab_a.sessions) - 1
        ok('renaming keeps sessions; a new WEBIRC password ends only that network\'s sessions and applies to the next join')

        status, body, _ = await edit({'op': 'remove', 'id': id_b, 'rev': await form_rev(id_b)})
        assert status == 200, body
        await ended_with(ws_b, 'changed or removed this IRC network', lab_b, b_index)
        await still_open(ws_a, lab_a, a3_index)
        status, body, _ = await call('/auth/status')
        assert [n['id'] for n in body['guest_networks']] == [id_a]
        assert (await edit({'op': 'remove', 'id': id_a, 'rev': await form_rev(id_a)}))[0] == 409, 'the last network stays while Guest Chat is on'
        ok('removing a network ends its sessions only; the last one stays while Guest Chat is on')

        # A guest whose IRC connection is still being set up (the server never answers TLS)
        # when its network changes: told why, and the pending connection is closed.
        assert (await edit({'op': 'add', 'name': 'Stall', 'host': '127.0.0.1', 'port': lab_stall.port,
                            'tls_name': LAB_NAME}))[0] == 200
        id_s = next(n['id'] for n in (await settings())[1]['guest_networks'] if n['name'] == 'Stall')
        ws_s = await connect(ws_base + f'?network={id_s}&rev={await rev_of(id_s)}',
                             additional_headers={'X-Real-IP': '10.61.0.6'}, proxy=None)
        await ws_s.send(json.dumps({'type': 'connect', 'nick': 'stallguest', 'channel': '#netlab'}))
        await wait(lambda: asyncio.sleep(0, lab_stall.accepts == 1), 'the IRC connection is being set up')
        await asyncio.sleep(.3)
        assert lab_stall.hung_up == 0, 'still waiting for TLS'
        b_accepts = lab_b.accepts
        assert (await edit({'op': 'update', 'id': id_s, 'rev': await form_rev(id_s), 'name': 'Stall', 'host': '127.0.0.1',
                            'port': lab_b.port, 'tls_name': LAB_NAME, 'webirc': 'keep'}))[0] == 200
        message = json.loads(await asyncio.wait_for(ws_s.recv(), 4))
        assert message['type'] == 'error' and 'changed or removed this IRC network' in message['message'], message
        await wait(lambda: asyncio.sleep(0, lab_stall.hung_up == 1), 'the pending IRC connection is closed')
        await asyncio.sleep(.3)
        assert lab_b.accepts == b_accepts, 'the session does not go on to the new server'
        with suppress(ConnectionClosed):
            await ws_s.close()
        assert (await edit({'op': 'remove', 'id': id_s, 'rev': await form_rev(id_s)}))[0] == 200
        ok('a network change during connection setup ends that join with a notice and closes the pending connection')

        # Two listed WEBIRC networks with different passwords: each server gets only its own.
        assert (await edit({'op': 'add', 'name': 'Pair B', 'host': 'localhost', 'port': lab_b.port,
                            'tls_name': LAB_NAME, 'webirc_password': secret_d}))[0] == 200
        pair_b = next(n['id'] for n in (await settings())[1]['guest_networks'] if n['name'] == 'Pair B')
        listed = (await call('/auth/status'))[1]['guest_networks']
        assert [n['webirc'] for n in listed] == [True, True]
        on_a, ready_a = await guest(id_a, 'pairA', '10.11.0.1')
        on_b, ready_b = await guest(pair_b, 'pairB', '10.12.0.1')
        assert ready_a['type'] == ready_b['type'] == 'ready'
        assert lab_a.sessions[-1][0].split()[1] == secret_c and lab_b.sessions[-1][0].split()[1] == secret_d
        assert not any(secret_d in line for x in lab_a.sessions for line in x)
        assert not any(secret_c in line for x in lab_b.sessions for line in x)
        await on_a.close()
        await on_b.close()
        assert (await edit({'op': 'remove', 'id': pair_b, 'rev': await form_rev(pair_b)}))[0] == 200
        ok('two WEBIRC networks listed together: each server receives only its own password')

        assert (await edit({'op': 'add', 'name': 'Wrong cert', 'host': '127.0.0.1', 'port': relay.port,
                            'tls_name': 'other.lab.invalid', 'webirc_password': secret_a}))[0] == 200
        status, body, _ = await settings()
        wrong = next(n['id'] for n in body['guest_networks'] if n['name'] == 'Wrong cert')
        before = len(lab_b.sessions)
        bad, message = await guest(wrong, 'guestw', '10.5.0.77')
        assert message['type'] == 'error' and 'unavailable' in message['message'], message
        await bad.close()
        await asyncio.sleep(.2)
        assert all(not lines for lines in lab_b.sessions[before:]), 'an unverified server receives no IRC bytes'
        raw = bytes(relay.streams[-1])
        assert raw[:1] == b'\x16', 'the first byte on the wire is a TLS handshake record'
        for plain_text in (b'WEBIRC', b'NICK ', b'USER ', secret_a.encode()):
            assert plain_text not in raw, plain_text
        assert (await edit({'op': 'remove', 'id': wrong, 'rev': await form_rev(wrong)}))[0] == 200
        ok('a certificate that does not match the TLS name gets nothing, not even the WEBIRC line (checked on the raw wire)')

        assert (await edit({'op': 'add', 'name': 'IP cert', 'host': '127.0.0.1', 'port': lab_ip.port,
                            'tls_name': '127.0.0.1'}))[0] == 200
        status, body, _ = await settings()
        ip_net = next(n['id'] for n in body['guest_networks'] if n['name'] == 'IP cert')
        by_ip, ready = await guest(ip_net, 'guestip', '10.7.0.7')
        assert ready['type'] == 'ready', ready
        await by_ip.close()
        assert (await edit({'op': 'remove', 'id': ip_net, 'rev': await form_rev(ip_net)}))[0] == 200
        ok('a certificate issued for an IP address is verified against that IP when it is entered as the name')

        assert (await edit({'op': 'add', 'name': 'Rogue', 'host': rogue_ip, 'port': rogue_first.port,
                            'tls_name': LAB_NAME, 'webirc_password': secret_a}))[0] == 200
        status, body, _ = await settings()
        rogue = next(n['id'] for n in body['guest_networks'] if n['name'] == 'Rogue')
        bad, message = await guest(rogue, 'guestr', '10.7.1.7')
        assert message['type'] == 'error' and 'unavailable' in message['message'], message
        await bad.close()
        raw = b''.join(bytes(x) for x in rogue_first.streams)
        assert rogue_first.streams and raw[:1] == b'\x16' and not lab_rogue.sessions
        for plain_text in (b'WEBIRC', b'NICK ', secret_a.encode()):
            assert plain_text not in raw, plain_text
        assert (await edit({'op': 'remove', 'id': rogue, 'rev': await form_rev(rogue)}))[0] == 200
        ok('the right hostname from an untrusted issuer gets only a TLS handshake')

        if two_loopbacks:
            attempts = len(rogue_first.streams)
            assert (await edit({'op': 'add', 'name': 'Two addresses', 'host': 'localhost', 'port': lab_good.port,
                                'tls_name': LAB_NAME, 'webirc_password': secret_a}))[0] == 200
            status, body, _ = await settings()
            two = next(n['id'] for n in body['guest_networks'] if n['name'] == 'Two addresses')
            both, ready = await guest(two, 'guest2a', '10.7.2.7')
            assert ready['type'] == 'ready', ready
            assert len(rogue_first.streams) > attempts, 'the first address was tried and failed verification'
            assert lab_good.sessions[-1][0].split()[:2] == ['WEBIRC', secret_a], 'WEBIRC went to the verified address only'
            assert secret_a.encode() not in b''.join(bytes(x) for x in rogue_first.streams)
            assert not lab_rogue.sessions, 'the rejected address never completed TLS, so nothing reached it encrypted either'
            await both.close()
            assert (await edit({'op': 'remove', 'id': two, 'rev': await form_rev(two)}))[0] == 200
            ok('a hostname with several addresses moves on when one fails verification')
        else:
            print(f'skip a hostname with several addresses: localhost has only {order}')

        await ws_a.close()
        await stop_web()
        await boot()
        token = await login(admin)
        status, body, _ = await settings()
        assert [(n['id'], n['webirc_set'], n['usable']) for n in body['guest_networks']] == [(id_a, True, True)]
        assert (await offered()) is True
        ws_a, ready = await guest(id_a, 'guesta3', '10.6.0.46')
        assert ready['type'] == 'ready' and lab_a.sessions[-1][0].split()[1] == secret_c
        await ws_a.close()
        ok('the list and its WEBIRC password survive a restart')

        await stop_web()
        await boot({'CRYPTIRC_REAL_IP_HEADER': 'auto'})
        token = await login(admin)
        status, body, _ = await settings()
        assert body['guest_webirc_ready'] is False and body['guest_networks'][0]['usable'] is False
        assert body['guest_chat_available'] is False and body['guest_chat_active'] is False
        assert body['guest_chat_enabled'] is True, 'the panel shows the saved switch, not a silent off'
        assert (await call('/auth/status'))[1]['guest_networks'] == []
        status, body, _ = await edit({'op': 'add', 'name': 'Lab B', 'host': 'localhost', 'port': lab_b.port,
                                      'tls_name': LAB_NAME, 'webirc_password': 'x'})
        assert status == 409 and 'CRYPTIRC_REAL_IP_HEADER' in body['message'], body
        assert (await edit({'op': 'add', 'name': 'Lab B', 'host': 'localhost', 'port': lab_b.port,
                            'tls_name': LAB_NAME}))[0] == 200
        assert (await offered()) is True, 'the saved switch applies once a network can be offered'
        listed = (await call('/auth/status'))[1]['guest_networks']
        assert [n['name'] for n in listed] == ['Lab B'], listed
        await refused(ws_base + f'?network={id_a}&rev={listed[0]["rev"]}', 404)
        ok('without a named client-address header, WEBIRC networks are not offered and cannot be set up')

        await stop_web()
        await boot({'CRYPTIRC_GUEST_IRC_ADDR': f'127.0.0.1:{lab_a.port}', 'CRYPTIRC_GUEST_IRC_TLS_NAME': LAB_NAME})
        token = await login(admin)
        status, body, _ = await settings()
        assert body['guest_networks_locked'] is True
        assert [(n['id'], n['kind']) for n in body['guest_networks']] == [('operator', 'operator')]
        status, body, _ = await edit({'op': 'add', 'name': 'More', 'host': 'localhost', 'port': lab_b.port,
                                      'tls_name': LAB_NAME})
        assert status == 409, body
        assert (await call('/admin/settings', {'guest_chat_enabled': False}, token=token))[0] == 200
        assert json.loads(saved.read_text())['guest_irc_server'] == 'panel', \
            'switched off under a host override, a list 0.5.51 cannot serve is still marked for it'
        assert (await switch(True))[0] == 200
        status = (await call('/auth/status'))[1]
        assert status['guest_chat_enabled'] is True and [n['id'] for n in status['guest_networks']] == ['operator'], \
            'older pages can join the host server without WEBIRC'
        on_disk = json.loads(saved.read_text())
        assert on_disk['guest_chat_scope']['operator'] is True and on_disk['guest_irc_server'] == 'none'
        assert [n['id'] for n in on_disk['guest_networks']] == [id_a, next(n['id'] for n in on_disk['guest_networks'] if n['name'] == 'Lab B')]
        ok('host settings still override and lock the panel list; switching on there keeps the saved list')

        await stop_web()
        await boot()
        token = await login(admin)
        status, body, _ = await settings()
        assert body['guest_networks_locked'] is False and len(body['guest_networks']) == 2
        assert body['guest_chat_enabled'] is False, 'an "on" made for the host override does not switch the panel list on'
        assert body['guest_chat_on_for_host_only'] is True, 'the panel can say why the list starts off'
        assert (await offered()) is False
        assert (await switch(True))[0] == 200
        assert json.loads(saved.read_text())['guest_chat_scope']['operator'] is False
        assert (await settings())[1]['guest_chat_on_for_host_only'] is False
        assert (await offered()) is True
        ok('after the override is removed, the saved list returns switched off until an admin turns it on')

        # A 0.5.51 settings file names its network only in guest_irc_server.
        await stop_web()
        legacy = json.loads(saved.read_text())
        legacy.pop('guest_networks')
        legacy.pop('guest_chat_scope', None)
        legacy.update(guest_irc_server='twistednet', guest_chat_enabled=False)
        saved.write_text(json.dumps(legacy))
        await boot({'CRYPTIRC_GUEST_IRC_ADDR': f'127.0.0.1:{lab_a.port}', 'CRYPTIRC_GUEST_IRC_TLS_NAME': LAB_NAME})
        token = await login(admin)
        assert (await switch(True))[0] == 200
        on_disk = json.loads(saved.read_text())
        assert on_disk['guest_irc_server'] == 'none' and [n['id'] for n in on_disk['guest_networks']] == ['twistednet']
        await stop_web()
        await boot()
        token = await login(admin)
        status, body, _ = await settings()
        assert [(n['id'], n['kind']) for n in body['guest_networks']] == [('twistednet', 'twistednet')]
        assert body['guest_chat_enabled'] is False
        ok('an older settings file keeps its TwistedNET preset when Guest Chat is switched on under a host override')

        # Rollback and re-upgrade: this build saved "off"; 0.5.51 then switched on under a
        # host override (it writes guest_irc_server "none" and keeps the newer record).
        for on in (True, False):
            assert (await switch(on))[0] == 200
        await stop_web()
        rolled = json.loads(saved.read_text())
        assert rolled['guest_chat_scope']['operator'] is False
        rolled.update(guest_chat_enabled=True, guest_irc_server='none')
        saved.write_text(json.dumps(rolled))
        await boot()
        token = await login(admin)
        status, body, _ = await settings()
        assert body['guest_chat_enabled'] is False and (await offered()) is False
        ok('after a rollback that switched on under a host override, re-upgrading keeps the panel list off')

        # A custom-only list switched on here; after a rollback, 0.5.51 switches off and on
        # under a host override (writing "on" + "none" and keeping the newer record).
        status, body, _ = await edit({'op': 'add', 'name': 'Only custom', 'host': 'localhost', 'port': lab_b.port,
                                      'tls_name': LAB_NAME})
        assert status == 200, body
        assert (await edit({'op': 'remove', 'id': 'twistednet', 'rev': await form_rev('twistednet')}))[0] == 200
        assert (await switch(True))[0] == 200
        on_disk = json.loads(saved.read_text())
        assert on_disk['guest_irc_server'] == 'panel', 'a list 0.5.51 cannot serve is a value it never writes'
        await stop_web()
        rolled = json.loads(saved.read_text())
        rolled.update(guest_chat_enabled=False)
        rolled.update(guest_chat_enabled=True, guest_irc_server='none')
        saved.write_text(json.dumps(rolled))
        await boot()
        token = await login(admin)
        assert (await settings())[1]['guest_chat_enabled'] is False
        assert (await offered()) is False
        ok('a host-override off/on by 0.5.51 after a rollback never switches a custom-only list on')

        # ... and the panel says why it is off; the next saved change records "off".
        status, body, _ = await settings()
        assert body['guest_chat_reset_by_older_version'] is True
        only = next(n for n in body['guest_networks'] if n['name'] == 'Only custom')
        assert (await edit({'op': 'update', 'id': only['id'], 'rev': only['rev'], 'name': 'Only custom',
                            'host': 'localhost', 'port': lab_b.port, 'tls_name': LAB_NAME, 'webirc': 'keep'}))[0] == 200
        assert json.loads(saved.read_text())['guest_chat_enabled'] is False
        assert (await settings())[1]['guest_chat_reset_by_older_version'] is False
        await stop_web()
        await boot()
        token = await login(admin)
        assert (await settings())[1]['guest_chat_enabled'] is False, 'still off after a restart'

        # 0.5.51 after a rollback selects its own TwistedNET preset and switches on: the
        # newer custom list is not what it switched on, so it starts off.
        await stop_web()
        rolled = json.loads(saved.read_text())
        rolled.update(guest_irc_server='twistednet', guest_chat_enabled=True)
        saved.write_text(json.dumps(rolled))
        await boot()
        token = await login(admin)
        status, body, _ = await settings()
        assert body['guest_chat_enabled'] is False and body['guest_chat_reset_by_older_version'] is True
        assert (await offered()) is False
        assert (await switch(True))[0] == 200
        assert (await offered()) is True, 'switched on again by the admin, it applies'
        ok('after 0.5.51 changed the switch or server during a rollback, Guest Chat starts off and the panel says why')

        # A 0.5.51 file names its network only in guest_irc_server. The first save of any
        # setting keeps it as a list entry, so a later rollback edit of that value cannot erase it.
        await stop_web()
        old = json.loads(saved.read_text())
        for key in ('guest_networks', 'guest_chat_scope'):
            old.pop(key, None)
        old.update(guest_irc_server='twistednet', guest_chat_enabled=True)
        saved.write_text(json.dumps(old))
        await boot()
        token = await login(admin)
        assert [n['id'] for n in (await settings())[1]['guest_networks']] == ['twistednet']
        assert (await call('/admin/settings', {'registration_open': True}, token=token))[0] == 200
        on_disk = json.loads(saved.read_text())
        assert [n['id'] for n in on_disk.get('guest_networks', [])] == ['twistednet'], on_disk.get('guest_networks')
        await stop_web()
        # 0.5.51 after a rollback: choosing no server there also saves the switch off.
        on_disk.update(guest_irc_server='none', guest_chat_enabled=False)
        saved.write_text(json.dumps(on_disk))
        await boot()
        token = await login(admin)
        status, body, _ = await settings()
        assert [n['id'] for n in body['guest_networks']] == ['twistednet'], 'the migrated entry survives'
        assert body['guest_chat_enabled'] is False and body['guest_chat_reset_by_older_version'] is True
        ok('a 0.5.51 network is kept as a list entry by the first save of any setting')

        await stop_web()
        logs = web_log.read_bytes() + core_log.read_bytes()
        assert len(logs) > 1000, 'the server logs were captured'
        for credential in (secret_a, secret_b, secret_c, secret_d, '987654321'):
            assert credential.encode() not in logs, f'{credential[:4]}… appears in a server log'
            assert not any(credential in body for body in admin_bodies), f'{credential[:4]}… in an admin response'
        assert len(admin_bodies) > 50
        ok('no WEBIRC password or rejected request value appears in the server logs or any admin settings response')
    finally:
        lab_stall.close()
        lab_a.close()
        lab_b.close()
        lab_ip.close()
        relay.close()
        relay_a.close()
        lab_rogue.close()
        lab_good.close()
        rogue_first.close()
        for child in children:
            if child.returncode is None:
                child.terminate()
        await asyncio.gather(*(p.wait() for p in children))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='gn.') as tmp:
        asyncio.run(run(tmp))
