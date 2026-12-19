#!/usr/bin/env python3
"""Arch guest WEBIRC integration with a loopback wire fixture (and optional Unreal)."""
import asyncio
import ipaddress
import json
import os
from pathlib import Path
from contextlib import suppress
import secrets
import socket
import ssl
import subprocess
import tempfile
import urllib.request

from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus

WEB = os.environ['CRYPTIRC_BIN']
CORE = os.environ['CRYPTIRC_CORE_BIN']


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


async def wait(fn, label):
    for _ in range(180):
        if await fn():
            return
        await asyncio.sleep(.05)
    raise AssertionError(label)


async def run(tmp):
    root = Path(tmp)
    secret = secrets.token_urlsafe(24)
    password = root / 'webirc.pass'
    password.write_text(secret + '\n')
    password.chmod(0o600)
    cert, key = root/'lab.pem', root/'lab.key'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                    '-subj','/CN=webirclab.lab.invalid','-addext','subjectAltName=DNS:webirclab.lab.invalid',
                    '-keyout',str(key),'-out',str(cert)], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert,key)
    seen = asyncio.Queue()
    async def fixture(reader, writer):
        try:
            lines = []
            for _ in range(3):
                line = await reader.readline()
                if not line:
                    break
                lines.append(line.decode().strip())
                if line.startswith(b'USER '):
                    break
            seen.put_nowait(lines)
        finally:
            writer.close()
            with suppress(ConnectionError, ssl.SSLError):
                await writer.wait_closed()
    irc = await asyncio.start_server(fixture, '127.0.0.1', 0, ssl=context)
    lab_port = irc.sockets[0].getsockname()[1]
    children = []

    async def setup(name, mode, target_port=lab_port, secret_file=password,
                    tls_name: str | None = 'webirclab.lab.invalid', trusted=True):
        data = root / name
        data.mkdir()
        (data / 'admin_settings.json').write_text('{"guest_chat_enabled":true}')
        port = free_port()
        base = f'http://127.0.0.1:{port}/cryptirc'
        env = dict(os.environ, CRYPTIRC_DATA=str(data), CRYPTIRC_PORT=str(port),
                   CRYPTIRC_BASE_PATH='/cryptirc', CRYPTIRC_BASE_URL=base,
                   CRYPTIRC_HSTS='off', CRYPTIRC_GUEST_IRC_ADDR=f'127.0.0.1:{target_port}',
                   CRYPTIRC_REAL_IP_HEADER=mode, CRYPTIRC_GUEST_WEBIRC_PASSWORD_FILE=str(secret_file))
        env.pop('CRYPTIRC_GUEST_IRC_TLS_NAME', None)
        env['SSL_CERT_FILE'] = str(cert if trusted else root/'not-present-ca')
        if tls_name:
            env['CRYPTIRC_GUEST_IRC_TLS_NAME'] = tls_name
        for binary in (CORE, WEB):
            children.append(await asyncio.create_subprocess_exec(binary, env=env,
                            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL))
        def read_status():
            try:
                with urllib.request.urlopen(base + '/auth/status', timeout=1) as res:
                    return json.load(res)
            except OSError:
                return None
        async def health():
            return await asyncio.to_thread(read_status)
        await wait(health, 'web ready')
        status = await health()
        assert status is not None
        # A WEBIRC network is joined with the settings token the guest page showed. With
        # nothing listed, the host's network is still asked for by id (it must be refused).
        nets = status.get('guest_networks') or []
        query = f"?network={nets[0]['id']}&rev={nets[0]['rev']}" if nets else '?network=operator&rev=0.1'
        return ('ws'+base[4:]+'/guest/ws2'+query, status)
    def legacy_of(uri):
        # The endpoint pages before 0.5.52 use: never WEBIRC, never a network choice.
        return uri.split('/guest/ws2')[0] + '/guest/ws'

    async def guest(uri, headers, nick='webguest'):
        async with connect(uri, additional_headers=headers, proxy=None) as ws:
            await ws.send(json.dumps({'type':'connect','nick':nick,'channel':'#webirc-guest'}))
            return await asyncio.wait_for(seen.get(), 4)
    async def refused(uri, headers, codes=(403, 503)):
        try:
            async with connect(uri, additional_headers=headers, proxy=None):
                raise AssertionError('unsafe or ambiguous address admitted')
        except InvalidStatus as exc:
            assert exc.response.status_code in codes, exc.response.status_code
    def assert_wire(lines, ip):
        assert len(lines) == 3 and lines[0].startswith('WEBIRC '), 'WEBIRC must precede both registration commands'
        command, supplied, tag, host, address = lines[0].split()
        assert secrets.compare_digest(supplied, secret), 'fixture received wrong secret'
        assert command == 'WEBIRC' and tag == 'cgiirc'
        assert ipaddress.ip_address(host) == ipaddress.ip_address(address) == ipaddress.ip_address(ip)
        assert lines[1].startswith('NICK ') and lines[2].startswith('USER ')

    try:
        uri, status = await setup('proxy', 'x-forwarded-for')
        assert [n['webirc'] for n in status['guest_networks']] == [True], status
        # Older pages join through /guest/ws, which never sends WEBIRC: they offer nothing.
        assert not status['guest_chat_enabled'] and not status['guest_webirc_enabled']
        assert_wire(await guest(uri, {'X-Forwarded-For': '192.0.2.22, 2001:db8:1234:5678::dead:beef',
                                     'X-Real-IP': '198.51.100.9'}), '2001:db8:1234:5678::dead:beef')
        await refused(uri, {'X-Forwarded-For': '192.0.2.5, garbage'})
        await refused(uri, {})
        await refused(uri, {'X-Forwarded-For': '127.0.0.1'})
        await refused(uri, {'X-Forwarded-For': '::ffff:127.0.0.2'})
        await refused(legacy_of(uri), {'X-Forwarded-For': '192.0.2.22'}, codes=(409,))
        assert seen.empty(), 'rejected requests never dial IRC'
        print('ok explicit trusted XFF preserves the full IPv6 address, rejects malformed/missing addresses, sends WEBIRC first')
        uri, status = await setup('direct', 'off')
        assert status['guest_networks'] == []
        await refused(uri, {'X-Forwarded-For': '192.0.2.1', 'X-Real-IP': '192.0.2.1'})
        await refused(legacy_of(uri), {'X-Forwarded-For': '192.0.2.1', 'X-Real-IP': '192.0.2.1'})
        print('ok WEBIRC never vouches for loopback in off mode')
        uri, status = await setup('auto', 'auto')
        assert status['guest_networks'] == []
        await refused(uri, {'X-Forwarded-For':'192.0.2.10','X-Real-IP':'192.0.2.10'})
        await refused(legacy_of(uri), {'X-Forwarded-For':'192.0.2.10','X-Real-IP':'192.0.2.10'})
        print('ok implicit auto mode cannot supply a WEBIRC address through a trusted proxy')
        uri, status = await setup('plaintext','x-real-ip',tls_name=None)
        assert not status['guest_chat_enabled'] and status['guest_networks'] == []
        await refused(uri,{'X-Real-IP':'192.0.2.10'})
        await refused(legacy_of(uri),{'X-Real-IP':'192.0.2.10'})
        for label, name, trusted in [('wrong-name','other.lab.invalid',True),
                                      ('untrusted','webirclab.lab.invalid',False)]:
            uri, _ = await setup(label,'x-real-ip',tls_name=name,trusted=trusted)
            async with connect(uri,additional_headers={'X-Real-IP':'192.0.2.10'},proxy=None) as ws:
                await ws.send(json.dumps({'type':'connect','nick':'webguest','channel':'#webirc-guest'}))
                msg=json.loads(await asyncio.wait_for(ws.recv(),5))
                assert msg['type']=='error' and 'unavailable' in msg['message']
            assert seen.empty(), 'unverified TLS must not receive any IRC bytes'
        print('ok WEBIRC requires TLS with a trusted certificate and matching hostname')
        uri, status = await setup('bad-password', 'off', secret_file=root/'not-present')
        assert not status['guest_chat_enabled'] and not status['guest_webirc_enabled'] and status['guest_networks'] == []
        await refused(uri,{})
        await refused(legacy_of(uri),{})
        print('ok configured but unreadable WEBIRC secret fails closed')
        if install := os.getenv('GUEST_WEBIRC_TEST_UNREAL_ROOT'):
            install = Path(install)
            lab = root/'unreal'
            lab.mkdir()
            for item in ('tmp','cache','data','logs'):
                (lab/item).mkdir()
            key1, key2, key3 = [secrets.token_hex(48)+'Uppercase9' for _ in range(3)]
            operator = secrets.token_urlsafe(24)
            irc_port = free_port()
            tls_port = free_port()
            while tls_port == irc_port:
                tls_port = free_port()
            conf = lab/'ircd.conf'

            conf.write_text(f'''
include "modules.default.conf";
include "operclass.default.conf";
include "snomasks.default.conf";
loadmodule "cloak_sha256";
me {{ name "webirclab.lab.invalid"; info "Disposable WEBIRC test"; sid "7W1"; }}
admin {{ "Disposable WEBIRC test"; }}
class clients {{ pingfreq 90; maxclients 20; sendq 200k; recvq 8000; }}
allow {{ mask *; class clients; maxperip 10; }}
listen {{ ip 127.0.0.1; port {irc_port}; }}
listen {{ ip 127.0.0.1; port {tls_port}; options {{ tls; }} }}
proxy cryptirc_guest {{ type webirc; match {{ ip 127.0.0.1; }} password "{secret}"; }}
oper testoper {{ class clients; mask *@127.0.0.1; password "{operator}"; operclass netadmin; }}
files {{ pidfile "{lab}/ircd.pid"; tunefile "{lab}/ircd.tune"; }}
set {{
    network-name "GuestWebircLab"; help-channel "#help"; default-server "webirclab.lab.invalid";
    services-server "services.webirclab.lab.invalid"; kline-address "nobody@lab.invalid";
    tls {{ certificate "{cert}"; key "{key}"; }}
    modes-on-connect "+ix";
    cloak-keys {{ "{key1}"; "{key2}"; "{key3}"; }}
    plaintext-policy {{ user allow; oper allow; server deny; }}
    anti-flood {{ everyone {{ connect-flood 100:10; }} }}
    connthrottle {{ disabled-when {{ reputation-gathering 1s; start-delay 1s; }} }}
}}
''')
            conf.chmod(0o600)
            command = ['bwrap','--unshare-user','--uid',str(os.getuid()),'--gid',str(os.getgid()),
                       '--die-with-parent','--share-net','--ro-bind','/','/','--proc','/proc','--dev-bind','/dev','/dev',
                       '--bind',str(lab),str(lab)]
            for item in ('tmp','cache','data','logs'):
                command += ['--bind',str(lab/item),str(install/item)]
            unreal_log=lab/'unreal.log'
            with unreal_log.open('wb') as log:
                daemon = await asyncio.create_subprocess_exec(*command, str(install/'bin/unrealircd'),'-F','-f',str(conf),stdout=log,stderr=log)
            children.append(daemon)
            async def unreal_ready():
                if daemon.returncode is not None:
                    log = unreal_log.read_text().replace(secret,'[redacted]').replace(operator,'[redacted]')
                    raise AssertionError('Disposable Unreal did not start: '+log[-4000:])
                try:
                    r,w=await asyncio.open_connection('127.0.0.1',irc_port)
                    w.close()
                    await w.wait_closed()
                    return True
                except ConnectionRefusedError:
                    return False
            await wait(unreal_ready, 'disposable Unreal ready')
            uri, _ = await setup('real','x-real-ip',target_port=tls_port)
            reader, writer = await asyncio.open_connection('127.0.0.1',irc_port)
            def send(*lines):
                writer.write(('\r\n'.join(lines)+'\r\n').encode())
            async def seek(match):
                while True:
                    line = (await asyncio.wait_for(reader.readline(), 5)).decode(errors='replace').strip()
                    assert line, 'observer disconnected'
                    if line.startswith('PING '):
                        send('PONG '+line[5:])
                    if match(line):
                        return line
            try:
                send('NICK labwatch','USER witness 0 * :Disposable witness')
                await seek(lambda l: ' 001 labwatch ' in l)
                send(f'OPER testoper {operator}', 'JOIN #webirc-guest')
                await seek(lambda l: ' 381 labwatch ' in l)
                await seek(lambda l: ' 366 labwatch #webirc-guest ' in l)
                for nick, ip in [('relayv4','198.51.100.217'),('relayv6','2001:db8:1234:5678::fefe')]:
                    async with connect(uri,additional_headers={'X-Real-IP':ip},proxy=None) as ws:
                        await ws.send(json.dumps({'type':'connect','nick':nick,'channel':'#webirc-guest'}))
                        assert json.loads(await asyncio.wait_for(ws.recv(),5))['type']=='ready'
                        join = await seek(lambda l: l.startswith(':'+nick+'!') and ' JOIN ' in l)
                        assert ip not in join, 'fixture should cloak the guest in public channel traffic'
                        send('WHOIS '+nick)
                        report = await seek(lambda l: f' 378 labwatch {nick} ' in l)
                        found = []
                        for token in report.split():
                            try:
                                found.append(ipaddress.ip_address(token.strip('[](),')))
                            except ValueError:
                                pass
                        assert ipaddress.ip_address(ip) in found, f'fixture WHOIS did not show expected address: {report}'
                print('ok disposable Unreal records the exact visitor IPv4 and IPv6 in oper WHOIS and cloaks public JOIN')
            finally:
                writer.close()
                await writer.wait_closed()
    finally:
        irc.close()
        await irc.wait_closed()
        for child in children:
            if child.returncode is None:
                child.terminate()
        await asyncio.gather(*(p.wait() for p in children))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='gw.') as tmp:
        asyncio.run(run(tmp))
