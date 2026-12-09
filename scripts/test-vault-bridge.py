#!/usr/bin/env python3
"""Run three prebuilt CryptIRC web binaries sequentially on disposable storage.

Run in a loopback-only network namespace. Requires Python websockets (>=15).
Arguments: LEGACY_WEB BRIDGE_WEB ORIGINAL_TYPED_WEB [V1_DEFAULT_WEB]
BRIDGE_WEB runs with CRYPTIRC_VAULT_WRITE_FORMAT=preserve (a 0.5.31 - 0.5.46 build, or a later
one). V1_DEFAULT_WEB (optional) is a build whose default converts legacy records to v1 at unlock.
"""
import asyncio
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

from websockets.asyncio.client import connect

USER = 'vaultfixture'
FIELDS = {'notepad': ('content', 'notepad'), 'stats': ('data', 'stats_data'),
          'passwords': ('data', 'password_safe')}
PROVIDERS = ['openai', 'anthropic', 'google', 'mistral']
PASSWORD = secrets.token_urlsafe(24) + 'Aa1!'
PASSPHRASE = secrets.token_urlsafe(24)


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def http(base, path, body=None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(),
                                     headers={'Content-Type': 'application/json'})
    try:
        with opener.open(request, timeout=5) as response:
            return json.load(response)
    except urllib.error.HTTPError as err:
        raise AssertionError(f'{path}: HTTP {err.code}: {err.read().decode()}') from err


async def send(ws, kind, **fields):
    await ws.send(json.dumps(dict(type=kind, **fields)))


async def event(ws, kind, accept=lambda _: True):
    async with asyncio.timeout(10):
        while True:
            msg = json.loads(await ws.recv())
            if msg['type'] in ('error', 'auth_failed', 'vault_error'):
                raise AssertionError(msg)
            if msg['type'] == kind and accept(msg):
                return msg


def snapshot(data, conn_id):
    user = data / 'users' / USER
    paths = [user / f'{slot}.enc' for slot in ('preferences', *FIELDS, 'ai_keys')]
    paths += [data / 'certs' / conn_id / f for f in ('key.enc', 'cert.pem')]
    return {path.name: path.read_bytes() for path in paths}


def assert_format(snap, typed):
    for name, content in snap.items():
        if name.endswith('.enc'):
            assert (content.startswith(b'vault:v1:') if typed else not content.startswith(b'vault:')), (name, typed)


async def stage(binary, data, label, conn_id, previous=None, write=None, typed=False, mode=None, converts=False):
    listen = port()
    base = f'http://127.0.0.1:{listen}/cryptirc'
    env = {k: v for k, v in os.environ.items() if not k.startswith('CRYPTIRC_')}
    env.update(CRYPTIRC_DATA=str(data), CRYPTIRC_PORT=str(listen), CRYPTIRC_BASE_URL=base,
               CRYPTIRC_IPC_SOCK=str(data / 'no-core.sock'), CRYPTIRC_REGISTRATION='open')
    if mode is not None:
        env['CRYPTIRC_VAULT_WRITE_FORMAT'] = mode
    credentials = dict(username=USER, password=PASSWORD)
    old = snapshot(data, conn_id) if previous is not None else None
    with (data.parent / f'{label}.web.log').open('wb') as log:
        web = subprocess.Popen([binary], env=env, cwd=data.parent, stdout=log, stderr=log)
        try:
            for _ in range(100):
                assert web.poll() is None, f'{label} web exited (see log)'
                try:
                    await asyncio.to_thread(http, base, '/auth/status')
                    break
                except urllib.error.URLError:
                    await asyncio.sleep(.05)
            else:
                raise AssertionError(f'{label} not ready')
            if conn_id is None:
                await asyncio.to_thread(http, base, '/auth/register', credentials)
            auth = await asyncio.to_thread(http, base, '/auth/login', credentials)
            async with connect('ws' + base[4:] + '/ws', proxy=None) as ws:
                await event(ws, 'auth_required')
                await send(ws, 'auth', token=auth['token'])
                await event(ws, 'auth_ok')
                await send(ws, 'unlock_vault', passphrase=PASSPHRASE)
                await event(ws, 'vault_unlocked')
                if conn_id is None:
                    await send(ws, 'add_network', network=dict(id='', label='disposable', server='127.0.0.1', port=1,
                               tls=False, tls_accept_invalid_certs=False, nick=USER, realname=USER, username=USER,
                               password=None, sasl_plain=None, sasl_external=False, client_cert_id=None,
                               auto_join=[], auto_reconnect=False))
                    async with asyncio.timeout(10):
                        while not (networks := list((data / 'networks' / USER).glob('*.json'))):
                            await asyncio.sleep(.025)
                    (network,) = networks
                    conn_id = network.stem
                if previous is not None:
                    assert old is not None
                    await send(ws, 'load_preferences')
                    prefs = json.loads((await event(ws, 'preferences'))['prefs'])
                    assert prefs['bridgeFixture'] == previous
                    for slot, (field, response) in FIELDS.items():
                        await send(ws, 'load_' + slot)
                        assert (await event(ws, response))[field] == f'{previous}-{slot}'
                    await send(ws, 'load_bot_config')
                    assert sorted((await event(ws, 'ai_keys_set'))['providers']) == sorted(PROVIDERS[:previous + 1])
                    await send(ws, 'get_cert_info', conn_id=conn_id)
                    assert (await event(ws, 'cert_info'))['cert_pem'].encode() == old['cert.pem']
                    now = snapshot(data, conn_id)
                    if converts:
                        # The v1 default re-seals legacy records once, at the unlock.
                        assert_format(now, True)
                        assert now['cert.pem'] == old['cert.pem'], f'{label} changed the certificate'
                        print(f'{label}: loaded all five user stores and cert metadata; records converted to v1 at unlock', flush=True)
                    else:
                        assert now == old, f'{label} changed storage on read'
                        print(f'{label}: loaded all five user stores and cert metadata; six ciphertexts and PEM unchanged', flush=True)
                if write is not None:
                    await send(ws, 'save_preferences', prefs=json.dumps({'bridgeFixture': write}))
                    await event(ws, 'preferences', lambda m: json.loads(m['prefs']).get('bridgeFixture') == write)
                    for slot, (field, response) in FIELDS.items():
                        value = f'{write}-{slot}'
                        await send(ws, 'save_' + slot, **{field: value})
                        await send(ws, 'load_' + slot)
                        assert (await event(ws, response))[field] == value
                    await send(ws, 'save_ai_key', provider=PROVIDERS[write], key=secrets.token_urlsafe(24))
                    await event(ws, 'ai_keys_set', lambda m: sorted(m['providers']) == sorted(PROVIDERS[:write + 1]))
                    await send(ws, 'generate_cert', conn_id=conn_id)
                    cert = await event(ws, 'cert_info')
                    current = snapshot(data, conn_id)
                    assert_format(current, typed)
                    assert current['cert.pem'] == cert['cert_pem'].encode()
                    if old is not None:
                        assert all(current[k] != old[k] for k in current)
                    print(f'{label}: saved all six records as {"typed v1" if typed else "legacy"}', flush=True)
        finally:
            if web.poll() is None:
                web.terminate()
                try:
                    web.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    web.kill()
                    web.wait()
    return conn_id


async def main():
    legacy, bridge, typed, *current = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix='vault-bridge-') as tmp:
        data = Path(tmp) / 'disposable-data'
        refused = subprocess.run([bridge], env=dict(os.environ, CRYPTIRC_DATA=str(data),
                                 CRYPTIRC_VAULT_WRITE_FORMAT='typo'), cwd=tmp,
                                 capture_output=True, text=True, timeout=10)
        assert refused.returncode != 0 and 'CRYPTIRC_VAULT_WRITE_FORMAT' in refused.stderr
        assert not data.exists()
        print('invalid mode: rejected before touching storage', flush=True)
        data.mkdir(mode=0o700)
        (data / 'admin_settings.json').write_text('{"captcha_enabled": false}')
        try:
            cid = await stage(legacy, data, 'legacy', None, write=0)
            await stage(bridge, data, 'bridge-preserve', cid, previous=0, write=1, mode='preserve')
            await stage(legacy, data, 'legacy-rollback', cid, previous=1)
            await stage(typed, data, 'typed', cid, previous=1, write=2, typed=True)
            await stage(bridge, data, 'bridge-rollback', cid, previous=2, write=3, typed=True, mode='preserve')
            await stage(typed, data, 'typed-return', cid, previous=3)
            # Start the explicit v1 stage from an entirely legacy fixture too.
            opt_in = Path(tmp) / 'opt-in-data'
            opt_in.mkdir(mode=0o700)
            (opt_in / 'admin_settings.json').write_text('{"captcha_enabled": false}')
            other = await stage(legacy, opt_in, 'legacy-for-opt-in', None, write=0)
            await stage(bridge, opt_in, 'bridge-v1-opt-in', other, previous=0, write=1, typed=True, mode='v1')
            await stage(typed, opt_in, 'typed-reads-opt-in', other, previous=1)
            if current:
                # The v1 default: legacy records converted at the first unlock; the bridge (the
                # rollback floor) reads and keeps them v1; the current build reads them again.
                (current,) = current
                fresh = Path(tmp) / 'v1-default-data'
                fresh.mkdir(mode=0o700)
                (fresh / 'admin_settings.json').write_text('{"captcha_enabled": false}')
                third = await stage(legacy, fresh, 'legacy-for-v1-default', None, write=0)
                await stage(current, fresh, 'v1-default', third, previous=0, write=1, typed=True, converts=True)
                await stage(bridge, fresh, 'bridge-reads-v1-default', third, previous=1, write=2, typed=True, mode='preserve')
                await stage(current, fresh, 'v1-default-return', third, previous=2)
        except BaseException:
            for log in sorted(data.parent.glob('*.web.log')):
                print(f'{log.name}:\n{log.read_text()}', file=sys.stderr)
            raise


if __name__ == '__main__':
    asyncio.run(main())
