#!/usr/bin/env python3
"""Offline browser regression: CHROMIUM=/usr/bin/chromium python scripts/test-mobile-composer.py."""
import json
import mimetypes
import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

STATIC = Path(__file__).resolve().parents[1] / 'static'
ORIGIN = 'http://127.0.0.1:8765'
JOIN = {'type': 'join_channel', 'conn_id': 'fixture', 'channel': '#new-room', 'key': None}
CONNECT = {'type': 'connect', 'id': 'fixture'}


def fixture_http(route):
    url = urlsplit(route.request.url)
    if f'{url.scheme}://{url.netloc}' != ORIGIN or not url.path.startswith('/cryptirc/'):
        return route.abort()
    name = url.path.removeprefix('/cryptirc/') or 'index.html'
    if name == 'auth/status':
        return route.fulfill(json={'registration': 'closed', 'captcha_enabled': False})
    if name == 'auth/login' and route.request.method == 'POST':
        return route.fulfill(json={'token': 'offline-fixture', 'username': 'fixture-user'})
    asset = STATIC / name
    if not asset.is_file():
        return route.fulfill(json={})
    data = asset.read_bytes()
    if name == 'app.js':
        data = b'\n'.join([(STATIC / f).read_bytes() for f in ('page-controls.js', 'reactions.js')] + [data])
    route.fulfill(body=data, content_type=mimetypes.guess_type(asset)[0] or 'application/octet-stream')


def exercise(browser, options, orientation):
    context = browser.new_context(**options, service_workers='block')
    try:
        context.route('**/*', fixture_http)
        sockets, frames = [], []

        def fixture_ws(socket):
            sockets.append(socket)
            socket.on_message(lambda data: frames.append(json.loads(data)))

        context.route_web_socket(ORIGIN.replace('http:', 'ws:') + '/cryptirc/ws', fixture_ws)
        page = context.new_page()
        errors = []
        page.on('pageerror', lambda err: errors.append(str(err)))
        page.goto(ORIGIN + '/cryptirc/')
        inp = page.locator('#msg-input')

        expect(page.locator('#login-btn')).to_be_visible()
        expect(inp).to_be_disabled()
        page.locator('#l-user').fill('fixture-user')
        page.locator('#l-pass').fill('offline-fixture-password')
        page.locator('#login-btn').tap()
        expect(page.locator('#app')).to_be_visible()
        page.wait_for_function('ws?.readyState === WebSocket.OPEN')
        assert len(sockets) == 1
        socket = sockets[0]
        if orientation == 'landscape':
            page.evaluate('localStorage.setItem("cryptirc_active", JSON.stringify({conn_id:"removed",target:"#old"}))')

        def event(kind, **fields):
            socket.send(json.dumps(dict(type=kind, **fields)))

        def snapshot(*nets, unlocked=True):
            event('state', networks=list(nets), vault_unlocked=unlocked)

        def actions():
            return [f for f in frames if f['type'] in ('send', 'join_channel', 'connect')]

        def submit(text, via='enter'):
            inp.fill(text)
            if via == 'button':
                page.locator('#send-btn').tap()
            elif via == 'beforeinput':
                assert inp.evaluate("el => !el.dispatchEvent(new InputEvent('beforeinput', {"
                                    "inputType: 'insertLineBreak', bubbles: true, cancelable: true}))")
            else:
                inp.press('Enter')

        net = {'config': {'id': 'fixture', 'label': 'Fixture', 'server': 'irc.example.test',
                          'port': 6697, 'nick': 'fixture-nick', 'auto_join': []},
               'connected': True, 'nick': 'fixture-nick', 'channels': [
                   {'name': '#snapshot-room', 'topic': '', 'names': ['fixture-nick']}]}
        expect(inp).to_be_disabled()  # Open socket is not authenticated.
        assert page.evaluate('handleInput("/join new-room")') == 'keep'
        event('auth_ok', username='fixture-user')
        page.wait_for_function('_wsReady()')
        expect(inp).to_be_disabled()  # Authentication alone is not a state snapshot.
        snapshot()
        page.wait_for_function('_composerHasNetworkState')
        expect(inp).to_be_disabled()  # No configured network.
        snapshot(net, unlocked=False)
        page.wait_for_function('_vaultNeedsUnlock && networks.length === 1')
        expect(inp).to_be_disabled()
        assert page.evaluate('handleInput("/join new-room")') == 'keep'
        other = {**net, 'config': {**net['config'], 'id': 'other'}}
        snapshot(net, other)
        page.wait_for_function('!_vaultNeedsUnlock && networks.length === 2')
        expect(inp).to_be_disabled()  # No guessing between online networks.
        assert page.evaluate('handleInput("/join new-room")') == 'keep'
        assert actions() == [], actions()

        snapshot({**net, 'connected': False})
        expect(inp).to_have_attribute('placeholder', 'Type /connect…')
        submit('/join new-room')
        expect(page.locator('#generic-toast')).to_contain_text('use /connect')
        assert actions() == [], actions()
        submit('/connect')
        expect(inp).to_have_value('')
        assert actions() == [CONNECT], actions()
        event('connected', conn_id='fixture', server='irc.example.test', nick='fixture-nick')
        expect(inp).to_have_attribute('placeholder', 'Type /join #channel…')

        socket.close()
        expect(inp).to_be_disabled()
        assert page.evaluate('handleInput("/join new-room")') == 'keep'
        page.wait_for_function('ws?.readyState === WebSocket.OPEN && !_wsReady()')
        assert len(sockets) == 2
        socket = sockets[1]
        event('auth_ok', username='fixture-user')
        page.wait_for_function('_wsReady()')
        expect(inp).to_be_disabled()  # Do not reuse the disconnected socket's snapshot.
        snapshot(net)
        expect(inp).to_be_enabled()
        assert page.evaluate('active === null && (loadLastActive()?.conn_id || "missing")') == (
            'removed' if orientation == 'landscape' else 'missing')
        inp.tap()
        expect(inp).to_be_focused()  # Chromium touch emulation, not a real Android IME.
        for text in ('ordinary text', '/msg some-nick blocked', '/raw PRIVMSG some-nick :blocked', '/join'):
            submit(text)
            expect(page.locator('#generic-toast')).to_contain_text('use /join')
            expect(inp).to_have_value(text)
            assert actions() == [CONNECT], actions()

        submit('/join #new-room', via='button' if orientation == 'landscape' else 'beforeinput')
        expect(inp).to_have_value('')
        assert actions() == [CONNECT, JOIN], actions()
        assert page.evaluate('active === null')  # Do not switch until IRC confirms.
        event('irc_join', conn_id='fixture', channel='#new-room', nick='fixture-nick', ts=1)
        expect(inp).to_have_attribute('placeholder', 'Message #new-room as fixture-nick…')
        assert page.evaluate('active.target') == '#new-room'
        assert actions() == [CONNECT, JOIN], actions()
        assert not errors, errors
        print(f'{orientation}: auth/vault/network/reconnect gates, /connect, tap/focus, one JOIN, self-JOIN activates chat')
    finally:
        context.close()


with sync_playwright() as playwright:
    browser = playwright.chromium.launch(executable_path=os.getenv('CHROMIUM', '/usr/bin/chromium'))
    try:
        options = dict(playwright.devices['Pixel 7'])
        exercise(browser, options, 'portrait')
        exercise(browser, {**options, 'viewport': {'width': 844, 'height': 390},
                           'screen': {'width': 844, 'height': 390}}, 'landscape')
    finally:
        browser.close()
