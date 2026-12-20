'use strict';
const test = require('node:test');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { normalizeServerUrl, loadConfig, saveConfig, notificationInput, unreadCount,
  appFrameOrigin, allowPermission, rateLimiter, downloadOrigin, downloadAllowed } = require('../policy');
const certpin = require('../certpin');

function profile(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cryptirc-desktop-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return path.join(dir, 'config.json');
}

test('HTTPS base paths and explicit HTTP loopback endpoints work; other plaintext stays blocked', () => {
  assert.equal(normalizeServerUrl('https://chat.example.test/cryptirc'), 'https://chat.example.test/cryptirc/');
  assert.equal(normalizeServerUrl('https://192.168.1.4:8443/chat'), 'https://192.168.1.4:8443/chat/');
  for (const host of ['localhost', '127.0.0.1', '[::1]']) {
    assert.equal(normalizeServerUrl(`http://${host}:8080/chat`), `http://${host}:8080/chat/`);
  }
  for (const host of ['chat.example.test', '192.168.1.4', 'chat.local', '127.1']) {
    assert.equal(normalizeServerUrl(`http://${host}:8080/chat`), null);
  }
  assert.equal(normalizeServerUrl(['https://chat.example.test/']), null);
  assert.equal(normalizeServerUrl('https://chat.example.test/%70aste/item'), null);
  assert.equal(normalizeServerUrl('https://chat.example.test/' + 'é'.repeat(700)), null);
  const base = 'https://chat.example.test/';
  const atLimit = base + 'a'.repeat(4096 - base.length);
  assert.equal(normalizeServerUrl(atLimit), null, 'the saved URL must also fit with its trailing slash');
});

test('non-regular files fail closed for both profile stores', { skip: process.platform === 'win32' }, (t) => {
  const file = profile(t);
  fs.symlinkSync('/dev/null', file);
  assert.equal(loadConfig(file).kind, 'damaged');
  assert.equal(certpin.loadStore(file).kind, 'damaged');
});
test('only absent settings select the default; blocked and damaged settings are preserved', (t) => {
  const file = profile(t);
  assert.deepEqual(loadConfig(file), { kind: 'valid', config: {} });
  for (const [raw, kind] of [['{"url":', 'damaged'], ['null', 'damaged'], ['{"server":"https://chat.example.test/"}', 'damaged'],
    ['{"bounds":null}', 'damaged'], ['{"url":null}', 'blocked'],
    ['{"url":"http://chat.example.test/"}', 'blocked']]) {
    fs.writeFileSync(file, raw);
    assert.equal(loadConfig(file).kind, kind);
    assert.equal(fs.readFileSync(file, 'utf8'), raw);
  }
  fs.writeFileSync(file, '{"isMaximized":false,"zoomLevel":0}');
  assert.deepEqual(loadConfig(file), { kind: 'valid', config: { isMaximized: false, zoomLevel: 0 } });
  assert.equal(saveConfig(file, { url: 'https://chat.example.test/cryptirc/' }), true);
  assert.deepEqual(loadConfig(file), { kind: 'valid', config: { url: 'https://chat.example.test/cryptirc/' } });
  if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
});

test('missing pins and legacy migration metadata never create a pin; remembered pins survive', (t) => {
  const file = profile(t);
  const key = '192.168.1.4:443';
  assert.equal(certpin.loadStore(file).pins[key], undefined);
  const existing = { sha256: 'fixture-fingerprint', spki: '' };
  fs.writeFileSync(file, JSON.stringify({ version: 1, autoPin: [{ key, armedAt: Date.now() }], pins: { 'localhost:443': existing } }));
  const store = certpin.loadStore(file);
  assert.equal(store.pins[key], undefined);
  assert.deepEqual(store.pins['localhost:443'], existing);
  assert.equal(Object.hasOwn(store, 'autoPin'), false);
});

test('pin-store recovery distinguishes absence from damaged or unsupported stored trust', (t) => {
  const file = profile(t);
  assert.equal(certpin.loadStore(file).kind, 'missing');
  for (const raw of ['{"pins":', '{"version":2,"pins":{}}', '{"version":1,"pins":[]}',
    '{"version":1,"pins":{"localhost:443":{}}}']) {
    fs.writeFileSync(file, raw);
    assert.equal(certpin.loadStore(file).kind, 'damaged');
    assert.equal(fs.readFileSync(file, 'utf8'), raw);
  }
  fs.writeFileSync(file, '{"version":1,"pins":{"localhost:443":{"sha256":"fixture"}}}');
  assert.equal(certpin.loadStore(file).kind, 'valid');
});

test('pin-store decoding rejects malformed UTF-8 without replacing bytes', (t) => {
  const file = profile(t);
  const prefix = Buffer.from('{"version":1,"pins":{"localhost:443":{"sha256":"fixture","subject":"');
  const raw = Buffer.concat([prefix, Buffer.from([0xff]), Buffer.from('"}}}')]);
  fs.writeFileSync(file, raw);
  assert.equal(certpin.loadStore(file).kind, 'damaged');
  assert.deepEqual(fs.readFileSync(file), raw);
  fs.writeFileSync(file, '{"version":1,"pins":{"localhost:443":{"sha256":"fixture","subject":"Café"}}}');
  assert.equal(certpin.loadStore(file).pins['localhost:443'].subject, 'Café');
});

const url = 'https://chat.example.test/cryptirc/';
const origin = new URL(url).origin;
const inApp = (candidate) => new URL(candidate).origin === origin;
const top = { url, origin, parent: null };
const wc = { mainFrame: top, isDestroyed: () => false };

test('remote bridge admits only the owned current top frame and app origin', () => {
  assert.equal(appFrameOrigin({ sender: wc, senderFrame: top }, wc, inApp), origin);
  assert.equal(appFrameOrigin({ sender: {}, senderFrame: top }, wc, inApp), null);
  assert.equal(appFrameOrigin({ sender: wc, senderFrame: { ...top, parent: top } }, wc, inApp), null);
  assert.equal(appFrameOrigin({ sender: wc, senderFrame: { ...top } }, wc, inApp), null);
  const other = { ...top, origin: 'https://other.example.test' };
  assert.equal(appFrameOrigin({ sender: wc, senderFrame: other }, { ...wc, mainFrame: other }, inApp), null);
});

test('permissions keep top-frame clipboard writes and fullscreen, denying missing context and reads', () => {
  const details = { isMainFrame: true, requestingUrl: url };
  assert.equal(allowPermission(wc, wc, 'clipboard-sanitized-write', details, inApp, origin), true);
  assert.equal(allowPermission(wc, wc, 'fullscreen', details, inApp), true);
  assert.equal(allowPermission(wc, wc, 'clipboard-read', details, inApp, origin), false);
  assert.equal(allowPermission(wc, wc, 'fullscreen', { ...details, isMainFrame: false }, inApp), false);
  assert.equal(allowPermission(wc, wc, 'fullscreen', details, inApp, 'https://other.example.test'), false);
  assert.equal(allowPermission(wc, wc, 'fullscreen', { isMainFrame: true }, inApp), false);
});

test('native notification text and locator are bounded without breaking click metadata', () => {
  const meta = { conn_id: 'network-1', target: '#chat', ts: 1700000000.25, from: 'nick', unrelated: 'ignored' };
  assert.deepEqual(notificationInput('DM from nick', 'hello', meta),
    { title: 'DM from nick', body: 'hello', meta: { conn_id: 'network-1', target: '#chat', ts: 1700000000.25, from: 'nick' } });
  assert.deepEqual(notificationInput('Settings test', undefined, undefined), { title: 'Settings test', body: '', meta: null });
  assert.equal(notificationInput({}, 'hello'), null);
  assert.equal(notificationInput('Title', 'x'.repeat(1000)).body.length, 512);
  assert.equal(unreadCount(42), 42);
  assert.equal(unreadCount(0), 0);
  assert.equal(unreadCount('42'), null);
  assert.equal(unreadCount(Infinity), null);
});


test('packaged apps refuse unsandboxed launches before opening the profile', () => {
  const main = fs.readFileSync(path.join(__dirname, '..', 'main.js'), 'utf8');
  const exits = [];
  const app = {
    isPackaged: true,
    commandLine: { hasSwitch: (name) => name === 'no-sandbox' },
    exit: (code) => exits.push(code),
    getPath: () => assert.fail('The app accessed the profile before refusing launch'),
  };
  for (const platform of ['linux', 'win32', 'darwin']) {
    for (const flag of [true, false]) {
      app.commandLine.hasSwitch = (name) => flag && name === 'no-sandbox';
      vm.runInNewContext(`(function(){${main}\n})()`, {
        require: (name) => { assert.equal(name, 'electron'); return { app }; },
        process: { platform, env: flag ? {} : { ELECTRON_DISABLE_SANDBOX: '1' } },
        console: { error: () => {} },
      });
    }
  }
  assert.deepEqual(exits, [1, 1, 1, 1, 1, 1]);
});

test('Linux AppImage desktop entry does not request sandbox bypass', () => {
  const manifest = require('../package.json');
  assert.deepEqual(manifest.build.appImage.executableArgs, []);
});

test('external-open limiter allows a single click, then spaces and caps page-driven opens', () => {
  let now = 1_000_000;
  const allow = rateLimiter({ minGapMs: 2000, burst: 3, windowMs: 60000 }, () => now);
  assert.equal(allow(), true);                      // a normal click opens once
  assert.equal(allow(), false);                     // an immediate second open (a loop) is refused
  for (let i = 0; i < 100; i++) assert.equal(allow(), false);
  now += 2000; assert.equal(allow(), true);
  now += 2000; assert.equal(allow(), true);
  now += 2000; assert.equal(allow(), false);        // 3 per minute
  now += 53999; assert.equal(allow(), false);
  now += 1; assert.equal(allow(), true);            // the first one left the window
  now -= 3_600_000; assert.equal(allow(), true);    // a clock step back does not lock it forever
  assert.equal(allow(), false);
});

test('downloads are allowed only when every hop is served by the app origin', () => {
  const app = new Set(['https://chat.example.test']);
  const isApp = (o) => app.has(o);
  assert.equal(downloadOrigin('https://chat.example.test/uploads/a.txt'), 'https://chat.example.test');
  assert.equal(downloadOrigin('blob:https://chat.example.test/5d1c-uuid'), 'https://chat.example.test');
  for (const raw of ['data:text/plain,hi', 'file:///etc/passwd', 'blob:null/x', 'http://chat.example.test/x', '', null, 7]) {
    assert.equal(downloadOrigin(raw), null);
  }
  assert.equal(downloadAllowed(['https://chat.example.test/uploads/a.txt'], isApp), true);
  assert.equal(downloadAllowed('blob:https://chat.example.test/x', isApp), true);
  assert.equal(downloadAllowed(['https://chat.example.test/dl', 'https://evil.example/a.exe'], isApp), false);
  assert.equal(downloadAllowed(['https://evil.example/a.exe'], isApp), false);
  assert.equal(downloadAllowed(['https://chat.example.test.evil.example/a'], isApp), false);
  assert.equal(downloadAllowed([], isApp), false);
  assert.equal(downloadAllowed(['data:application/octet-stream,AAAA'], isApp), false);
  assert.equal(downloadAllowed(['https://chat.example.test/x'], () => { throw new Error('boom'); }), false);
});
