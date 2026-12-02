'use strict';
const test = require('node:test');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { normalizeServerUrl, loadConfig, saveConfig, notificationInput, unreadCount,
  appFrameOrigin, allowPermission } = require('../policy');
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


test('packaged Linux refuses an unsandboxed launch before opening the profile', () => {
  const main = fs.readFileSync(path.join(__dirname, '..', 'main.js'), 'utf8');
  const exits = [];
  const app = {
    isPackaged: true,
    commandLine: { hasSwitch: (name) => name === 'no-sandbox' },
    exit: (code) => exits.push(code),
    getPath: () => assert.fail('The app accessed the profile before refusing launch'),
  };
  vm.runInNewContext(`(function(){${main}\n})()`, {
    require: (name) => { assert.equal(name, 'electron'); return { app }; },
    process: { platform: 'linux' },
    console: { error: () => {} },
  });
  assert.deepEqual(exits, [1]);
});

test('Linux AppImage desktop entry does not request sandbox bypass', () => {
  const manifest = require('../package.json');
  assert.deepEqual(manifest.build.appImage.executableArgs, []);
});
