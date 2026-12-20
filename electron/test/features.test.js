'use strict';
// Desktop 1.0 features: preferences, proxy validation, Do Not Disturb, recent
// servers, spell-check language choice, signed update feed, autostart entry.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const { Readable } = require('node:stream');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const policy = require('../policy');
const update = require('../update');
const autostart = require('../autostart');

function tmpdir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cryptirc-desktop-features-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function configWith(t, value) {
  const file = path.join(tmpdir(t), 'config.json');
  fs.writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value));
  return policy.loadConfig(file);
}

test('preferences load with defaults; unusable values fall back without losing the server', (t) => {
  const s = configWith(t, { url: 'https://chat.example/cryptirc/', closeToTray: false, globalShortcut: 'yes',
    dndUntil: -1, recentServers: ['https://a.example', 'http://evil.example/', 'https://a.example/', 7, 'https://b.example/x'],
    spellLanguages: ['de-DE', 'en-US'], skippedVersion: '1.0.1', updateCheck: true });
  assert.equal(s.kind, 'valid');
  assert.equal(s.config.closeToTray, false);
  assert.equal(Object.hasOwn(s.config, 'globalShortcut'), false);
  assert.equal(policy.pref(s.config, 'globalShortcut'), false, 'the global shortcut is opt-in (AltGr+C on Windows)');
  assert.deepEqual(s.config.recentServers, ['https://a.example/', 'https://b.example/x/']);
  assert.deepEqual(s.config.spellLanguages, ['de-DE', 'en-US']);
  assert.equal(s.config.dndUntil, -1);
  assert.equal(policy.pref({}, 'closeToTray'), true, 'close to tray is on by default');
  assert.equal(policy.pref({}, 'hideFromCapture'), false);
  assert.equal(policy.pref({ spellLanguages: ['x'] }, 'spellLanguages'), undefined);
  // A preferences-only profile (default server) is still a valid profile...
  assert.equal(configWith(t, { closeToTray: true, dndUntil: 0 }).kind, 'valid');
  // ...but unknown keys still mark it damaged, as before.
  assert.equal(configWith(t, { closeToTray: true, surprise: 1 }).kind, 'damaged');
});

test('a proxy setting is strictly validated, and an unreadable one fails closed', (t) => {
  const ok = (v) => policy.normalizeProxy(v);
  assert.deepEqual(ok({ mode: 'socks5', host: '127.0.0.1', port: 9050 }), { mode: 'socks5', host: '127.0.0.1', port: 9050 });
  assert.deepEqual(ok({ mode: 'socks5', host: ' Proxy.Example.ORG ', port: 1080 }), { mode: 'socks5', host: 'proxy.example.org', port: 1080 });
  assert.deepEqual(ok({ mode: 'socks5', host: '[::1]', port: 9050 }), { mode: 'socks5', host: '[::1]', port: 9050 });
  assert.deepEqual(ok({ mode: 'socks5', host: '127.1', port: 9050 }), { mode: 'socks5', host: '127.0.0.1', port: 9050 });
  assert.deepEqual(ok({ mode: 'direct' }), { mode: 'direct' });
  for (const bad of [
    { mode: 'socks5', host: '127.0.0.1', port: 0 }, { mode: 'socks5', host: '127.0.0.1', port: 70000 },
    { mode: 'socks5', host: '127.0.0.1', port: '9050' }, { mode: 'socks5', host: '', port: 9050 },
    { mode: 'socks5', host: 'a;socks5://evil:1', port: 9050 }, { mode: 'socks5', host: 'user@host', port: 9050 },
    { mode: 'socks5', host: 'a b', port: 1 }, { mode: 'socks5', host: '[nope]', port: 1 }, { mode: 'socks5', host: 'h,evil', port: 1 },
    { mode: 'http', host: 'h', port: 1 }, { mode: 'direct', host: '127.0.0.1', port: 9050 },
    { mode: 'socks5', host: '999.0.0.1', port: 9050 }, { mode: 'socks5', host: 'proxy.0', port: 9050 },
    null, 'socks5://127.0.0.1:9050', [],
  ]) assert.equal(ok(bad), null, JSON.stringify(bad));
  assert.deepEqual(policy.proxyConfig({ mode: 'socks5', host: '127.0.0.1', port: 9050 }),
    { mode: 'fixed_servers', proxyRules: 'socks5://127.0.0.1:9050', proxyBypassRules: '<-loopback>' });
  assert.deepEqual(policy.proxyConfig(null), { mode: 'system' });
  assert.equal(policy.proxyKey({ mode: 'socks5', host: '[0:0:0:0:0:0:0:1]', port: 9050 }), '[::1]:9050');
  // Tor chosen but the setting got mangled: never fall back to a direct connection.
  assert.equal(configWith(t, { url: 'https://chat.example/', proxy: { mode: 'socks5', host: '127.0.0.1', port: 'x' } }).kind, 'damaged');
  assert.equal(configWith(t, { proxy: { mode: 'socks5', host: '127.0.0.1', port: 9050 } }).kind, 'valid');
  assert.equal(Object.hasOwn(configWith(t, { url: 'https://c.example/', proxy: { mode: 'direct' } }).config, 'proxy'), false);
});

test('settings with invalid UTF-8 fail closed', (t) => {
  const file = path.join(tmpdir(t), 'config.json');
  fs.writeFileSync(file, Buffer.concat([Buffer.from('{"url":"https://example.test/'), Buffer.from([0xff]), Buffer.from('"}')]));
  assert.equal(policy.loadConfig(file).kind, 'damaged');
});

test('Do Not Disturb times and the recent-server list', () => {
  const now = Date.UTC(2026, 0, 1, 12);
  assert.equal(policy.dndActive(-1, now), true);
  assert.equal(policy.dndActive(0, now), false);
  assert.equal(policy.dndActive(now + 1, now), true);
  assert.equal(policy.dndActive(now, now), false);
  assert.equal(policy.dndActive(undefined, now), false);
  const morning = new Date(policy.nextMorning(now));
  assert.equal(morning.getHours(), 8);
  assert.ok(morning.getTime() > now && morning.getTime() - now <= 24 * 3600e3);
  const early = new Date(now); early.setHours(7, 0, 0, 0);
  assert.equal(policy.nextMorning(early.getTime()) - early.getTime(), 3600e3, 'before 8:00 means this morning');
  let list = [];
  for (let i = 0; i < 12; i++) list = policy.addRecent(list, `https://s${i}.example/`);
  assert.equal(list.length, policy.MAX_RECENT);
  assert.equal(list[0], 'https://s11.example/');
  list = policy.addRecent(list, 'https://s5.example');
  assert.equal(list[0], 'https://s5.example/');
  assert.equal(new Set(list).size, list.length);
  assert.deepEqual(policy.addRecent(list, 'http://plain.example/'), list, 'blocked URLs are never remembered');
});

test('spell-check languages follow the system unless chosen', () => {
  const avail = ['de-DE', 'en-GB', 'en-US', 'fr', 'pt-BR'];
  assert.deepEqual(policy.spellLanguagesFor(undefined, ['fr-CA', 'de'], avail), ['fr', 'de-DE']);
  assert.deepEqual(policy.spellLanguagesFor(undefined, ['en-GB'], avail), ['en-GB']);
  assert.deepEqual(policy.spellLanguagesFor(undefined, ['ja-JP'], avail), ['en-US']);
  assert.deepEqual(policy.spellLanguagesFor(['pt-BR', 'xx-XX'], ['en-US'], avail), ['pt-BR']);
  assert.deepEqual(policy.spellLanguagesFor([], ['en-US'], avail), [], 'an empty choice means off');
});

function feedFixture() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ type: 'spki', format: 'pem' });
  const sign = (manifest) => {
    const payload = Buffer.from(typeof manifest === 'string' ? manifest : JSON.stringify(manifest));
    return JSON.stringify({ payload: payload.toString('base64'), sig: crypto.sign(null, payload, privateKey).toString('base64') });
  };
  const manifest = (over = {}) => ({ product: 'cryptirc-desktop', version: '1.0.1', notes: 'Fixes.\u202eevil', page: 'https://cryptirc.com/#download',
    files: { 'linux-x64': { url: 'https://example.com/CryptIRC-Desktop-1.0.1.AppImage', sha256: 'a'.repeat(64), size: 1000 } }, ...over });
  return { pub, sign, manifest };
}

test('only a correctly signed feed offering a newer version for this platform is an update', () => {
  const { pub, sign, manifest } = feedFixture();
  const opts = { currentVersion: '1.0.0', platform: 'linux-x64', publicKey: pub };
  const good = update.checkFeed(sign(manifest()), opts);
  assert.equal(good.kind, 'update');
  assert.equal(good.version, '1.0.1');
  assert.deepEqual(good.file, { url: 'https://example.com/CryptIRC-Desktop-1.0.1.AppImage', sha256: 'a'.repeat(64), size: 1000 });
  assert.equal(good.notes, 'Fixes. evil', 'bidi controls are stripped from notes');
  // Rollback / replay of an old manifest is not an update.
  assert.equal(update.checkFeed(sign(manifest({ version: '1.0.0' })), opts).kind, 'current');
  assert.equal(update.checkFeed(sign(manifest({ version: '0.9.9' })), opts).kind, 'current');
  // Newer, but not built for this platform.
  const other = update.checkFeed(sign(manifest()), { ...opts, platform: 'win-x64' });
  assert.equal(other.kind, 'current');
  assert.equal(other.unavailable, true);
  // The release key, not just any key.
  const stranger = feedFixture();
  assert.deepEqual(update.checkFeed(stranger.sign(manifest()), opts), { kind: 'invalid', reason: 'signature' });
  // Tampering with the signed bytes.
  const doc = JSON.parse(sign(manifest()));
  const tampered = Buffer.from(doc.payload, 'base64').toString().replace('1.0.1', '9.9.9');
  assert.equal(update.checkFeed(JSON.stringify({ payload: Buffer.from(tampered).toString('base64'), sig: doc.sig }), opts).kind, 'invalid');
  assert.equal(update.checkFeed(JSON.stringify({ payload: doc.payload + '!', sig: doc.sig }), opts).reason, 'encoding');
  assert.equal(update.checkFeed(JSON.stringify({ payload: doc.payload, sig: doc.sig.slice(4) }), opts).kind, 'invalid');
  // Signed, but not for this product, malformed version, or a bad file entry.
  assert.equal(update.checkFeed(sign(manifest({ product: 'other' })), opts).reason, 'product');
  assert.equal(update.checkFeed(sign(manifest({ version: '1.0.1-beta' })), opts).reason, 'version');
  assert.equal(update.checkFeed(sign(manifest({ version: '1.0.1\n' })), opts).reason, 'version');
  for (const f of [{ url: 'http://example.com/x', sha256: 'a'.repeat(64), size: 1 }, { url: 'https://example.com/x', sha256: 'A'.repeat(64), size: 1 },
    { url: 'https://example.com/x', sha256: 'a'.repeat(64) + '\n', size: 1 },
    { url: 'https://example.com/\tx', sha256: 'a'.repeat(64), size: 1 },
    { url: 'https://example.com/x', sha256: 'a'.repeat(64), size: 0 }, { url: 'https://u:p@example.com/x', sha256: 'a'.repeat(64), size: 1 },
    { url: 'https://example.com/x', sha256: 'a'.repeat(64), size: update.MAX_FILE_BYTES + 1 }]) {
    assert.equal(update.checkFeed(sign(manifest({ files: { 'linux-x64': f } })), opts).reason, 'file', JSON.stringify(f));
  }
  assert.equal(update.checkFeed('x'.repeat(update.MAX_FEED_BYTES + 1), opts).reason, 'size');
  assert.equal(update.checkFeed('é'.repeat(update.MAX_FEED_BYTES), opts).reason, 'size');
  assert.equal(update.checkFeed('<html>', opts).kind, 'invalid');
  assert.equal(update.checkFeed(sign(manifest()), { ...opts, publicKey: 'not a key' }).reason, 'key');
  // The built-in release key parses and is Ed25519.
  assert.equal(crypto.createPublicKey(update.RELEASE_PUBLIC_KEY).asymmetricKeyType, 'ed25519');
});

test('update requests are credential-free, allow HTTPS redirects and enforce the byte limit', async () => {
  const redirects = [];
  const body = [];
  function requestTo(destination) {
    return (opts) => {
      assert.equal(opts.redirect, 'manual');
      assert.equal(opts.credentials, 'omit');
      assert.equal(opts.bypassCustomProtocolHandlers, true);
      const req = new EventEmitter();
      req.abort = () => {};
      req.followRedirect = () => {
        redirects.push(destination);
        const res = Readable.from([Buffer.from('ab'), Buffer.from('cd')]);
        res.statusCode = 200;
        req.emit('response', res);
      };
      req.end = () => req.emit('redirect', 302, 'GET', destination);
      return req;
    };
  }
  const url = 'https://feed.example.test/desktop.json';
  const cdn = 'https://cdn.example.test/desktop.json';
  const collect = (chunk) => body.push(chunk);
  assert.equal(await update.fetchCapped(requestTo(cdn), url, 4, collect), 4);
  assert.equal(Buffer.concat(body).toString(), 'abcd');
  await assert.rejects(update.fetchCapped(requestTo(cdn), url, 3, () => {}), /larger than expected/);
  await assert.rejects(update.fetchCapped(requestTo('http://cdn.example.test/desktop.json'), url, 4, collect), /unsafe redirect/);
  assert.deepEqual(redirects, [cdn, cdn]);
});

test('an update request error after headers closes the body immediately', async () => {
  const req = new EventEmitter();
  const res = new Readable({ read() {} });
  res.statusCode = 200;
  req.end = () => {
    req.emit('response', res);
    setImmediate(() => req.emit('error', new Error('connection lost')));
  };
  req.abort = () => req.emit('abort');
  await assert.rejects(update.fetchCapped(() => req, 'https://feed.example.test/', 4, () => {}), /connection lost/);
  assert.equal(res.destroyed, true);
});

test('versions compare numerically and platforms map to feed keys', () => {
  assert.equal(update.compareVersions('1.0.10', '1.0.9'), 1);
  assert.equal(update.compareVersions('1.0.0', '1.0.0'), 0);
  assert.equal(update.compareVersions('0.5.55', '1.0.0'), -1);
  assert.ok(Number.isNaN(update.compareVersions('1.0', '1.0.0')));
  assert.equal(update.platformKey('linux', 'x64'), 'linux-x64');
  assert.equal(update.platformKey('darwin', 'arm64'), 'mac-arm64');
  assert.equal(update.platformKey('win32', 'ia32'), null);
});

test('the Linux autostart entry quotes its path and only removes its own file', { skip: process.platform === 'win32' }, (t) => {
  const env = { XDG_CONFIG_HOME: tmpdir(t) };
  assert.equal(autostart.execQuote('/opt/Cr ypt "x" $HOME `id` \\z'), '"/opt/Cr ypt \\\\"x\\\\" \\\\$HOME \\\\`id\\\\` \\\\\\\\z"');
  assert.equal(autostart.execQuote('relative/path'), null);
  assert.equal(autostart.execQuote('/a/%U'), null);
  assert.equal(autostart.execQuote('/a/b\nExec=evil'), null);
  const exe = '/home/u/Applications/CryptIRC Desktop.AppImage';
  assert.equal(autostart.isEnabled(exe, env), false);
  assert.equal(autostart.enable(exe, env), true);
  assert.equal(autostart.isEnabled(exe, env), true);
  assert.equal(autostart.isEnabled('/other/path', env), false);
  const text = fs.readFileSync(autostart.autostartFile(env), 'utf8');
  assert.match(text, /^Exec="\/home\/u\/Applications\/CryptIRC Desktop\.AppImage" --hidden$/m);
  assert.equal(autostart.disable(env), true);
  assert.equal(fs.existsSync(autostart.autostartFile(env)), false);
  const foreign = `[Desktop Entry]\nComment=${autostart.MARKER}\nExec=/usr/bin/somebody-else\n`;
  fs.writeFileSync(autostart.autostartFile(env), foreign);
  assert.equal(autostart.disable(env), false);
  assert.equal(autostart.enable(exe, env), false);
  assert.equal(fs.readFileSync(autostart.autostartFile(env), 'utf8'), foreign, 'a hand-made entry is left alone');
  const foreignGroup = `${foreign}[Desktop Action Other]\n${autostart.MARKER}\n`;
  fs.writeFileSync(autostart.autostartFile(env), foreignGroup);
  assert.equal(autostart.disable(env), false);
  assert.equal(autostart.enable(exe, env), false);
  assert.equal(fs.readFileSync(autostart.autostartFile(env), 'utf8'), foreignGroup);
  const linkTarget = path.join(env.XDG_CONFIG_HOME, 'other.desktop');
  fs.renameSync(autostart.autostartFile(env), linkTarget);
  fs.symlinkSync(linkTarget, autostart.autostartFile(env));
  assert.equal(autostart.disable(env), false);
  assert.equal(autostart.enable(exe, env), false);
  assert.equal(fs.readFileSync(linkTarget, 'utf8'), foreignGroup);
});

test('a SOCKS5 proxy locks down local DNS: every name fails except the proxy and loopback', () => {
  assert.equal(policy.hostResolverRules(null), null);
  assert.equal(policy.hostResolverRules({ mode: 'direct' }), null);
  assert.equal(policy.hostResolverRules({ mode: 'socks5', host: '127.0.0.1', port: 'x' }), null, 'unreadable: no rules (and nothing loads)');
  assert.equal(policy.hostResolverRules({ mode: 'socks5', host: '127.0.0.1', port: 9050 }),
    'MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1, EXCLUDE ::1, EXCLUDE [::1]');
  assert.equal(policy.hostResolverRules({ mode: 'socks5', host: 'Tor.Example.LAN', port: 9050 }),
    'MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1, EXCLUDE ::1, EXCLUDE [::1], EXCLUDE tor.example.lan');
  assert.match(policy.hostResolverRules({ mode: 'socks5', host: '[fd00::5]', port: 1080 }), /EXCLUDE \[fd00::5\], EXCLUDE fd00::5$/);
  // A host that could add a rule of its own never gets this far.
  assert.equal(policy.hostResolverRules({ mode: 'socks5', host: 'a, MAP * evil', port: 1 }), null);
  assert.equal(policy.proxyKey({ mode: 'socks5', host: '127.0.0.1', port: 9050 }), '127.0.0.1:9050');
  assert.equal(policy.proxyKey({ mode: 'direct' }), '');
  assert.equal(policy.proxyKey(undefined), '');
});

test('a blocked server address keeps the proxy and preferences for its replacement', (t) => {
  const s = configWith(t, { url: 'http://chat.example.test/cryptirc/', proxy: { mode: 'socks5', host: '127.0.0.1', port: 9050 },
    closeToTray: false, recentServers: ['https://a.example/'] });
  assert.equal(s.kind, 'blocked');
  assert.equal(s.previousUrl, 'http://chat.example.test/cryptirc/');
  assert.deepEqual(s.config, { proxy: { mode: 'socks5', host: '127.0.0.1', port: 9050 }, closeToTray: false, recentServers: ['https://a.example/'] });
  // An unreadable proxy next to a blocked address still fails closed.
  assert.equal(configWith(t, { url: 'http://chat.example.test/', proxy: { mode: 'socks5' } }).kind, 'damaged');
  assert.deepEqual(configWith(t, { url: null }), { kind: 'blocked', config: {}, previousUrl: '' });
});

test("Chromium's own spell-check dictionary names are kept as chosen", (t) => {
  for (const langs of [['es-419'], ['en-GB-oxendict', 'de-DE'], ['fr', 'pt-BR', 'sh']]) {
    assert.deepEqual(configWith(t, { url: 'https://c.example/', spellLanguages: langs }).config.spellLanguages, langs);
  }
  for (const bad of [['en_US'], ['EN'], ['x'], ['en-'], ['a b'], ['en-US-x-y-z']]) {
    assert.equal(Object.hasOwn(configWith(t, { url: 'https://c.example/', spellLanguages: bad }).config, 'spellLanguages'), false, bad[0]);
  }
});
