'use strict';
// Launch using Electron, not Node. Run in an isolated network/display; all
// services here are disposable loopback fixtures. Native OS notification UI is
// intentionally replaced; IPC, window, preload, clipboard and TLS are real.
const { app, BrowserWindow, clipboard, dialog } = require('electron');
const electron = require('electron');
const assert = require('node:assert/strict');
const { EventEmitter, once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');

const scriptIndex = process.argv.findIndex((arg) => path.basename(arg) === 'smoke.js');
const [mode, ...fixtureFiles] = process.argv.slice(scriptIndex + 1);
assert.ok(['http', 'corrupt', 'blocked', 'tls-decline', 'tls-trust', 'tls-save-fails', 'tls-store-recovery', 'tls-stale-review', 'layout', 'session-end',
  'features', 'dnd', 'retry', 'proxy', 'wipe', 'update'].includes(mode), `invalid smoke mode: ${mode}`);
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'cryptirc-electron-smoke-'));
const main = path.join(__dirname, '..', 'main.js');
const config = path.join(profile, 'config.json');
const pins = path.join(profile, 'cert-pins.json');
const badge = [], notifications = [], prompts = [], appLoads = [];
let simulateLayoutWriteFailure = mode === 'layout' || mode === 'session-end';
let layoutSaveAttempts = 0, pasteRequests = 0;
let server, originalConfig, testHostKey, backupPinBytes, alternatePin;
let recoveryQuestions = 0;

function fail(err) {
  console.error(err);
  app.exit(1);
}
const deadline = setTimeout(() => fail(new Error(`timed out: ${mode}; dialogs: ${JSON.stringify(prompts.map((p) => [p.title, p.message, p.detail]))}`)), 22000);
const sleep = () => new Promise((r) => setTimeout(r, 25));
async function waitFor(fn) {
  while (true) { const result = await fn(); if (result) return result; await sleep(); }
}

class FakeNotification extends EventEmitter {
  static isSupported() { return true; }
  constructor(options) { super(); this.options = options; }
  show() { notifications.push(this); }
}
app.setPath('userData', profile);
app.whenReady().then(() => {
  electron.session.defaultSession.setSpellCheckerDictionaryDownloadURL('http://127.0.0.1:1/dictionaries/');
});
app.setBadgeCount = (value) => badge.push(value);
const intercepted = new Proxy(electron, { get(target, key) {
  if (key === 'Notification') return FakeNotification;
  if (key === 'dialog') return new Proxy(dialog, { get(obj, prop) {
    if (prop !== 'showMessageBox') return obj[prop];
    return (...args) => {
      const opts = args.at(-1);
      prompts.push(opts);
      if (mode === 'corrupt' && opts.title === 'Replace unreadable settings?') {
        return Promise.resolve({ response: recoveryQuestions++ === 0 ? 0 : 1 });
      }
      if (mode === 'tls-stale-review') {
        // Model a local backup restore while a confirmation is open.
        if (opts.title === 'Unverified server certificate' || opts.title === 'Replace the remembered certificate?') {
          if (opts.title === 'Replace the remembered certificate?') alternatePin.pinnedAt = '2025-02-01T00:00:00.000Z';
          backupPinBytes = JSON.stringify({ version: 1, pins: { [testHostKey]: alternatePin } });
          fs.writeFileSync(pins, backupPinBytes);
          return Promise.resolve({ response: 0 });
        }
      }
      // proxy: trust the fixture certificate; wipe: confirm; update: install.
      if (['proxy', 'wipe', 'update'].includes(mode)) return Promise.resolve({ response: 0 });
      return Promise.resolve({ response: mode === 'tls-trust' || mode === 'tls-save-fails' ? 0 : 1 });
    };
  } });
  return target[key];
} });
const load = Module._load;
Module._load = function (request, parent, ...args) {
  if (parent?.filename === main) {
    assert.notEqual(request, 'electron-updater', 'runtime must not load updater without a trust policy');
    if (request === 'electron') return intercepted;
    if (request === './policy') {
      const policy = load.call(this, request, parent, ...args);
      return { ...policy, saveConfig(file, value) {
        if (file === config) {
          layoutSaveAttempts++;
          if (simulateLayoutWriteFailure) return false;
        }
        if (file === pins && mode === 'tls-save-fails') return false;
        return policy.saveConfig(file, value);
      } };
    }
  }
  return load.call(this, request, parent, ...args);
};
app.on('web-contents-created', (_e, wc) => {
  wc.on('did-start-navigation', (e, url, _inPlace, isMainFrame) => {
    if (e.isMainFrame ?? isMainFrame) appLoads.push(e.url ?? url);
  });
});

function fixture(req, res) {
  if (req.url === '/%70aste/smoke') pasteRequests++;
  res.writeHead(200, { 'Content-Type': 'text/html', ...(mode === 'wipe' ? { 'Set-Cookie': 'session=smoke; Path=/' } : {}) });
  res.end(req.url === '/frame' ? '<p>fixture frame</p>' : '<p>CryptIRC smoke fixture</p><iframe src="/frame"></iframe>');
}
// ─── Desktop 1.0 feature modes ───────────────────────────────────────────────
const FEATURE_MODES = ['features', 'dnd', 'retry', 'proxy', 'wipe', 'update'];
const crypto = require('node:crypto');
const netMod = require('node:net');
const featureState = {};

function menuItem(...labels) {
  let menu = electron.Menu.getApplicationMenu();
  let item;
  for (const label of labels) {
    item = menu && menu.items.find((i) => i.label === label);
    assert.ok(item, `menu item ${labels.join(' > ')}`);
    menu = item.submenu;
  }
  return item;
}
const clickMenu = (...labels) => menuItem(...labels).click();
const readConfig = () => JSON.parse(fs.readFileSync(config, 'utf8'));

// A minimal SOCKS5 server (no auth, CONNECT only) that records what it was
// asked for and forwards everything to `targetPort()` on loopback.
function socksServer(targetPort, seen) {
  return netMod.createServer((sock) => {
    sock.once('data', (hello) => {
      if (hello[0] !== 5) return sock.destroy();
      sock.write(Buffer.from([5, 0]));
      sock.once('data', (req) => {
        const atyp = req[3];
        let host, off;
        if (atyp === 3) { const n = req[4]; host = req.subarray(5, 5 + n).toString(); off = 5 + n; }
        else if (atyp === 1) { host = [...req.subarray(4, 8)].join('.'); off = 8; }
        else { host = 'ipv6'; off = 20; }
        seen.push({ atyp, host, port: req.readUInt16BE(off) });
        const up = netMod.connect(targetPort(), '127.0.0.1', () => {
          sock.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]));
          sock.pipe(up).pipe(sock);
        });
        up.on('error', () => sock.destroy());
        sock.on('error', () => up.destroy());
      });
    });
  });
}

// proxy: main.js reads the proxy, and locks down local DNS for it, when it is
// loaded (that has to happen before 'ready'), so this mode writes its settings
// and loads main.js right away. The SOCKS5 port is chosen up front; both
// fixtures are listening long before the window's first request.
if (mode === 'proxy') {
  const [key, cert] = fixtureFiles.slice(0, 2).map((f) => fs.readFileSync(f));
  const tls = https.createServer({ key, cert }, fixture);
  tls.listen(0, '127.0.0.1');
  featureState.seen = [];
  featureState.socksPort = 20000 + crypto.randomInt(40000);
  const socks = socksServer(() => tls.address().port, featureState.seen);
  socks.on('error', fail);
  socks.listen(featureState.socksPort, '127.0.0.1');
  // A .local name: only the proxy can "resolve" it, so loading proves the
  // name went through SOCKS5 rather than through local DNS.
  featureState.url = 'https://cryptirc-proxy-test.local/cryptirc/';
  originalConfig = JSON.stringify({ url: featureState.url, proxy: { mode: 'socks5', host: '127.0.0.1', port: featureState.socksPort } });
  fs.writeFileSync(config, originalConfig);
  require(main);
  assert.equal(app.isReady(), false, 'main.js loaded before ready');
}

async function setupFeatureMode(url) {
  if (!FEATURE_MODES.includes(mode)) return {};
  if (mode === 'features') return { config: { url } };
  if (mode === 'dnd') return { config: { url, dndUntil: -1 } };
  if (mode === 'retry') {
    // Nothing listens yet: the first load fails and the page retries by itself.
    featureState.port = server.address().port;
    server.close();
    await once(server, 'close');
    return { config: { url } };
  }
  if (mode === 'wipe') {
    fs.writeFileSync(pins, JSON.stringify({ version: 1, pins: { '192.168.1.9:443': { sha256: 'AB', spki: 'x' } } }));
    featureState.wipeTemp = `${config}.${crypto.randomUUID()}.tmp`;
    fs.writeFileSync(featureState.wipeTemp, '{"url":"https://other.example/"}');
    return { config: { url, recentServers: [url, 'https://other.example/'] } };
  }
  if (mode === 'proxy') return { url: featureState.url };   // set up above, before 'ready'
  if (mode === 'update') {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const stranger = crypto.generateKeyPairSync('ed25519').privateKey;
    const newApp = Buffer.from('#!/bin/sh\necho new CryptIRC\n');
    const target = path.join(profile, 'CryptIRC-Desktop.AppImage');
    fs.writeFileSync(target, 'old CryptIRC', { mode: 0o755 });
    featureState.target = target;
    featureState.newApp = newApp;
    const [key, cert] = fixtureFiles.slice(0, 2).map((f) => fs.readFileSync(f));
    let feed = '', feedRedirect = null, artifact = newApp;
    let insecureRequests = 0;
    server.on('request', (req) => { if (req.url === '/insecure-update') insecureRequests++; });
    const upd = https.createServer({ key, cert }, (req, res) => {
      if (req.url === '/desktop.json') { res.writeHead(302, { Location: feedRedirect || '/signed.json' }); res.end(); return; }
      if (req.url === '/signed.json') { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(feed); return; }
      if (req.url === '/CryptIRC-Desktop-9.9.9.AppImage') { res.writeHead(200); res.end(artifact); return; }
      res.writeHead(404); res.end();
    });
    upd.listen(0, '127.0.0.1');
    await once(upd, 'listening');
    const base = `https://127.0.0.1:${upd.address().port}`;
    const sign = (keyObj) => {
      const payload = Buffer.from(JSON.stringify({ product: 'cryptirc-desktop', version: '9.9.9', notes: 'Smoke update.',
        files: { [require('../update').platformKey()]: { url: `${base}/CryptIRC-Desktop-9.9.9.AppImage`, size: newApp.length,
          sha256: crypto.createHash('sha256').update(newApp).digest('hex') } } }));
      return JSON.stringify({ payload: payload.toString('base64'), sig: crypto.sign(null, payload, keyObj).toString('base64') });
    };
    feed = sign(stranger);   // first: a feed signed by the wrong key
    featureState.serveDowngrade = () => { feedRedirect = new URL('/insecure-update', url).href; };
    featureState.insecureRequests = () => insecureRequests;
    featureState.serveWrong = () => { feedRedirect = null; feed = sign(stranger); };
    featureState.serveGood = () => { feedRedirect = null; feed = sign(privateKey); };
    featureState.serveArtifact = (bytes) => { artifact = bytes; };
    process.env.CRYPTIRC_UPDATE_FEED = `${base}/desktop.json`;
    process.env.CRYPTIRC_UPDATE_KEY = publicKey.export({ type: 'spki', format: 'pem' });
    process.env.CRYPTIRC_UPDATE_DELAY_MS = '600000';   // manual checks only in this run
    process.env.CRYPTIRC_TEST_INSTALL_TARGET = target;
    app.relaunch = (opts) => { featureState.relaunch = opts; };
    // Trust the throwaway fixture certificate for update downloads only.
    app.whenReady().then(() => electron.session.defaultSession.setCertificateVerifyProc((req, cb) => cb(req.hostname === '127.0.0.1' ? 0 : -3)));
    return { config: { url } };
  }
  return {};
}

// Returns true when the mode finished the run itself.
async function runFeatureMode(win, wc, run, url) {
  if (mode === 'features') {
    await waitFor(() => wc.getURL() === url);
    await waitFor(() => (readConfig().recentServers || [])[0] === url);
    const shortcut = process.platform === 'darwin' ? 'Show/Hide Shortcut (Cmd+Option+C)' : 'Show/Hide Shortcut (Ctrl+Alt+C)';
    for (const label of ['Close to Tray', 'Start at Login', shortcut, 'Do Not Disturb', 'Proxy…', 'Check for Updates Automatically']) {
      menuItem('Options', label);
    }
    menuItem('File', 'Recent Servers');
    menuItem('File', 'Wipe Local Data…');
    menuItem('Help', 'Check for Updates…');
    assert.equal(menuItem('Options', 'Close to Tray').checked, true, 'close to tray defaults on');
    assert.equal(menuItem('Options', 'Start at Login').enabled, false, 'no autostart entry for a development run');
    assert.equal(electron.globalShortcut.isRegistered('CommandOrControl+Alt+C'), false, 'show/hide shortcut is opt-in');
    if (process.platform !== 'darwin') {
      const langs = electron.session.defaultSession.getSpellCheckerLanguages();
      assert.ok(langs.length >= 1 && langs.length <= 3, `spell check languages: ${langs}`);
      clickMenu('Options', 'Spell Check', 'Off');
      assert.deepEqual(readConfig().spellLanguages, []);
      clickMenu('Options', 'Spell Check', 'Use System Languages');
      assert.equal(Object.hasOwn(readConfig(), 'spellLanguages'), false);
    }
    clickMenu('Options', shortcut);
    assert.equal(readConfig().globalShortcut, true);
    assert.ok(electron.globalShortcut.isRegistered('CommandOrControl+Alt+C') ||
      prompts.some((p) => p.message.includes('could not be set up')), 'shortcut registered or reported unavailable');
    clickMenu('Options', shortcut);
    assert.equal(readConfig().globalShortcut, false);
    assert.equal(electron.globalShortcut.isRegistered('CommandOrControl+Alt+C'), false, 'shortcut released when turned off');
    // Close to tray off: Close quits even though a tray exists.
    clickMenu('Options', 'Close to Tray');
    assert.equal(readConfig().closeToTray, false);
    app.on('will-quit', () => console.log('PASS features: menus, recent servers, spell check, shortcut and close-to-tray settings'));
    win.close();
    return true;
  }
  if (mode === 'dnd') {
    await waitFor(() => wc.getURL() === url);
    await waitFor(() => run(`Boolean(window.electronAPI?.showNotification)`));
    await run(`window.electronAPI.setUnread(3); window.electronAPI.showNotification('DM', 'quiet please', {conn_id:'n',target:'t'})`);
    await waitFor(() => badge.includes(3));
    await new Promise((r) => setTimeout(r, 400));
    assert.equal(notifications.length, 0, 'no notification during Do Not Disturb');
    assert.equal(menuItem('Options', 'Do Not Disturb').submenu.items[0].label, 'On until you turn it off');
    clickMenu('Options', 'Do Not Disturb', 'Turn Off');
    assert.equal(Object.hasOwn(readConfig(), 'dndUntil'), false);
    await run(`window.electronAPI.showNotification('DM', 'hello again', {conn_id:'n',target:'t'})`);
    await waitFor(() => notifications.length === 1);
    clickMenu('Options', 'Do Not Disturb', 'For 1 Hour');
    const until = readConfig().dndUntil;
    assert.ok(until > Date.now() + 59 * 60e3 && until <= Date.now() + 60 * 60e3);
    clickMenu('Options', 'Do Not Disturb', 'Turn Off');
    console.log('PASS dnd: notifications held while on, badge still counts, timed and manual off');
    return false;
  }
  if (mode === 'retry') {
    await waitFor(() => isLocalPage(wc, 'error'));
    assert.match(await run('document.body.innerText'), /Retrying automatically in \d+ s/);
    const again = http.createServer(fixture);
    again.listen(featureState.port, '127.0.0.1');
    await once(again, 'listening');
    server = again;
    await waitFor(() => wc.getURL() === url);
    console.log('PASS retry: a failed connection retried by itself once the server came back');
    return false;
  }
  if (mode === 'proxy') {
    await waitFor(() => wc.getURL() === url);
    assert.ok(featureState.seen.length > 0, 'requests went through the SOCKS5 proxy');
    assert.ok(featureState.seen.some((s) => s.atyp === 3 && s.host === 'cryptirc-proxy-test.local'), 'the server name was sent to SOCKS5');
    const resolved = await wc.session.resolveProxy('https://127.0.0.1:443/');
    assert.equal(resolved, `SOCKS5 127.0.0.1:${featureState.socksPort}`, 'there is no implicit loopback bypass');
    assert.equal(wc.getWebRTCIPHandlingPolicy(), 'disable_non_proxied_udp');
    console.log('OK proxy: SOCKS5 resolves server names and covers loopback URLs; direct WebRTC UDP is disabled');
    // No local DNS at all while the proxy is in use: a page's dns-prefetch /
    // preconnect hints used to be resolved by the local resolver.
    assert.match(app.commandLine.getSwitchValue('host-resolver-rules'), /^MAP \* ~NOTFOUND, /);
    await assert.rejects(electron.session.defaultSession.resolveHost('dns-leak-check.localhost'), /ERR_NAME_NOT_RESOLVED/);
    assert.equal(await wc.session.resolveProxy('ws://[::1]/'), resolved, 'WebSockets also use SOCKS5 on loopback');
    // Changing the proxy restarts the app, so the new route (and its DNS
    // lock-down) is in place before anything loads; the old one is not changed live.
    app.relaunch = (opts) => { featureState.relaunch = opts || {}; };
    clickMenu('Options', 'Proxy…');
    const prompt = await waitFor(() => BrowserWindow.getAllWindows().find((w) => w !== win && isLocalPage(w.webContents, 'proxy')));
    const promptRun = (js) => prompt.webContents.executeJavaScript(js, true);
    await waitFor(() => promptRun(`Boolean(window.electronAPI?.proxySubmit)`));
    assert.deepEqual(await promptRun('Object.keys(electronAPI).sort()'), ['isElectron', 'proxyCancel', 'proxySubmit']);
    assert.equal(await run(`typeof window.electronAPI.proxySubmit`), 'undefined', 'the app page has no proxy channel');
    app.on('will-quit', () => {
      try {
        assert.ok(featureState.relaunch, 'restarted to apply the new proxy setting');
        assert.equal(Object.hasOwn(readConfig(), 'proxy'), false, 'direct connection saved');
        assert.equal(readConfig().url, url);
        console.log('PASS proxy: local DNS locked down; a proxy change is saved and applied by a restart');
      } catch (err) { fail(err); }
    });
    await promptRun(`document.querySelector('input[value=direct]').click(); document.getElementById('okBtn').click(); true`);
    return true;
  }
  if (mode === 'wipe') {
    await waitFor(() => wc.getURL() === url);
    await run(`localStorage.setItem('k', 'v'); true`);
    await run(`window.open('/frame', 'detached'); true`);
    const detached = await waitFor(() => BrowserWindow.getAllWindows().find((w) => w !== win));
    const ses = electron.session.defaultSession;
    await waitFor(async () => (await ses.cookies.get({})).length > 0);
    const realExit = app.exit.bind(app);
    let exiting = false;
    app.exit = (code) => {
      if (exiting) return realExit(code);
      exiting = true;
      (async () => {
        assert.equal(code, 0);
        clickMenu('Options', 'Do Not Disturb', 'For 1 Hour');
        assert.equal(fs.existsSync(config), false, 'settings removed');
        assert.equal(fs.existsSync(pins), false, 'certificate pins removed');
        assert.equal(fs.existsSync(featureState.wipeTemp), false, 'interrupted settings writes are removed');
        assert.ok(detached.isDestroyed(), 'detached windows are closed before storage is cleared');
        assert.deepEqual(await ses.cookies.get({}), [], 'cookies cleared');
        assert.ok(featureState.relaunched, 'relaunched after wiping');
        console.log('PASS wipe: settings, pins, cookies and storage cleared, then relaunch');
        clearTimeout(deadline);
        try { fs.rmSync(profile, { recursive: true, force: true }); } catch {}
        realExit(0);
      })().catch(fail);
    };
    app.relaunch = () => { featureState.relaunched = true; };
    clickMenu('File', 'Wipe Local Data…');
    return true;
  }
  if (mode === 'update') {
    await waitFor(() => wc.getURL() === url);
    featureState.serveDowngrade();
    clickMenu('Help', 'Check for Updates…');
    await waitFor(() => prompts.some((p) => p.detail?.includes('unsafe redirect')));
    assert.equal(featureState.insecureRequests(), 0, 'an HTTPS update check never follows an HTTP redirect');
    featureState.serveWrong();
    clickMenu('Help', 'Check for Updates…');
    await waitFor(() => prompts.some((p) => /failed its security check/.test(p.message)));
    assert.equal(fs.readFileSync(featureState.target, 'utf8'), 'old CryptIRC', 'a wrongly signed feed changes nothing');
    featureState.serveGood();
    if (process.platform !== 'linux') {
      clickMenu('Help', 'Check for Updates…');
      const offer = await waitFor(() => prompts.find((p) => p.title === 'Update available'));
      assert.deepEqual(offer.buttons, ['Later', 'Skip This Version'], 'no installer target or download page in development');
      console.log('PASS update: secure redirects and signed feed checked; test install target is Linux-only');
      return false;
    }
    featureState.serveArtifact(Buffer.alloc(featureState.newApp.length));
    clickMenu('Help', 'Check for Updates…');
    await waitFor(() => prompts.some((p) => /does not match the signed checksum/.test(p.detail || '')));
    assert.equal(fs.readFileSync(featureState.target, 'utf8'), 'old CryptIRC', 'a corrupted download changes nothing');
    featureState.serveArtifact(featureState.newApp);
    // Registered before the check: the mocked dialog answers at once and the
    // tiny update installs and quits within one poll, so a handler added after
    // waiting for the offer never ran (the mode passed without its checks).
    app.on('will-quit', () => {
      try {
        const offer = prompts.filter((p) => p.title === 'Update available').at(-1);
        assert.ok(offer, 'the update was offered before installing');
        assert.match(offer.message, /9\.9\.9/);
        assert.equal(offer.buttons[0], 'Install and Restart');
        assert.deepEqual(fs.readFileSync(featureState.target), featureState.newApp, 'the verified update replaced the program');
        assert.equal(fs.statSync(featureState.target).mode & 0o777, 0o755);
        assert.equal(featureState.relaunch?.execPath, featureState.target);
        assert.deepEqual(fs.readdirSync(path.dirname(featureState.target)).filter((n) => n.includes('.update-')), [], 'no staging leftovers');
        console.log('PASS update: wrong-key feed ignored; signed update downloaded, verified, installed and relaunched');
      } catch (err) { fail(err); }
    });
    clickMenu('Help', 'Check for Updates…');
    return true;
  }
  return false;
}

function isLocalPage(wc, kind) {
  return wc.getURL().startsWith('data:text/html;charset=utf-8,' + encodeURIComponent(`<!--cryptirc:${kind}-->`));
}

(async () => {
  let url;
  if (mode === 'corrupt') originalConfig = '{"url":';
  else if (mode === 'blocked') originalConfig = '{"url":"http://chat.example.test/cryptirc/"}';
  if (mode !== 'proxy') {   // proxy: set up, and main.js loaded, before 'ready' (above)
    if (mode.startsWith('tls-')) {
      const [key, cert] = fixtureFiles.slice(0, 2).map((filename) => fs.readFileSync(filename));
      server = https.createServer({ key, cert }, fixture);
      if (mode === 'tls-store-recovery') fs.writeFileSync(pins, '{"version":2,"pins":{}}');
    } else server = http.createServer(fixture);
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    url = `${mode.startsWith('tls-') ? 'https' : 'http'}://127.0.0.1:${server.address().port}/cryptirc/`;
    if (mode !== 'blocked' && mode !== 'corrupt') originalConfig = JSON.stringify({ url });
    if (mode === 'tls-stale-review') {
      const pinning = require('../certpin');
      testHostKey = new URL(url).host;
      alternatePin = pinning.pinRecord(pinning.certIdentity({ data: fs.readFileSync(fixtureFiles[2], 'utf8') }));
      alternatePin.pinnedAt = '2025-01-01T00:00:00.000Z';
    }
  }
  const extra = await setupFeatureMode(url);
  if (extra.url) url = extra.url;
  if (extra.config) originalConfig = JSON.stringify(extra.config);
  if (mode !== 'proxy') {
    fs.writeFileSync(config, originalConfig);
    require(main);
  }
  await app.whenReady();
  const win = await waitFor(() => BrowserWindow.getAllWindows()[0]);
  const wc = win.webContents;
  const run = (js) => wc.executeJavaScript(js, true);

  if (mode === 'corrupt' || mode === 'blocked') {
    await waitFor(() => isLocalPage(wc, 'error'));
    assert.equal(appLoads.some((url) => /^https?:/.test(url)), false);
    await waitFor(() => run(`Boolean(window.electronAPI?.retryLoad)`));
    assert.deepEqual(await run('Object.keys(electronAPI).sort()'), ['changeServer', 'isElectron', 'retryLoad']);
    await run(`window.electronAPI.changeServer()`);
    const setup = await waitFor(() => BrowserWindow.getAllWindows().find((w) => w !== win && isLocalPage(w.webContents, 'setup')));
    const setupRun = (js) => setup.webContents.executeJavaScript(js, true);
    await waitFor(() => setupRun(`Boolean(window.electronAPI?.setupSubmit)`));
    assert.deepEqual(await setupRun('Object.keys(electronAPI).sort()'), ['isElectron', 'setupQuit', 'setupSubmit']);
    assert.equal(fs.readFileSync(config, 'utf8'), originalConfig);
    if (mode === 'blocked') {
      assert.equal(await setupRun(`document.querySelector('#url').value`), 'http://chat.example.test/cryptirc/');
      await setupRun(`window.electronAPI.setupSubmit(${JSON.stringify(url)})`);
      await waitFor(() => wc.getURL() === url);
      assert.equal(JSON.parse(fs.readFileSync(config, 'utf8')).url, url);
    } else await setupRun(`window.electronAPI.setupQuit()`);
    console.log(`OK ${mode}: no startup web navigation, local capability split, saved bytes preserved before explicit action`);
    if (mode === 'corrupt') {
      async function submitReplacement() {
        await run(`window.electronAPI.changeServer()`);
        const again = await waitFor(() => BrowserWindow.getAllWindows().find((w) => w !== win && isLocalPage(w.webContents, 'setup')));
        const againRun = (js) => again.webContents.executeJavaScript(js, true);
        await waitFor(() => againRun(`Boolean(window.electronAPI?.setupSubmit)`));
        await againRun(`window.electronAPI.setupSubmit(${JSON.stringify(url)})`);
      }
      await waitFor(() => setup.isDestroyed());
      await submitReplacement();
      const warning = prompts.find((p) => p.title === 'Replace unreadable settings?');
      assert.ok(warning, 'asked before replacing unreadable settings');
      assert.deepEqual(warning.buttons, ['Set Up Proxy…', 'Connect Without Proxy', 'Cancel']);
      assert.equal(warning.defaultId, 0);
      const proxy = await waitFor(() => BrowserWindow.getAllWindows().find((w) => w !== win && isLocalPage(w.webContents, 'proxy')));
      const proxyRun = (js) => proxy.webContents.executeJavaScript(js, true);
      await waitFor(() => proxyRun(`Boolean(window.electronAPI?.proxySubmit)`));
      assert.equal(await proxyRun(`Boolean(document.querySelector('input[value=direct]'))`), false);
      await proxyRun(`window.electronAPI.proxySubmit({mode:'direct'})`);
      await waitFor(() => proxyRun(`document.querySelector('#err').textContent`));
      assert.equal(fs.readFileSync(config, 'utf8'), originalConfig, 'a direct submission cannot replace unreadable settings here');
      await proxyRun(`window.electronAPI.proxyCancel()`);
      await waitFor(() => proxy.isDestroyed());
      await submitReplacement();
      await waitFor(() => wc.getURL() === url);
      assert.equal(readConfig().url, url);
      assert.equal(Object.hasOwn(readConfig(), 'proxy'), false);
      console.log('PASS corrupt: replacing unreadable settings warns that a proxy in them is lost before connecting directly');
    }
  }

  if (mode === 'tls-store-recovery') {
    await waitFor(() => isLocalPage(wc, 'error'));
    await waitFor(async () => (await run('document.body.innerText')).includes('Certificate pins could not be read'));
    assert.equal(prompts.length, 0);
    assert.equal(fs.readFileSync(pins, 'utf8'), '{"version":2,"pins":{}}');
    // Model the user restoring their previously backed-up, explicitly trusted pin.
    const pinning = require('../certpin');
    const id = pinning.certIdentity({ data: fs.readFileSync(fixtureFiles[1], 'utf8') });
    fs.writeFileSync(pins, JSON.stringify({ version: 1, pins: { [new URL(url).host]: pinning.pinRecord(id) } }));
    const restored = fs.readFileSync(pins, 'utf8');
    await run(`document.querySelector('#retryBtn').click()`);
    await waitFor(() => wc.getURL() === url);
    assert.equal(prompts.length, 0);
    assert.equal(fs.readFileSync(pins, 'utf8'), restored);
    console.log('PASS tls-store-recovery: preserved unsupported pins, then read restored trust on Retry');
    const malformed = Buffer.concat([Buffer.from('{"version":1,"pins":{"localhost:443":{"sha256":"fixture","subject":"'), Buffer.from([0xff]), Buffer.from('"}}}')]);
    fs.writeFileSync(pins, malformed);
    const certificate = { data: fs.readFileSync(fixtureFiles[1], 'utf8') };
    const decision = new Promise((resolve) => app.emit('certificate-error', { preventDefault() {} }, wc,
      url, 'net::ERR_CERT_AUTHORITY_INVALID', certificate, resolve, false));
    assert.equal(await decision, false);
    await waitFor(() => isLocalPage(wc, 'error'));
    await waitFor(async () => (await run('document.body.innerText')).includes('Certificate pins could not be read'));
    assert.deepEqual(fs.readFileSync(pins), malformed);
    assert.equal(prompts.length, 0);
    console.log('PASS tls-store-recovery: simulated reconnect refusal shows local recovery without touching malformed UTF-8 pins');
  } else if (mode === 'tls-stale-review') {
    await waitFor(() => isLocalPage(wc, 'cert-changed'));
    assert.equal(prompts.length, 1);
    assert.equal(fs.readFileSync(pins, 'utf8'), backupPinBytes);
    await run(`document.querySelector('#retrustBtn').click()`);
    await waitFor(() => isLocalPage(wc, 'error'));
    await waitFor(async () => (await run('document.body.innerText')).includes('Certificate trust changed while the dialog was open'));
    assert.equal(fs.readFileSync(pins, 'utf8'), backupPinBytes);
    assert.equal(prompts.length, 2);
    console.log('PASS tls-stale-review: both certificate dialogs refuse stale trust without replacing the restored pin');
  } else if (mode.startsWith('tls-')) {
    await waitFor(() => prompts.length);
    assert.equal(prompts.length, 1);
    assert.equal(prompts[0].title, 'Unverified server certificate');
    assert.equal(prompts[0].defaultId, 1);
    assert.match(prompts[0].detail, /SHA-256 fingerprint/);
    if (mode === 'tls-decline' || mode === 'tls-save-fails') {
      await waitFor(() => isLocalPage(wc, 'error'));
      const expected = mode === 'tls-decline' ? 'Certificate not trusted' : 'Certificate was not saved';
      await waitFor(async () => (await run('document.body.innerText')).includes(expected));
      assert.equal(fs.existsSync(pins), false);
    } else {
      await waitFor(() => wc.getURL() === url);
      const saved = JSON.parse(fs.readFileSync(pins, 'utf8'));
      assert.ok(saved.pins[new URL(url).host].spki);
      if (process.platform !== 'win32') assert.equal(fs.statSync(pins).mode & 0o777, 0o600);
    }
    console.log(`PASS ${mode}: explicit first-use choice with missing/unwritable pin store`);
  }

  if (mode === 'http' || mode === 'tls-trust' || mode === 'blocked') {
    await waitFor(() => wc.getURL() === url);
    await waitFor(() => run(`Boolean(window.electronAPI?.showNotification && document.querySelector('iframe')?.contentDocument?.body?.innerText)`));
    assert.deepEqual(await run(`Object.keys(electronAPI).sort()`), ['isElectron', 'onNotificationClick', 'setUnread', 'showNotification']);
    assert.equal(await run(`typeof document.querySelector('iframe').contentWindow.electronAPI`), 'undefined');
    assert.equal(await run(`navigator.clipboard.writeText('desktop smoke').then(() => true)`), true);
    assert.equal(await clipboard.readText(), 'desktop smoke');
    assert.equal(await run(`navigator.permissions.query({name:'clipboard-read'}).then(x=>x.state)`), 'denied');
    assert.equal(await run(`navigator.permissions.query({name:'notifications'}).then(x=>x.state)`), 'denied');
    await run(`window.electronAPI.setUnread(4); window.electronAPI.onNotificationClick(m => window.clicked = m.target);
       window.electronAPI.showNotification('DM from nick', 'Hello', {conn_id:'net',target:'nick',ts:1700000000,from:'nick'})`);
    await waitFor(() => badge.includes(4) && notifications.length === 1);
    assert.equal(notifications[0].options.body, 'Hello');
    notifications[0].emit('click');
    await waitFor(() => run(`window.clicked === 'nick'`));
    if (mode === 'http') {
      await run(`document.querySelector('iframe').src = '/%70aste/smoke'; true`);
      // The next ordinary iframe navigation must still work.
      await run(`document.querySelector('iframe').src = '/frame?after-paste'; true`);
      await waitFor(() => run(`document.querySelector('iframe').contentWindow.location.search === '?after-paste'`));
      assert.equal(pasteRequests, 0, 'encoded paste paths cannot be loaded into an app frame');
      clickMenu('File', 'Change Server URL…');
      const setup = await waitFor(() => BrowserWindow.getAllWindows().find((w) => w !== win && isLocalPage(w.webContents, 'setup')));
      const setupRun = (js) => setup.webContents.executeJavaScript(js, true);
      await waitFor(() => setupRun(`Boolean(window.electronAPI?.setupSubmit)`));
      const sameDocument = url + '#channel';
      await setupRun(`window.electronAPI.setupSubmit(${JSON.stringify(sameDocument)})`);
      await waitFor(() => wc.getURL() === sameDocument);
      await run(`window.electronAPI.setUnread(7)`);
      await waitFor(() => badge.includes(7));
    }
    console.log(`PASS ${mode}: sandboxed top-frame bridge, scoped clipboard/notifications, badge and mocked click routing`);
  }

  if (mode === 'layout') {
    await waitFor(() => wc.getURL() === url);
    win.setSize(940, 640);
    win.emit('resize');
    await waitFor(() => prompts.length === 1);
    assert.equal(prompts[0].title, 'Window layout was not saved');
    win.emit('resize');
    await new Promise((r) => setTimeout(r, 475));
    assert.equal(prompts.length, 1);
    assert.equal(fs.readFileSync(config, 'utf8'), originalConfig);
    const expected = win.getBounds();
    const beforeExit = layoutSaveAttempts;
    simulateLayoutWriteFailure = false;
    app.once('will-quit', () => {
      try {
        assert.deepEqual(JSON.parse(fs.readFileSync(config, 'utf8')).bounds, expected);
        assert.equal(layoutSaveAttempts, beforeExit + 1);
        console.log('PASS layout: warning deduped and failed debounced layout retried once on quit without a new resize');
      } catch (err) { fail(err); }
    });
    app.quit();
    return;
  }

  if (mode === 'session-end') {
    assert.equal(process.platform, 'win32');
    await waitFor(() => wc.getURL() === url);
    win.setSize(940, 640);
    const lastFailedSize = win.getBounds();
    win.emit('resize');
    win.emit('query-session-end', {});   // deliberately no confirmed session end
    await new Promise((r) => setTimeout(r, 475));
    assert.equal(prompts.length, 0, 'no modal warning during session-end query');
    assert.equal(fs.readFileSync(config, 'utf8'), originalConfig);
    simulateLayoutWriteFailure = false;
    win.close();
    assert.deepEqual(JSON.parse(fs.readFileSync(config, 'utf8')).bounds, lastFailedSize);
    assert.ok(!win.isDestroyed() && !win.isVisible(), 'a canceled session request must not disable close-to-tray');
    app.emit('second-instance');
    assert.ok(win.isVisible());
    win.setSize(960, 660);
    const expected = win.getBounds();
    simulateLayoutWriteFailure = true;
    const attempts = layoutSaveAttempts;
    win.emit('resize');
    await waitFor(() => layoutSaveAttempts > attempts);
    assert.equal(prompts.length, 0);
    simulateLayoutWriteFailure = false;
    win.emit('session-end', {});
    assert.deepEqual(JSON.parse(fs.readFileSync(config, 'utf8')).bounds, expected);
    win.once('closed', () => console.log('PASS session-end: simulated query leaves tray enabled; confirmed event flushes layout and allows close'));
    win.close();
    return;
  }

  if (FEATURE_MODES.includes(mode)) {
    const done = await runFeatureMode(win, wc, run, url);
    if (done) return;
  }

  // Close to tray is on by default (Linux included): Close hides the window
  // when a tray exists, and Quit exits. Without a tray, Close quits.
  app.on('will-quit', () => console.log(`PASS ${mode}: Close hides to the tray (or quits without one), Quit exits`));
  win.close();
  await waitFor(() => win.isDestroyed() || !win.isVisible());
  if (!win.isDestroyed()) {
    assert.equal(notifications.filter((n) => n.options.title === 'CryptIRC is still running').length, 1, 'first close explains the tray once');
    app.quit();
  }
})().catch(fail);
app.on('will-quit', () => {
  clearTimeout(deadline);
  server?.close();
  setImmediate(() => { try { fs.rmSync(profile, { recursive: true, force: true }); } catch {} });
});
