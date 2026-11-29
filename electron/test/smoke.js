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
assert.ok(['http', 'corrupt', 'blocked', 'tls-decline', 'tls-trust', 'tls-save-fails'].includes(mode), `invalid smoke mode: ${mode}`);
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'cryptirc-electron-smoke-'));
const main = path.join(__dirname, '..', 'main.js');
const config = path.join(profile, 'config.json');
const pins = path.join(profile, 'cert-pins.json');
const badge = [], notifications = [], prompts = [], appLoads = [];
let server, originalConfig;

function fail(err) {
  console.error(err);
  app.exit(1);
}
const deadline = setTimeout(() => fail(new Error(`timed out: ${mode}`)), 22000);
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
app.setBadgeCount = (value) => badge.push(value);
const intercepted = new Proxy(electron, { get(target, key) {
  if (key === 'Notification') return FakeNotification;
  if (key === 'dialog') return new Proxy(dialog, { get(obj, prop) {
    if (prop !== 'showMessageBox') return obj[prop];
    return (...args) => {
      const opts = args.at(-1);
      prompts.push(opts);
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
  }
  return load.call(this, request, parent, ...args);
};
app.on('web-contents-created', (_e, wc) => {
  wc.on('did-start-navigation', (e, url, _inPlace, isMainFrame) => {
    if (e.isMainFrame ?? isMainFrame) appLoads.push(e.url ?? url);
  });
});

function fixture(req, res) {
  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end(req.url === '/frame' ? '<p>fixture frame</p>' : '<p>CryptIRC smoke fixture</p><iframe src="/frame"></iframe>');
}
function isLocalPage(wc, kind) {
  return wc.getURL().startsWith('data:text/html;charset=utf-8,' + encodeURIComponent(`<!--cryptirc:${kind}-->`));
}

(async () => {
  let url;
  if (mode === 'corrupt') originalConfig = '{"url":';
  else if (mode === 'blocked') originalConfig = '{"url":"http://chat.example.test/cryptirc/"}';
  if (mode !== 'corrupt') {
    if (mode.startsWith('tls-')) {
      const [key, cert] = fixtureFiles.map((filename) => fs.readFileSync(filename));
      server = https.createServer({ key, cert }, fixture);
      if (mode === 'tls-save-fails') fs.mkdirSync(pins);
    } else server = http.createServer(fixture);
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    url = `${mode.startsWith('tls-') ? 'https' : 'http'}://127.0.0.1:${server.address().port}/cryptirc/`;
    if (mode !== 'blocked') originalConfig = JSON.stringify({ url });
  }
  fs.writeFileSync(config, originalConfig);
  require(main);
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
    console.log(`PASS ${mode}: no startup web navigation, local capability split, saved bytes preserved before explicit action`);
  }

  if (mode.startsWith('tls-')) {
    await waitFor(() => prompts.length);
    assert.equal(prompts.length, 1);
    assert.equal(prompts[0].title, 'Unverified server certificate');
    assert.equal(prompts[0].defaultId, 1);
    assert.match(prompts[0].detail, /SHA-256 fingerprint/);
    if (mode === 'tls-decline' || mode === 'tls-save-fails') {
      await waitFor(() => isLocalPage(wc, 'error'));
      const expected = mode === 'tls-decline' ? 'Certificate not trusted' : 'Certificate was not saved';
      await waitFor(async () => (await run('document.body.innerText')).includes(expected));
      if (mode === 'tls-decline') assert.equal(fs.existsSync(pins), false);
      else assert.ok(fs.statSync(pins).isDirectory());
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
    console.log(`PASS ${mode}: sandboxed top-frame bridge, scoped clipboard/notifications, badge and mocked click routing`);
  }

  if (process.platform === 'linux') {
    app.on('will-quit', () => console.log(`PASS ${mode}: Linux close quits without requiring a visible tray`));
    win.close();
  } else app.quit();
})().catch(fail);
app.on('will-quit', () => {
  clearTimeout(deadline);
  server?.close();
  setImmediate(() => { try { fs.rmSync(profile, { recursive: true, force: true }); } catch {} });
});
