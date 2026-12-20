const { app, BrowserWindow, Tray, Menu, nativeImage, shell, ipcMain, Notification, dialog,
  globalShortcut, powerMonitor, net, session } = require('electron');
// The AppImage runtime can add this flag on hosts without a working sandbox.
// Do not load remotely served UI in that case, regardless of the launch path.
if (app.isPackaged && (app.commandLine.hasSwitch('no-sandbox') || process.env.ELECTRON_DISABLE_SANDBOX)) {
  console.error('CryptIRC Desktop requires the Chromium sandbox. No server was loaded.');
  app.exit(1);
  return;
}
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');
const { isIP } = require('net');
const { SERVER_URL_HELP, webUrl, isPasteUrl, normalizeServerUrl, loadConfig, saveConfig,
  topFrame, appFrameOrigin, allowPermission, notificationInput, unreadCount, readProfileFile,
  rateLimiter, downloadAllowed, pref, addRecent, normalizeProxy, proxyConfig, proxyKey, hostResolverRules,
  dndActive, nextMorning, spellLanguagesFor } = require('./policy');
const certpin = require('./certpin');
const update = require('./update');
const autostart = require('./autostart');

// ─── Config ──────────────────────────────────────────────────────────────────
const CONFIG_FILE = path.join(app.getPath('userData'), 'config.json');
// Remembered (pinned) certificates of LAN/local servers — see certpin.js.
const PIN_FILE = path.join(app.getPath('userData'), 'cert-pins.json');
const WINDOWS_APP_ID = 'com.cryptirc.app';
// Default server for fresh installs — TwistedNet's hosted CryptIRC. Only a user-chosen
// custom server is persisted (so the default can move with app updates); pointing at
// your own server is done via File ▸ Change Server URL… and is remembered after that.
const DEFAULT_URL = 'https://client.twistednet.org/cryptirc/';

const readSettings = () => loadConfig(CONFIG_FILE);
// The saved preferences, or none (defaults) while the settings are unreadable.
const currentPrefs = () => readSettings().config;
// Read-modify-write one or more settings. Returns the saved config, or null
// (after telling the user) when nothing could be saved.
function updateConfig(mutate) {
  if (wiping || isQuitting) return null;
  const settings = readSettings();
  if (settings.kind !== 'valid') {
    showBox({ type: 'error', message: 'This setting could not be changed.',
      detail: 'CryptIRC\'s saved settings are unreadable. Use File > Change Server URL to replace them.' }).catch(() => {});
    return null;
  }
  const cfg = settings.config;
  mutate(cfg);
  if (!saveConfig(CONFIG_FILE, cfg)) {
    showBox({ type: 'error', message: 'This setting could not be saved.',
      detail: 'Check that the settings directory is writable.' }).catch(() => {});
    return null;
  }
  return cfg;
}

// ─── Proxy, part 1: fixed at startup, before the app is ready ────────────────
// The session proxy (applied in whenReady, before any window exists) carries
// pages, WebSockets, update checks and dictionary downloads, and SOCKS5
// resolves their host names remotely. Chromium still resolves some names on
// its own (a page's dns-prefetch / preconnect hints), which showed the local
// DNS server the host names even with Tor. So with a proxy the host resolver
// is locked down as well (hostResolverRules). Those rules are read only before
// 'ready', so the proxy in use is the one saved at startup, and changing it
// restarts the app (see proxyFlow). Unreadable settings: no proxy is known, and
// nothing is loaded until they are replaced (see changeServerFlow).
const startupSettings = readSettings();
const SESSION_PROXY = startupSettings.kind === 'damaged' ? null : normalizeProxy(startupSettings.config.proxy);
const SESSION_PROXY_KEY = proxyKey(SESSION_PROXY);
{
  const rules = hostResolverRules(SESSION_PROXY);
  if (rules) app.commandLine.appendSwitch('host-resolver-rules', rules);
}

// Where the program that is running lives, for relaunching it and for the
// start-at-login entry. An AppImage runs from a temporary mount that vanishes
// on exit, so its own file (APPIMAGE) is used instead.
// APPIMAGE is only an environment variable: it is believed only while this
// process really runs from that AppImage's mount (APPDIR). An extracted or
// repackaged copy started from a shell that inherited another program's
// APPIMAGE would otherwise replace that program on update, and point start at
// login and relaunch at it.
function runningAppImage() {
  const img = process.env.APPIMAGE, dir = process.env.APPDIR;
  if (!app.isPackaged || process.platform !== 'linux' || !img || !dir || !path.isAbsolute(img) || !path.isAbsolute(dir)) return null;
  try {
    // electron-builder puts the runnable executable at the root of the image.
    if (fs.realpathSync(dir) !== path.dirname(fs.realpathSync(process.execPath)) ||
        !fs.existsSync(path.join(dir, 'AppRun')) || !fs.statSync(img).isFile()) return null;
    return img;
  } catch { return null; }
}
function programPath() {
  return runningAppImage() || process.execPath;
}
function relaunchApp(execPath = programPath()) {
  const args = app.isPackaged ? [] : process.argv.slice(1).filter((a) => a !== '--hidden');
  app.relaunch({ execPath, args });
}

// HTML-escape for any value interpolated into our local data: chrome pages.
function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

// Hosts where a self-signed / local cert is legitimately expected (self-hosting
// on a LAN or localhost). Everything else MUST present a valid TLS cert. Even
// here a certificate is not accepted blindly: it is trusted on first use and
// pinned (see the certificate-error handler).
// The private ranges are matched only on real IP LITERALS: as plain prefix
// regexes they also matched public DNS names like 10.example.com or
// 192.168.1.1.example.net, accepting an invalid certificate for them.
function isLocalOrLan(hostname) {
  if (!hostname) return false;
  const h = String(hostname).replace(/^\[|\]$/g, '').toLowerCase();
  if (h === 'localhost') return true;
  if (/\.local$/.test(h)) return true;   // mDNS name (.local is reserved, never public DNS)
  const v = isIP(h);
  if (v === 4) {
    const [a, b] = h.split('.').map(Number);
    return a === 127 || a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31);
  }
  if (v === 6) return h === '::1';
  return false;
}

// Only hand web links to the OS. Anything else (file:, smb:, custom app
// protocols…) clicked in chat could launch local programs, so it is dropped.
// r5 (agy-flash electron/main.js:78): a mailto: link from chat may carry ?subject=/body=/
// cc=/attach= … that pre-fill (or, with some handlers, attach files to) a message the
// user never wrote. Only the address part is handed to the OS mail client.
// `user`: an explicit choice in CryptIRC's own UI (a context menu item, a
// dialog button), as opposed to anything a page can trigger.
function openExternalSafe(u, { user = false } = {}) {
  let url;
  try { url = new URL(u); } catch { return; }
  if ((url.protocol === 'http:' || url.protocol === 'https:') && !url.username && !url.password) {
    launchExternal(url.href, user);
    return;
  }
  if (url.protocol === 'mailto:') {
    if (url.host) return;
    let addr;
    try { addr = decodeURIComponent(url.pathname); } catch { return; }
    // one or more plain addresses, no parameters, nothing a shell handler could mis-parse
    if (!addr || addr.length > 320 || /[\s\u0000-\u001f\u007f%?#&<>"'`\\]/.test(addr)) return;
    launchExternal('mailto:' + url.pathname, user);
  }
}

// A page can hand links to the OS without any click (a window.open or
// location= loop), and every one launches the default browser. A normal click
// opens at once; beyond 1 per 2 s / 3 per minute the user confirms the link in
// one native dialog at a time (anything else meanwhile is dropped), and a
// Cancel keeps over-limit opens dropped for a minute.
const externalOpenAllowed = rateLimiter({ minGapMs: 2000, burst: 3, windowMs: 60 * 1000 });
let externalPromptOpen = false;
let externalQuietUntil = 0;
// With a proxy (Tor), the browser does not use it: a page that opens a link by
// itself (location=, window.open, no click needed) would show the real IP
// address to that site. So then every page-triggered open is confirmed first.
function launchExternal(href, user = false) {
  if (wiping || isQuitting) return;
  const settings = readSettings();
  const proxied = !!(SESSION_PROXY_KEY || settings.config.proxy || settings.kind === 'damaged');
  if (user && !proxied) { shell.openExternal(href).catch(() => {}); return; }
  const withinLimit = user || externalOpenAllowed();
  if (withinLimit && !proxied) { shell.openExternal(href).catch(() => {}); return; }
  if (externalPromptOpen || (!user && Date.now() < externalQuietUntil)) {
    console.error('[links] too many external opens; link dropped');
    return;
  }
  externalPromptOpen = true;
  showBox({
    type: 'question',
    buttons: ['Open in Browser', 'Cancel'],
    defaultId: 1,
    cancelId: 1,
    noLink: true,
    title: 'Open link?',
    message: 'Open this link in your browser?',
    detail: `${certpin.cleanText(href, 300)}\n\n` + (proxied
      ? 'Your browser does not use CryptIRC\'s proxy: the site will see your IP address.'
      : 'Several links were opened in a short time, so CryptIRC is asking first.'),
  }).then((r) => {
    if (r && r.response === 0 && !wiping && !isQuitting) shell.openExternal(href).catch(() => {});
    // Only a burst is silenced; one declined link must not swallow the next click.
    else if (!withinLimit) externalQuietUntil = Date.now() + 60 * 1000;
  }).catch(() => {}).finally(() => { externalPromptOpen = false; });
}

// r6 (agy-flash electron/main.js:719): the native context menu can outlive its window
// (closed with a shortcut while the menu is open, or the renderer crashed and the window
// reloaded) — mainWindow is null / destroyed by the time an item is clicked, and the click
// threw a TypeError in the main process. Every click now re-checks the window it was built
// for and does nothing when it is gone.
function contextMenuTemplate(win, params) {
  const wc = win && !win.isDestroyed() ? win.webContents : null;
  const live = () => !!(wc && win && !win.isDestroyed() && !wc.isDestroyed());
  const items = [];
  if (params.misspelledWord) {
    if (params.dictionarySuggestions && params.dictionarySuggestions.length) {
      for (const s of params.dictionarySuggestions.slice(0, 5))
        items.push({ label: s, click: () => { if (live()) wc.replaceMisspelling(s); } });
    } else items.push({ label: '(no suggestions)', enabled: false });
    items.push({ type: 'separator' });
    items.push({ label: 'Add to Dictionary', click: () => { if (live()) wc.session.addWordToSpellCheckerDictionary(params.misspelledWord); } });
    items.push({ type: 'separator' });
  }
  if (params.isEditable) {
    items.push({ label: 'Cut', role: 'cut', enabled: params.editFlags.canCut });
    items.push({ label: 'Copy', role: 'copy', enabled: params.editFlags.canCopy });
    items.push({ label: 'Paste', role: 'paste', enabled: params.editFlags.canPaste });
    items.push({ label: 'Select All', role: 'selectAll', enabled: params.editFlags.canSelectAll });
  } else if (params.selectionText) {
    items.push({ label: 'Copy', role: 'copy' });
  }
  if (params.linkURL) {
    if (items.length) items.push({ type: 'separator' });
    items.push({ label: 'Open Link in Browser', click: () => openExternalSafe(params.linkURL, { user: true }) });
    // Electron 44: clipboard.writeText returns a Promise.
    items.push({ label: 'Copy Link', click: () => { Promise.resolve(require('electron').clipboard.writeText(params.linkURL)).catch(() => {}); } });
  }
  if (params.hasImageContents) {
    if (items.length) items.push({ type: 'separator' });
    items.push({ label: 'Copy Image', click: () => { if (live()) wc.copyImageAt(params.x, params.y); } });
    items.push({ label: 'Open Image in Browser', click: () => openExternalSafe(params.srcURL, { user: true }) });
  }
  return items;
}

// ─── App state ───────────────────────────────────────────────────────────────
let mainWindow = null;
let tray = null;
let isQuitting = false;
let saveBoundsTimer = null;
let layoutDirty = false;
let layoutExitAttempted = false;
let layoutWarningsQuiet = false;
let layoutSaveFailed = false;
let connectionGeneration = 0;
let documentGeneration = 0;
let setupOpen = false;
let startHidden = false;
let pendingRestore = false;
// The first main window exists (whenReady has applied the proxy).
let started = false;

function restoreMainWindow() {
  if (wiping || isQuitting) return;
  if (!started && !mainWindow) { pendingRestore = true; return; }
  if (!mainWindow || mainWindow.isDestroyed()) return;
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
}

// Origins the main window treats as "the app" (in-app navigation, popups). Reset
// to the configured server whenever one is loaded — it used to be captured once
// at window creation, so after Change Server the NEW server's links went to the
// system browser while the OLD server stayed trusted until a restart.
let appOrigins = new Set();
// True from the moment WE start loading the app URL until that navigation
// commits or fails, so a server-side redirect of our own load (http->https, a
// path fix-up) is followed instead of being bounced to the browser (blank window).
// See ownRedirectAllowed() for which redirects qualify.
let ownLoadPending = false;
// The configured server URL of that load. Its redirects are judged against it.
let ownLoadUrl = '';
let ownLoadTarget = '';
// Recent renderer-crash timestamps, for the bounded crash-reload below.
let crashTimes = [];
// A crash reload waiting for its delay. Any other load of the app cancels it, so
// a Change Server made during the delay is not undone by a reload of the old URL.
let crashReloadTimer = null;
const CRASH_WINDOW_MS = 2 * 60 * 1000;
const CRASH_RELOAD_DELAYS = [0, 3000, 10000];   // then give up and show the error page

function setAppUrl(u) { appOrigins = new Set(); addAppOrigin(u); }
function addAppOrigin(u) {
  try { const o = new URL(u).origin; if (o && o !== 'null') appOrigins.add(o); } catch {}
}
// Load the server into the main window (the single path for every app load).
function loadApp(raw) {
  if (wiping || isQuitting || !mainWindow || mainWindow.isDestroyed()) return;
  const url = normalizeServerUrl(raw);
  if (!url) { showErrorPage('', SERVER_URL_HELP, 'settings'); return; }
  connectionGeneration++;
  documentGeneration++;
  shownCertChange = null;
  certProblems.clear();
  localPages.delete(mainWindow.webContents);
  setBadge(0);
  if (crashReloadTimer) { clearTimeout(crashReloadTimer); crashReloadTimer = null; }
  cancelAutoRetry();
  if (ownLoadUrl !== url) {
    for (const win of BrowserWindow.getAllWindows()) {
      if (win !== mainWindow && isAppContents(win.webContents)) win.destroy();
    }
  }
  setAppUrl(url);
  ownLoadUrl = url;
  ownLoadTarget = url;
  ownLoadPending = true;
  Promise.resolve(mainWindow.loadURL(url)).catch(() => {});   // failures surface via did-fail-load
}

// May a main-frame redirect of our own load be followed and become "the app"?
// Only when it stays on the configured server: the same origin (a path redirect
// such as /cryptirc -> /cryptirc/, or a hop already accepted), or a move to https
// on the same host (http -> https, or another https port). A downgrade to http
// or a different host (apex -> www, an auth proxy, anything else) is not: that
// page would get the notification/badge bridge and in-app popups.
function ownRedirectAllowed(target) {
  const t = webUrl(target), base = webUrl(ownLoadUrl);
  if (!t || !base || isPasteUrl(t)) return false;
  if (appOrigins.has(t.origin)) return true;
  return t.protocol === 'https:' && t.hostname === base.hostname;
}

// Is this IPC message from one of OUR local chrome pages (the data: setup and
// connection-error pages), sent by the top frame of the expected webContents?
// The preload bridge exists on every page the main window loads — including the
// remote server's — so the channel name alone proves nothing: without this a
// compromised server (or any XSS in the web app) could call changeServer() +
// setupSubmit() and silently repoint and persist the app's server URL.
function fromLocalPage(e, wc, ...kinds) {
  if (wiping || isQuitting) return false;
  try {
    const frame = topFrame(e, wc);
    const page = localPages.get(wc);
    return !!frame && !!page && kinds.includes(page.kind) && isLocalPage(wc, frame.url);
  } catch { return false; }
}

// Exact URL and capability of the last local chrome page for these contents.
const localPages = new WeakMap();
const normUrl = (u) => { try { return new URL(String(u)).href; } catch { return null; } };
const requestUrl = (u) => normUrl(u)?.split('#', 1)[0];
function loadLocalPage(wc, kind, html) {
  const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">`;
  html = html.replace('<head>', '<head>' + csp);
  const url = 'data:text/html;charset=utf-8,' +
    encodeURIComponent(`<!--cryptirc:${kind}--><!--${crypto.randomUUID()}-->` + html);
  localPages.set(wc, { url: normUrl(url), kind });
  return wc.loadURL(url);
}
function isLocalPage(wc, u) {
  const page = wc && localPages.get(wc);
  return !!page && normUrl(u) === page.url;
}

// ─── Branding ────────────────────────────────────────────────────────────────
const TEAL = '#00d4aa';
const TEAL_DK = '#00b894';
const BLUE = '#0099ff';

// ─── Setup prompt (first launch / change server) ─────────────────────────────
function showSetupPrompt(existingUrl) {
  return new Promise((resolve) => {
    const setup = new BrowserWindow({
      width: 480,
      height: 310,
      resizable: false,
      minimizable: false,
      maximizable: false,
      autoHideMenuBar: true,
      show: false,
      title: 'CryptIRC — Server Setup',
      icon: path.join(__dirname, 'icons', 'icon.png'),
      webPreferences: {
        preload: path.join(__dirname, 'preload.js'),
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
        spellcheck: false,
      },
    });
    // The same link/navigation policy as the main window.
    hardenContents(setup.webContents);
    applyContentProtection(setup);

    let done = false;
    // Only the setup window's own page may answer — see fromLocalPage().
    const onUrl = (e, url) => {
      if (!fromLocalPage(e, setup.webContents, 'setup')) { console.error('[ipc] setup-url from a foreign page ignored'); return; }
      const norm = normalizeServerUrl(url);
      if (!norm) {
        console.error('[ipc] setup-url rejected by server URL policy');
        // Say so on the page; a dead Connect button looked like a hang.
        const msg = SERVER_URL_HELP;
        try {
          setup.webContents.executeJavaScript(
            `(function(){var e=document.getElementById('err');if(e)e.textContent=${JSON.stringify(msg)};})()`).catch(() => {});
        } catch {}
        return;
      }
      finish(norm);
    };
    const onQuit = (e) => { if (fromLocalPage(e, setup.webContents, 'setup')) finish(null); };
    function finish(result) {
      if (done) return;
      done = true;
      ipcMain.removeListener('setup-url', onUrl);
      ipcMain.removeListener('setup-quit', onQuit);
      if (!setup.isDestroyed()) { setup.removeAllListeners('closed'); setup.close(); }
      resolve(result);
    }
    ipcMain.on('setup-url', onUrl);
    ipcMain.on('setup-quit', onQuit);
    setup.on('closed', () => finish(null));

    const val = esc(existingUrl || '');
    const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><style>
      *{box-sizing:border-box;margin:0;padding:0}
      body{font-family:system-ui,-apple-system,sans-serif;background:#0a0e13;color:#dce6f2;display:flex;align-items:center;justify-content:center;height:100vh}
      .card{width:100%;padding:32px;display:flex;flex-direction:column;gap:16px}
      h2{font-size:18px;color:${TEAL};font-weight:700}
      p{font-size:13px;color:#8aa0b6;line-height:1.4}
      label{font-size:13px;color:#8aa0b6}
      input{padding:10px 12px;border-radius:8px;border:1px solid #26344a;background:#0f1622;color:#dce6f2;font-size:14px;width:100%;outline:none}
      input:focus{border-color:${TEAL}}
      .btns{display:flex;gap:10px;justify-content:flex-end;margin-top:4px}
      button{padding:9px 24px;border-radius:8px;border:none;cursor:pointer;font-size:13px;font-weight:600}
      .connect{background:${TEAL};color:#04110d}
      .connect:hover{background:${TEAL_DK}}
      .quit{background:#0f1622;color:#8aa0b6;border:1px solid #26344a}
      .quit:hover{background:#16202e}
      .err{color:#ff7a7a;font-size:12px;min-height:16px}
    </style></head><body>
    <div class="card">
      <h2>CryptIRC</h2>
      <p>Enter the URL of your CryptIRC server to connect. ${SERVER_URL_HELP} HTTP is not encrypted.</p>
      <label>Server URL</label>
      <input id="url" value="${val}" placeholder="https://example.com/cryptirc/" spellcheck="false" />
      <div class="err" id="err"></div>
      <div class="btns">
        <button class="quit" id="quitBtn">Quit</button>
        <button class="connect" id="connBtn">Connect</button>
      </div>
    </div>
    <script>
      const urlEl=document.getElementById('url');
      const errEl=document.getElementById('err');
      urlEl.focus(); urlEl.select();
      function submit(){
        const v=urlEl.value.trim();
        if(!v){errEl.textContent='Please enter a URL';return;}
        if(!/^https?:\\/\\//i.test(v)){errEl.textContent='URL must start with http:// or https://';return;}
        window.electronAPI.setupSubmit(v);
      }
      document.getElementById('connBtn').addEventListener('click',submit);
      document.getElementById('quitBtn').addEventListener('click',()=>window.electronAPI.setupQuit());
      urlEl.addEventListener('keydown',e=>{if(e.key==='Enter')submit();});
    </script></body></html>`;

    setup.webContents.once('render-process-gone', () => finish(null));
    loadLocalPage(setup.webContents, 'setup', html).catch(() => finish(null));
    setup.show();
  });
}

// ─── Connection-error page (loaded INTO the secure main window) ──────────────
function loadConfiguredServer(settings = readSettings()) {
  if (wiping || isQuitting) return;
  networkEnabled = settings.kind === 'valid' && proxyReady(settings.config);
  applySpellCheck(networkEnabled ? settings.config : null);
  if (settings.kind === 'valid') {
    // Every load (start, Retry, auto-retry, crash reload, Change Server, recent
    // servers) goes only through the proxy the settings ask for. Retry used to
    // load the server over whatever route the session had after a failed apply.
    if (!proxyReady(settings.config)) { recoverProxy(settings.config); return; }
    const url = settings.config.url || DEFAULT_URL;
    rememberRecent(settings.config, url);
    loadApp(url);
    return;
  }
  showErrorPage(settings.previousUrl || '', settings.kind === 'blocked'
    ? `The saved server address is not allowed. ${SERVER_URL_HELP} Use Change Server to replace it.`
    : 'The saved settings are unreadable. They have not been changed. Restore them and retry, or use Change Server to replace them.', 'settings');
}

function reloadWindow(wc, ignoreCache = false) {
  if (wiping || isQuitting || !wc || wc.isDestroyed()) return;
  const settings = readSettings();
  if (wc === mainWindow?.webContents &&
      (settings.kind !== 'valid' || !proxyReady(settings.config) || !trustedAppDocument(wc.getURL()))) {
    loadConfiguredServer(settings);
  } else if (settings.kind === 'valid' && proxyReady(settings.config) && isAppContents(wc) && inApp(wc.getURL())) {
    if (ignoreCache) wc.reloadIgnoringCache(); else wc.reload();
  }
}

// ─── Automatic retry after a connection failure ──────────────────────────────
// A failed connection (server down, Wi-Fi gone, laptop just woke up) used to
// wait for a click on Retry. Now it retries by itself with a growing delay, and
// at once when the computer wakes up or the network comes back. Certificate,
// settings, redirect and crash pages never retry by themselves.
const RETRY_DELAYS_S = [5, 10, 20, 40, 60];
let retryAttempt = 0;
let retryTimer = null;
let retryGeneration = -1;
let onlineWatch = null;
let lastOnline = true;

// Network-level failures only: net::ERR_* -2…-199 (connection, DNS, proxy,
// timeouts). Not certificate (-200s), HTTP (-300s) or cache (-400s) errors.
const retryableCode = (code) => Number.isInteger(code) && code <= -2 && code > -200;

function cancelAutoRetry() {
  if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
  if (onlineWatch) { clearInterval(onlineWatch); onlineWatch = null; }
  retryGeneration = -1;
}

function scheduleAutoRetry(delayMs) {
  if (retryTimer) clearTimeout(retryTimer);
  const generation = connectionGeneration;
  retryGeneration = generation;
  retryTimer = setTimeout(() => {
    retryTimer = null;
    if (generation !== connectionGeneration || !mainWindow || mainWindow.isDestroyed() || wiping || isQuitting) return;
    const wc = mainWindow.webContents;
    if (!fromOwnErrorPage(wc) || setupOpen || proxyFlowOpen) {
      if (localPages.get(wc)?.kind === 'error') scheduleAutoRetry(1000);
      return;
    }
    retryAttempt++;
    loadConfiguredServer();
  }, delayMs);
  if (!onlineWatch) {
    lastOnline = net.isOnline();
    onlineWatch = setInterval(() => {
      const online = net.isOnline();
      if (online && !lastOnline) retryNow('network is back');
      lastOnline = online;
    }, 3000);
  }
}

// The computer woke up, was unlocked, or the network came back: retry soon
// instead of waiting out the backoff (a short pause lets the network settle).
function retryNow(why) {
  if (retryGeneration !== connectionGeneration || !retryTimer) return;
  console.error(`[retry] ${why}: retrying now`);
  scheduleAutoRetry(2000);
}

// Is the main window showing the connection-error page we loaded?
function fromOwnErrorPage(wc) {
  const page = localPages.get(wc);
  return !!page && page.kind === 'error' && isLocalPage(wc, wc.getURL());
}

function showErrorPage(failedUrl, desc, code, { autoRetry = false } = {}) {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  connectionGeneration++;
  documentGeneration++;
  ownLoadPending = false;
  appOrigins.clear();
  shownCertChange = null;
  certProblems.clear();
  cancelAutoRetry();
  setBadge(0);
  let retryHtml = '';
  if (autoRetry) {
    const delay = RETRY_DELAYS_S[Math.min(retryAttempt, RETRY_DELAYS_S.length - 1)];
    scheduleAutoRetry(delay * 1000);
    retryHtml = `<p class="auto" id="auto">Retrying automatically in <span id="sec">${delay}</span> s…</p>`;
  }
  const proxy = currentProxy();
  const proxyHint = proxy && [-120, -121, -130, -131].includes(code)
    ? `<p>CryptIRC could not reach the proxy at <code>${esc(proxy.host)}:${esc(proxy.port)}</code>. ` +
      'If you use Tor, check that Tor is running, or change the proxy under Options &gt; Proxy.</p>' : '';
  const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><style>
    body{font-family:system-ui;background:#0a0e13;color:#dce6f2;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
    .box{text-align:center;max-width:420px;padding:24px}
    h2{color:#ff7a7a;margin-bottom:12px}
    p{color:#8aa0b6;font-size:14px;line-height:1.5}
    code{background:#0f1622;padding:2px 8px;border-radius:4px;color:${BLUE};word-break:break-all}
    .btns{display:flex;gap:10px;justify-content:center;margin-top:20px}
    button{padding:10px 24px;border-radius:8px;border:none;cursor:pointer;font-size:14px;font-weight:600}
    .retry{background:${TEAL};color:#04110d}
    .retry:hover{background:${TEAL_DK}}
    .change{background:#0f1622;color:#dce6f2;border:1px solid #26344a}
    .change:hover{background:#16202e}
    .auto{margin-top:14px;font-size:13px}
  </style></head><body><div class="box">
    <h2>Connection Failed</h2>
    ${failedUrl ? `<p>Could not connect to:<br><code>${esc(failedUrl)}</code></p>` : ''}
    <p>Error: ${esc(desc)} (${esc(code)})</p>
    ${proxyHint}
    ${retryHtml}
    <div class="btns">
      <button class="change" id="changeBtn">Change Server</button>
      <button class="retry" id="retryBtn">Retry</button>
    </div>
  </div>
  <script>
    document.getElementById('changeBtn').addEventListener('click',()=>window.electronAPI.changeServer());
    document.getElementById('retryBtn').addEventListener('click',()=>window.electronAPI.retryLoad());
    var sec=document.getElementById('sec');
    if(sec){var n=+sec.textContent;var t=setInterval(function(){n--;if(n<=0){clearInterval(t);document.getElementById('auto').textContent='Retrying…';}else sec.textContent=n;},1000);}
  </script></body></html>`;
  const wc = mainWindow.webContents;
  const loading = loadLocalPage(wc, 'error', html);
  const page = localPages.get(wc);
  loading.catch(() => {
    if (localPages.get(wc) === page) { localPages.delete(wc); cancelAutoRetry(); }
  });
}

// ─── LAN certificates: trust on first use, then pinned ───────────────────────
// A LAN/local server (isLocalOrLan) may present a certificate no authority
// vouches for (the installer's self-signed one). Accepting every such
// certificate let anyone on the LAN path impersonate the server: replace the
// web app, then read the login, the vault passphrase and every message. Now:
//  - first connection to a host:port: the user is shown the certificate and
//    decides; "Trust" pins it (cert-pins.json next to config.json);
//  - later connections: only the pinned certificate (same public key) is
//    accepted, silently; anything else is refused with a page that explains it
//    and offers a deliberate, confirmed re-trust of the certificate shown there;
//  - if no pin exists, including after upgrades, first use always asks;
//  - the exception exists only for the configured server (appOrigins: its
//    origin plus an accepted same-host https redirect of it) and only in the
//    app's own windows (the main window and windows it opened). Any other
//    LAN host, and any other webContents, gets Chromium's default: refused.
//    So a link or image in chat pointing at https://192.168.1.1/ is never
//    accepted, and never prompts; a pin of a server you no longer use is inert;
//  - only the page itself (a main-frame load) can raise the prompt.
function setPin(store, key, id) {
  if (store.kind === 'damaged') return false;
  const pins = Object.assign(Object.create(null), store.pins);
  pins[key] = certpin.pinRecord(id);
  return saveConfig(PIN_FILE, { version: store.version, pins });
}

// The last certificate problem per host:port, so the failed load it causes shows
// a page that says what happened instead of a bare net::ERR_CERT_… code.
const certProblems = new Map();
// The certificate-changed page currently shown: what its re-trust would pin.
let shownCertChange = null;
// Open first-use prompts, so the parallel requests of one load ask once.
const certPrompts = new Map();
// The app's own webContents: the main window's and those of windows it opened.
const appContents = new WeakSet();
const isAppContents = (wc) => { try { return !!wc && !wc.isDestroyed() && appContents.has(wc); } catch { return false; } };
// Is this request for the configured server (wss:/ws: count as https:/http:)?
function isAppOriginUrl(u) {
  try {
    const x = new URL(u);
    if (x.protocol === 'wss:') x.protocol = 'https:'; else if (x.protocol === 'ws:') x.protocol = 'http:';
    return appOrigins.has(x.origin);
  } catch { return false; }
}

function certErrorText(error, key) {
  switch (error) {
    case 'net::ERR_CERT_AUTHORITY_INVALID': return 'is not issued by a certificate authority this computer trusts (for example, it is self-signed)';
    case 'net::ERR_CERT_COMMON_NAME_INVALID': return `was issued for a different name than ${certpin.keyHost(key)}`;
    case 'net::ERR_CERT_DATE_INVALID': return 'has expired or is not valid yet';
    default: return `could not be verified (${error})`;
  }
}
const fmtDate = (sec) => { try { return sec ? new Date(sec * 1000).toISOString().slice(0, 10) : 'unknown'; } catch { return 'unknown'; } };
const dialogParent = () => (mainWindow && !mainWindow.isDestroyed() && mainWindow.isVisible()) ? mainWindow : null;
function showBox(opts) {
  const parent = dialogParent();
  return parent ? dialog.showMessageBox(parent, opts) : dialog.showMessageBox(opts);
}

function askFirstUse(key, id, error) {
  const pk = `${connectionGeneration}|${key}|${id.sha256}`;
  if (certPrompts.has(pk)) return certPrompts.get(pk);
  const p = showBox({
    type: 'warning',
    buttons: ['Trust and connect', 'Cancel'],
    defaultId: 1,
    cancelId: 1,
    noLink: true,
    title: 'Unverified server certificate',
    message: `Do you trust the certificate of ${key}?`,
    // The fingerprint (computed here) comes first; text taken from the
    // certificate (subject, issuer) only after it, stripped of control and bidi
    // characters and capped, so it cannot fake lines such as a fingerprint.
    detail:
      `SHA-256 fingerprint:\n${id.sha256}\n\n` +
      `This server's certificate ${certErrorText(error, key)}. That is normal for a CryptIRC server ` +
      'on your own network or computer that uses a self-signed certificate.\n\n' +
      `Certificate for: ${certpin.cleanText(id.subject) || '(no name)'}\n` +
      `Issued by: ${certpin.cleanText(id.issuer) || '(no name)'}\n` +
      `Valid until: ${fmtDate(id.validExpiry)}\n\n` +
      'Continue only if this is your server. To check, compare the fingerprint with the one the server ' +
      'shows for its certificate, e.g. `openssl x509 -in /etc/caddy/selfsigned/cert.pem -noout -fingerprint -sha256` ' +
      '(the path the CryptIRC installer uses).\n\n' +
      `If you trust it, CryptIRC remembers this certificate for ${key} and refuses to connect if the server ` +
      'ever presents a different one.',
  }).then((r) => r && r.response === 0, () => false)
    .finally(() => certPrompts.delete(pk));
  certPrompts.set(pk, p);
  return p;
}

// Decide one certificate error for a LAN/local host. Resolves true to accept.
async function checkLanCert(wc, url, error, cert, isMainFrame) {
  const generation = connectionGeneration;
  const key = certpin.hostKey(url);
  const id = certpin.certIdentity(cert);
  if (!key || !id.sha256) return false;
  const store = certpin.loadStore(PIN_FILE);
  const refuse = (kind, pin) => {
    certProblems.set(key, { kind, key, id, pin, at: Date.now() });
    if (!isMainFrame) showCertProblemForRunningApp(key, url);
    return false;
  };
  if (store.kind === 'damaged') return refuse('store-damaged');
  const pin = store.pins[key];
  if (pin) {
    // A reissued leaf with the same trusted key is not a new trust decision.
    if (certpin.matchPin(pin, id)) return true;
    return refuse('changed', pin);
  }
  if (!isMainFrame) return false;
  const accepted = await askFirstUse(key, id, error);
  if (wiping || isQuitting || generation !== connectionGeneration || !isAppContents(wc) || !isAppOriginUrl(url)) return false;
  if (!accepted) return refuse('declined');
  // Re-read after the dialog in case the user restored pins, or another prompt
  // saved a pin. Do not replace an unreadable file or a newly remembered key.
  const current = certpin.loadStore(PIN_FILE);
  if (current.kind === 'damaged') return refuse('store-damaged');
  const remembered = current.pins[key];
  if (remembered) return certpin.matchPin(remembered, id) || refuse('changed', remembered);
  return setPin(current, key, id) || refuse('save-failed');
}

// Refusing a subsequent TLS request (for example a reconnect) must leave a
// useful, local recovery page, but only while the expected app is running.
function showCertProblemForRunningApp(key, url) {
  const win = mainWindow;
  if (!win || win.isDestroyed() || !isAppOriginUrl(url) || !trustedAppDocument(win.webContents.getURL())) return;
  const now = Date.now();
  const generation = connectionGeneration;
  if (lastRunningAppCertPage.key === key && lastRunningAppCertPage.generation === generation &&
      now - lastRunningAppCertPage.at < 10000) return;
  lastRunningAppCertPage = { key, generation, at: now };
  setImmediate(() => {
    if (generation !== connectionGeneration || mainWindow !== win || win.isDestroyed() ||
        !isAppOriginUrl(url) || !trustedAppDocument(win.webContents.getURL())) return;
    const problem = certProblems.get(key);
    if (problem) {
      certProblems.delete(key);
      showCertPage(url, problem);
    }
  });
}
let lastRunningAppCertPage = { key: '', generation: -1, at: 0 };

// The failed main-frame load was caused by a certificate decision: say so.
// Only for certificate failures (net::ERR_CERT_* is -200…-299; a refused
// certificate can also surface as ERR_INSECURE_RESPONSE, -501); a server that is
// simply down still gets the ordinary connection-error page.
function certPageFor(failedUrl, code) {
  if (!((code <= -200 && code > -300) || code === -501)) return false;
  const key = certpin.hostKey(failedUrl);
  const p = key && certProblems.get(key);
  if (!p || Date.now() - p.at > 60000) return false;
  certProblems.delete(key);
  showCertPage(failedUrl, p);
  return true;
}

function showCertPage(failedUrl, p) {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  connectionGeneration++;
  documentGeneration++;
  ownLoadPending = false;
  cancelAutoRetry();
  setBadge(0);
  const changed = p.kind === 'changed';
  shownCertChange = changed ? { url: failedUrl, key: p.key, pin: p.pin, id: p.id } : null;
  const body = changed
    ? `<h2>Server certificate changed</h2>
      <p><code>${esc(p.key)}</code> presented a different certificate from the one CryptIRC remembered for it,
      so the connection was refused.</p>
      <p>This happens when the server's certificate was regenerated (a reinstall, a new self-signed certificate).
      It can also mean that someone on your network is impersonating the server to capture your password,
      vault passphrase and messages.</p>
      <table>
        <tr><td>Remembered</td><td><code>${esc(p.pin.sha256 || '?')}</code><br><span>${esc(certpin.cleanText(p.pin.subject))}${p.pin.pinnedAt ? ' · trusted ' + esc(String(p.pin.pinnedAt).slice(0, 10)) : ''}</span></td></tr>
        <tr><td>Presented now</td><td><code>${esc(p.id.sha256)}</code><br><span>${esc(certpin.cleanText(p.id.subject))} · valid until ${esc(fmtDate(p.id.validExpiry))}</span></td></tr>
      </table>
      <p>Trust the new certificate only if you changed it yourself and its fingerprint matches the one on the
      server (e.g. <code>openssl x509 -in /etc/caddy/selfsigned/cert.pem -noout -fingerprint -sha256</code>).
      A server that renews its certificate by itself (Caddy's <code>tls internal</code>) changes it every few hours:
      install its root certificate on this computer instead, and no exception is needed.</p>`
    : p.kind === 'store-damaged'
      ? `<h2>Certificate pins could not be read</h2>
        <p>CryptIRC did not connect or change your saved certificate pins.</p>
        <p>Restore a known-good copy of <code>${esc(PIN_FILE)}</code>, then retry. You can also use Change Server to connect to an HTTPS server your computer already trusts.</p>`
    : p.kind === 'stale'
      ? '<h2>Certificate trust changed while the dialog was open</h2><p>No certificate was saved. Retry to review the current certificate and remembered trust.</p>'
    : p.kind === 'save-failed'
      ? '<h2>Certificate was not saved</h2><p>CryptIRC did not connect. Check that its settings directory is writable, then retry.</p>'
      : `<h2>Certificate not trusted</h2>
      <p>You chose not to trust the certificate of <code>${esc(p.key)}</code>
      (SHA-256 <code>${esc(p.id.sha256)}</code>), so CryptIRC did not connect.</p>
      <p>Retry to see the question again, or change the server.</p>`;
  const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><style>
    body{font-family:system-ui;background:#0a0e13;color:#dce6f2;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
    .box{max-width:620px;padding:24px}
    h2{color:#ff7a7a;margin-bottom:12px;text-align:center}
    p{color:#8aa0b6;font-size:14px;line-height:1.5}
    code{background:#0f1622;padding:2px 6px;border-radius:4px;color:${BLUE};word-break:break-all}
    table{border-collapse:collapse;margin:12px 0;font-size:13px;width:100%}
    td{padding:6px 8px;vertical-align:top;color:#8aa0b6;border-top:1px solid #26344a}
    td:first-child{white-space:nowrap;color:#dce6f2}
    td span{font-size:12px}
    .btns{display:flex;gap:10px;justify-content:center;margin-top:20px;flex-wrap:wrap}
    button{padding:10px 20px;border-radius:8px;border:none;cursor:pointer;font-size:14px;font-weight:600}
    .retry{background:${TEAL};color:#04110d}
    .retry:hover{background:${TEAL_DK}}
    .change{background:#0f1622;color:#dce6f2;border:1px solid #26344a}
    .change:hover{background:#16202e}
    .retrust{background:#0f1622;color:#ff7a7a;border:1px solid #5a2a2a}
  </style></head><body><div class="box">
    ${body}
    <div class="btns">
      <button class="change" id="changeBtn">Change Server</button>
      ${changed ? '<button class="retrust" id="retrustBtn">Trust the new certificate…</button>' : ''}
      <button class="retry" id="retryBtn">Retry</button>
    </div>
  </div>
  <script>
    document.getElementById('changeBtn').addEventListener('click',()=>window.electronAPI.changeServer());
    document.getElementById('retryBtn').addEventListener('click',()=>window.electronAPI.retryLoad());
    var rt=document.getElementById('retrustBtn');
    if(rt)rt.addEventListener('click',()=>window.electronAPI.retrustCert());
  </script></body></html>`;
  loadLocalPage(mainWindow.webContents, changed ? 'cert-changed' : 'error', html).catch(() => {});
}

// "Trust the new certificate…" on the certificate-changed page. A second,
// explicit confirmation, and it pins exactly the certificate shown on that page
// (never whatever the next connection happens to present).
async function retrustFlow(wc) {
  const c = shownCertChange;
  if (!c) return;
  const r = await showBox({
    type: 'warning',
    buttons: ['Trust new certificate', 'Cancel'],
    defaultId: 1,
    cancelId: 1,
    noLink: true,
    title: 'Replace the remembered certificate?',
    message: `Trust the new certificate of ${c.key}?`,
    detail:
      'Only do this if you changed the server\'s certificate yourself and the new fingerprint matches the one on the server.\n\n' +
      `Remembered: ${c.pin.sha256}\nNew: ${c.id.sha256}`,
  }).catch(() => null);
  if (!r || r.response !== 0 || wiping || isQuitting || shownCertChange !== c ||
      wc.isDestroyed() || !isLocalPage(wc, wc.getURL())) return;
  const current = certpin.loadStore(PIN_FILE);
  if (current.kind === 'damaged') { showCertPage(c.url, { kind: 'store-damaged' }); return; }
  const remembered = current.pins[c.key];
  if (!remembered || ['spki', 'sha256', 'pinnedAt'].some((field) => remembered[field] !== c.pin[field])) {
    showCertPage(c.url, { kind: 'stale' });
    return;
  }
  if (!setPin(current, c.key, c.id)) {
    await showBox({ type: 'error', message: 'The new certificate could not be saved. No trust settings were changed.' });
    return;
  }
  const generation = connectionGeneration;
  shownCertChange = null;
  console.error(`[cert] ${c.key}: re-trusted, now pinned ${c.id.sha256}`);
  // Start over on fresh connections, verified against the new pin.
  try { if (mainWindow && !mainWindow.isDestroyed()) await mainWindow.webContents.session.closeAllConnections(); } catch {}
  if (generation !== connectionGeneration || wc.isDestroyed() || !isLocalPage(wc, wc.getURL())) return;
  crashTimes = [];
  loadConfiguredServer();
}

// ─── Navigation policy ───────────────────────────────────────────────────────
// Same-origin pages stay in-app; everything else opens in the system browser.
// Pastes are user-supplied content (an HTML paste is a runnable page), so they
// always open externally — they must never get a top-level Electron window with
// the electronAPI preload bridge.
// Reads the CURRENT app origins on every call, so Change Server takes effect
// without re-hardening (and for windows opened before the change).
const inApp = (u) => { const url = webUrl(u); return !!url && appOrigins.has(url.origin) && !isPasteUrl(url); };
// During navigation or while local chrome owns the document, the previous page
// is not allowed to keep using the native bridge or session permissions.
const trustedAppDocument = (u) => !wiping && !isQuitting && !ownLoadPending && mainWindow && !mainWindow.isDestroyed() &&
  !localPages.has(mainWindow.webContents) && inApp(u);

// Apply the policy to a webContents and, recursively, to every window it opens
// (detached channel windows included) — child windows otherwise get no guards.
function hardenContents(wc) {
  const isWebPage = () => !wiping && !isQuitting && isAppContents(wc) && inApp(wc.getURL()) &&
    (wc !== mainWindow?.webContents || trustedAppDocument(wc.getURL()));
  wc.on('will-prevent-unload', (e) => {
    if (isQuitting || ownLoadPending || localPages.has(wc)) e.preventDefault();
  });
  wc.setWindowOpenHandler(({ url: linkUrl }) => {
    if (!isWebPage()) return { action: 'deny' };
    if (!inApp(linkUrl)) { openExternalSafe(linkUrl); return { action: 'deny' }; }
    return { action: 'allow', overrideBrowserWindowOptions: {
      show: false,
      webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true },
    } };
  });
  const guardNav = (e, navUrl = e.url) => {
    if (!isWebPage()) { e.preventDefault(); return; }
    if (!inApp(navUrl)) { e.preventDefault(); openExternalSafe(navUrl); }
  };
  wc.on('will-navigate', guardNav);
  const isAppPaste = (raw) => {
    const url = webUrl(raw);
    return !!url && appOrigins.has(url.origin) && isPasteUrl(url);
  };
  wc.on('will-frame-navigate', (e) => {
    if (!e.isMainFrame && isAppPaste(e.url)) e.preventDefault();
  });
  wc.on('will-redirect', (e, navUrl, isInPlace, isMainFrameArg) => {
    navUrl = e.url ?? navUrl;
    const isMainFrame = (e && typeof e.isMainFrame === 'boolean') ? e.isMainFrame : !!isMainFrameArg;
    // A redirect of the configured URL that WE asked the main window to load
    // and that stays on that server (http->https as in the INSTALL.md nginx
    // example, /cryptirc -> /cryptirc/) is the server itself: follow it and treat
    // the final origin as the app too. Bouncing it to the system browser left an
    // empty window, because the resulting ERR_ABORTED is (rightly) not an error.
    if (isMainFrame && !e.initiator && ownLoadPending && mainWindow && !mainWindow.isDestroyed() && wc === mainWindow.webContents) {
      if (ownRedirectAllowed(navUrl)) { ownLoadTarget = navUrl; setAppUrl(navUrl); return; }
      // Anything else is refused with a clear page instead of a blank window.
      e.preventDefault();
      const from = ownLoadUrl;
      const generation = connectionGeneration;
      setImmediate(() => {
        if (generation === connectionGeneration) showErrorPage(from,
          'The server redirected away from its approved address. If that is your server, use Change Server to enter the new HTTPS address directly', 'redirect');
      });
      return;
    }
    // Any other main-frame redirect is the server's doing, not a click: a
    // redirect off the app's origin is blocked, never handed to the OS.
    if (!isMainFrame) { if (isAppPaste(navUrl)) e.preventDefault(); return; }
    if (inApp(navUrl)) return;
    e.preventDefault();
    const target = webUrl(navUrl);
    if (target && appOrigins.has(target.origin)) openExternalSafe(target.href);   // a same-origin paste
  });
  wc.on('did-create-window', (child) => {
    // A window the app opened is the app too (for the LAN certificate check).
    if (appContents.has(wc)) appContents.add(child.webContents);
    hardenContents(child.webContents);
    applyContentProtection(child);
    child.show();
  });
}

// Downloads open a save dialog each, so a page could stack them. Only files the
// configured server serves (every redirect hop included) may download, and at
// most 3 per 30 seconds, 1 per second; anything else is cancelled.
const guardedSessions = new WeakSet();
const downloadAllowedNow = rateLimiter({ minGapMs: 1000, burst: 3, windowMs: 30 * 1000 });
function guardDownloads(ses) {
  if (guardedSessions.has(ses)) return;   // createWindow can run again (macOS activate)
  guardedSessions.add(ses);
  ses.on('will-download', (e, item, wc) => {
    let chain;
    try { chain = item.getURLChain(); } catch { chain = []; }
    if (!chain || !chain.length) { try { chain = [item.getURL()]; } catch { chain = []; } }
    if (isAppContents(wc) && trustedAppDocument(wc.getURL()) && networkEnabled &&
        downloadAllowed(chain, (origin) => appOrigins.has(origin)) && downloadAllowedNow()) return;
    e.preventDefault();
    console.error('[download] blocked:', certpin.cleanText(chain.at(-1) || '', 200));
  });
}

// ─── Main window ─────────────────────────────────────────────────────────────
function createWindow(settings) {
  const cfg = settings.config;
  const saved = cfg.bounds || {};
  // Started at login with --hidden: stay in the tray (shown later if there is none).
  const hidden = startHidden && pref(cfg, 'closeToTray');
  // Set the session state before construction can initialize a spell checker.
  applySpellCheck(settings.kind === 'valid' ? cfg : null);
  mainWindow = new BrowserWindow({
    width: saved.width || 1200,
    height: saved.height || 800,
    x: saved.x,
    y: saved.y,
    minWidth: 400,
    minHeight: 300,
    show: false,
    title: 'CryptIRC',
    icon: path.join(__dirname, 'icons', 'icon.png'),
    autoHideMenuBar: true,
    backgroundColor: '#080b11',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: true,
    },
  });
  applyContentProtection(mainWindow);
  // Maximizing shows the window, so one started hidden is maximized when it is
  // first shown (it used to come back from the tray unmaximized).
  if (cfg.isMaximized) {
    if (!hidden) mainWindow.maximize();
    else { const win = mainWindow; win.once('show', () => { if (!win.isDestroyed()) win.maximize(); }); }
  }
  if (!hidden) mainWindow.show();

  const wc = mainWindow.webContents;
  const expectedContents = () => mainWindow && !mainWindow.isDestroyed() ? mainWindow.webContents : null;
  wc.session.setPermissionRequestHandler((sender, permission, cb, details) => {
    cb(allowPermission(sender, expectedContents(), permission, details, trustedAppDocument));
  });
  wc.session.setPermissionCheckHandler((sender, permission, origin, details) => (
    typeof origin === 'string' && allowPermission(sender, expectedContents(), permission, details, trustedAppDocument, origin)
  ));
  wc.session.setDevicePermissionHandler(() => false);
  guardDownloads(wc.session);

  // Connection error → show the error page IN this window (keeps tray/close
  // wiring intact). Ignore subframe failures and benign aborts (ERR_ABORTED).
  mainWindow.webContents.on('did-fail-load', (e, code, desc, failedUrl, isMainFrame) => {
    if (!isMainFrame || code === -3 || wiping || isQuitting || localPages.has(wc)) return;
    if (ownLoadPending && failedUrl && requestUrl(failedUrl) !== requestUrl(ownLoadTarget)) return;
    if (certPageFor(failedUrl, code)) return;   // a refused/declined LAN certificate: explain it
    showErrorPage(failedUrl, desc, code, { autoRetry: retryableCode(code) });
  });
  // The navigation committed (redirects are over): later redirects are the
  // page's own and go through the normal same-origin policy.
  wc.on('did-navigate', (e, url) => {
    url = e.url ?? url;
    if ((ownLoadPending && requestUrl(url) !== requestUrl(ownLoadTarget)) ||
        (localPages.has(wc) && !isLocalPage(wc, url))) return;
    ownLoadPending = false;
    documentGeneration++;
    if (!isLocalPage(wc, url)) {
      localPages.delete(wc);
      shownCertChange = null;
      if (inApp(url)) retryAttempt = 0;   // connected: the next failure starts the backoff over
    }
  });
  wc.on('did-navigate-in-page', (e, url, isMainFrame) => {
    if ((e.isMainFrame ?? isMainFrame) && ownLoadPending &&
        !e.initiator && normUrl(e.url ?? url) === normUrl(ownLoadTarget)) {
      ownLoadPending = false;
      retryAttempt = 0;
    }
  });

  // Restore zoom, then persist it on change. The saved level is read on each
  // load: the one captured at window creation undid later zoom changes on
  // every reload (Retry, crash reload, Change Server).
  wc.on('did-finish-load', () => {
    const zoom = layoutDirty ? null : currentPrefs().zoomLevel;
    if (typeof zoom === 'number' && !wc.isDestroyed()) wc.setZoomLevel(zoom);
  });
  mainWindow.webContents.on('zoom-changed', () => persistBounds());

  // External links / foreign navigation open in the browser (see hardenContents).
  appContents.add(mainWindow.webContents);
  hardenContents(mainWindow.webContents);

  // The proxy was applied before this window existed (see whenReady); if that
  // failed, nothing is loaded at all.
  if (proxyState !== 'applied') {
    showErrorPage('', 'The proxy setting could not be applied, so nothing was loaded. Change it under Options > Proxy, then restart CryptIRC', 'proxy');
  } else loadConfiguredServer(settings);

  // Persist window bounds (debounced).
  const onBoundsChange = () => persistBounds();
  mainWindow.on('resize', onBoundsChange);
  mainWindow.on('move', onBoundsChange);
  mainWindow.on('maximize', onBoundsChange);
  mainWindow.on('unmaximize', onBoundsChange);

  // Close to tray only where a constructed tray is a usable UI assumption.
  mainWindow.on('close', (e) => {
    if (isQuitting) flushBoundsBeforeExit();
    else flushBounds(mainWindow);
    // Close to tray (Options > Close to Tray, on by default). Linux tray objects
    // do not tell us whether the desktop displays the icon, so the first time
    // a notification says where the app went; the show/hide shortcut and
    // launching CryptIRC again also bring the window back.
    if (!isQuitting && tray && !tray.isDestroyed() && pref(currentPrefs(), 'closeToTray')) {
      e.preventDefault(); mainWindow.hide();
      trayHintOnce();
    }
  });
  // A query may be canceled by Windows or another app. Commit to quitting
  // only when Windows confirms the session is ending.
  if (process.platform === 'win32') {
    mainWindow.on('query-session-end', () => {
      // Electron does not expose a cancellation event. Stay quiet for this
      // window, but leave normal saves and close-to-tray available if canceled.
      layoutWarningsQuiet = true;
      clearTimeout(saveBoundsTimer);
      saveBoundsTimer = null;
    });
    mainWindow.on('session-end', () => {
      isQuitting = true;
      flushBoundsBeforeExit();
    });
  }
  mainWindow.on('closed', () => {
    mainWindow = null;
    cancelAutoRetry();
    clearTimeout(crashReloadTimer);
    crashReloadTimer = null;
  });
  const win = mainWindow;
  win.on('focus', () => win.flashFrame(false));

  // Flash + badge on unread/mention via the page title.
  mainWindow.webContents.on('page-title-updated', (e, title) => {
    if (!appFrameOrigin({ sender: wc, senderFrame: wc.mainFrame }, wc, trustedAppDocument)) return;
    if (title.includes('*') && !isDnd()) mainWindow.flashFrame(true);
    const m = title.match(/[([](\d+)[)\]]/);
    setBadge(m ? Math.min(Number(m[1]), 9999) : 0);
  });

  // Right-click context menu with spell-check suggestions (template: contextMenuTemplate).
  mainWindow.webContents.on('context-menu', (e, params) => {
    const items = contextMenuTemplate(mainWindow, params);
    if (items.length && mainWindow && !mainWindow.isDestroyed()) Menu.buildFromTemplate(items).popup({ window: mainWindow });
  });

  // ── Freeze / crash recovery ────────────────────────────────────────────────
  // Over a very long session the page can hang or its renderer can die. Rather
  // than make the user kill and relaunch the whole app, detect it and recover by
  // reloading just the window (the IRC connections live server-side, so nothing
  // is lost). A non-blocking dialog is used so the main process never stalls.
  let unresponsivePromptOpen = false;
  mainWindow.on('unresponsive', () => {
    if (unresponsivePromptOpen || !mainWindow || mainWindow.isDestroyed()) return;
    const generation = documentGeneration;
    unresponsivePromptOpen = true;
    dialog.showMessageBox(mainWindow, {
      type: 'warning',
      buttons: ['Reload', 'Keep waiting'],
      defaultId: 0,
      cancelId: 1,
      title: 'CryptIRC is not responding',
      message: 'CryptIRC has stopped responding.',
      detail: 'Reload the window to recover — you stay connected on the server. Or keep waiting if it is just busy.',
    }).then(({ response }) => {
      unresponsivePromptOpen = false;
      if (response === 0 && generation === documentGeneration) reloadWindow(wc);
    }).catch(() => { unresponsivePromptOpen = false; });
  });

  // If the renderer process actually goes away (crash / OOM / killed), reload it
  // instead of leaving a blank, dead window — but with a limit: a page that
  // crashes on load used to be reloaded forever, pinning a CPU. Up to three
  // reloads (immediately, then after 3 s and 10 s) per two minutes; after that
  // the error page is shown and its Retry button starts over. A clean exit is
  // normal.
  mainWindow.webContents.on('render-process-gone', (e, details) => {
    if (!mainWindow || mainWindow.isDestroyed()) return;
    const reason = (details && details.reason) || 'unknown';
    if (reason === 'clean-exit') return;
    console.error('[render-process-gone]', reason);
    const now = Date.now();
    crashTimes = crashTimes.filter((t) => now - t < CRASH_WINDOW_MS);
    crashTimes.push(now);
    if (crashReloadTimer) { clearTimeout(crashReloadTimer); crashReloadTimer = null; }
    if (crashTimes.length > CRASH_RELOAD_DELAYS.length) {
      showErrorPage(ownLoadUrl, 'The page keeps crashing, so automatic reloading was stopped', reason);
      return;
    }
    crashReloadTimer = setTimeout(() => {
      crashReloadTimer = null;
      // The server is read when the reload happens, not when the crash did.
      loadConfiguredServer();
    }, CRASH_RELOAD_DELAYS[crashTimes.length - 1]);
  });
}

function persistBounds() {
  const win = mainWindow;
  layoutDirty = true;
  if (saveBoundsTimer) clearTimeout(saveBoundsTimer);
  saveBoundsTimer = setTimeout(() => flushBounds(win, true), 400);
}

function flushBoundsBeforeExit() {
  if (layoutExitAttempted) return;
  layoutExitAttempted = true;
  flushBounds(mainWindow);
}

function flushBounds(win, warn = false) {
  if (!win || win !== mainWindow || win.isDestroyed()) return;
  clearTimeout(saveBoundsTimer);
  saveBoundsTimer = null;
  if (!layoutDirty) return;
  const settings = readSettings();
  if (settings.kind !== 'valid') return;
  const cfg = settings.config;
  cfg.isMaximized = win.isMaximized();
  if (!cfg.isMaximized) cfg.bounds = win.getBounds();
  try { cfg.zoomLevel = win.webContents.getZoomLevel(); } catch {}
  if (saveConfig(CONFIG_FILE, cfg)) { layoutDirty = false; layoutSaveFailed = false; return; }
  // A resize burst must not spawn repeated dialogs. During close/shutdown the
  // atomic writer logs failures, but nothing blocks the lifecycle for a dialog.
  if (warn && !layoutSaveFailed && !layoutWarningsQuiet && !isQuitting && win.isVisible()) {
    layoutSaveFailed = true;
    dialog.showMessageBox(win, {
      type: 'warning', title: 'Window layout was not saved',
      message: 'CryptIRC could not save the window layout.',
      detail: 'Your existing settings were not replaced. Check that the settings directory is writable.',
    }).catch(() => {});
  }
}

// ─── Unread indicator: dock/launcher badge, tray icon, Windows taskbar ───────
let unreadNow = 0;
function setBadge(n) {
  const count = unreadCount(n);
  // Unchanged: the page reports its count often, and each update reads the
  // settings twice (tooltip) and swaps the tray image.
  if (count === null || count === unreadNow) return;
  unreadNow = count;
  try { app.setBadgeCount(count); } catch {}
  updateTrayState();
}

const iconFile = (name) => path.join(__dirname, 'icons', name);
let trayImages = null;
function loadTrayImages() {
  const load = (name) => {
    const img = nativeImage.createFromPath(iconFile(name));
    return img.isEmpty() ? img : img.resize({ width: 16, height: 16, quality: 'best' });
  };
  trayImages = { normal: load('icon.png'), unread: load('tray-unread.png'), overlay: nativeImage.createFromPath(iconFile('overlay-dot.png')) };
  if (trayImages.unread.isEmpty()) trayImages.unread = trayImages.normal;
  return trayImages;
}

function trayTooltip() {
  const parts = ['CryptIRC'];
  if (unreadNow > 0) parts.push(`${unreadNow} unread`);
  if (isDnd()) parts.push('Do Not Disturb');
  if (currentProxy()) parts.push('via proxy');
  return parts.join(' — ');
}

function updateTrayState() {
  if (tray && !tray.isDestroyed() && trayImages) {
    try {
      tray.setImage(unreadNow > 0 ? trayImages.unread : trayImages.normal);
      tray.setToolTip(trayTooltip());
    } catch {}
  }
  if (process.platform === 'win32' && mainWindow && !mainWindow.isDestroyed() && trayImages) {
    try {
      if (unreadNow > 0 && !trayImages.overlay.isEmpty()) mainWindow.setOverlayIcon(trayImages.overlay, `${unreadNow} unread`);
      else mainWindow.setOverlayIcon(null, '');
    } catch {}
  }
}

// ─── Do Not Disturb (tray / Options menu) ─────────────────────────────────────
// Silences desktop notifications and window flashing; the unread count still
// updates. Survives a restart; ends by itself at its end time.
let dndTimer = null;
function dndValue() { return pref(currentPrefs(), 'dndUntil') || 0; }
function isDnd() { return dndActive(dndValue()); }
function setDnd(until) {
  if (!updateConfig((c) => { if (until) c.dndUntil = until; else delete c.dndUntil; })) return;
  if (until && mainWindow && !mainWindow.isDestroyed()) mainWindow.flashFrame(false);
  scheduleDndEnd();
  refreshMenus();
}
function scheduleDndEnd() {
  if (dndTimer) { clearTimeout(dndTimer); dndTimer = null; }
  const until = dndValue();
  if (until > Date.now()) {
    // setTimeout caps at ~24.8 days; re-arm until the end is reached.
    dndTimer = setTimeout(() => { dndTimer = null; scheduleDndEnd(); refreshMenus(); },
      Math.min(until - Date.now() + 500, 0x7fffffff));
  }
}
function dndLabel() {
  const until = dndValue();
  if (until === -1) return 'On until you turn it off';
  if (!dndActive(until)) return 'Off';
  const d = new Date(until);
  const sameDay = d.toDateString() === new Date().toDateString();
  return `On until ${sameDay ? '' : d.toLocaleDateString([], { weekday: 'short' }) + ' '}${d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
}
function dndMenu() {
  const now = () => Date.now();
  return [
    { label: dndLabel(), enabled: false },
    { type: 'separator' },
    { label: 'For 1 Hour', click: () => setDnd(now() + 60 * 60 * 1000) },
    { label: 'For 8 Hours', click: () => setDnd(now() + 8 * 60 * 60 * 1000) },
    { label: 'Until Next 8:00 AM', click: () => setDnd(nextMorning(now())) },
    { label: 'Until I Turn It Off', click: () => setDnd(-1) },
    { type: 'separator' },
    { label: 'Turn Off', enabled: isDnd(), click: () => setDnd(0) },
  ];
}

// The first time the window closes to the tray, say where it went.
let trayHintShownNow = false;
function trayHintOnce() {
  if (trayHintShownNow || pref(currentPrefs(), 'trayHintShown') || isDnd() || !Notification.isSupported()) return;
  trayHintShownNow = true;   // once per run even when the settings cannot be saved
  updateConfigQuietly((c) => { c.trayHintShown = true; });
  try {
    const n = new Notification({ title: 'CryptIRC is still running',
      // Name the shortcut only when it actually works (it can be off, or taken).
      body: `It stays in the tray. ${shortcutRegistered ? `Press ${SHORTCUT_LABEL} or click` : 'Click'} the tray icon to bring it back. Quit from the tray menu.`,
      icon: iconFile('icon.png'), silent: true });
    n.on('click', restoreMainWindow);
    n.show();
  } catch {}
}

// ─── Show/hide shortcut (global) ──────────────────────────────────────────────
const SHORTCUT = 'CommandOrControl+Alt+C';
const SHORTCUT_LABEL = process.platform === 'darwin' ? 'Cmd+Option+C' : 'Ctrl+Alt+C';
let shortcutRegistered = false;
function toggleMainWindow() {
  if (wiping || isQuitting || !mainWindow || mainWindow.isDestroyed()) return;
  if (mainWindow.isVisible() && !mainWindow.isMinimized() && mainWindow.isFocused()) {
    if (tray && !tray.isDestroyed() && pref(currentPrefs(), 'closeToTray')) mainWindow.hide();
    else mainWindow.minimize();
  } else restoreMainWindow();
}
function applyGlobalShortcut({ announce = false } = {}) {
  if (shortcutRegistered) { try { globalShortcut.unregister(SHORTCUT); } catch {} shortcutRegistered = false; }
  if (!pref(currentPrefs(), 'globalShortcut')) return;
  try { shortcutRegistered = globalShortcut.register(SHORTCUT, toggleMainWindow); } catch { shortcutRegistered = false; }
  if (!shortcutRegistered) {
    console.error(`[shortcut] ${SHORTCUT_LABEL} is taken by another program`);
    if (announce) showBox({ type: 'warning', message: `${SHORTCUT_LABEL} could not be set up.`,
      detail: 'Another program already uses this key combination' +
        (process.platform === 'linux' ? ', or this desktop (Wayland) does not allow global shortcuts.' : '.') }).catch(() => {});
  }
}

// ─── Start at login ───────────────────────────────────────────────────────────
// macOS/Windows: the OS login items. Linux: an XDG autostart entry. Started
// at login, the app opens hidden in the tray (--hidden).
function loginItemSupported() {
  if (!app.isPackaged) return false;
  return process.platform === 'darwin' || process.platform === 'win32' || process.platform === 'linux';
}
function loginItemEnabled() {
  try {
    if (process.platform === 'linux') return autostart.isEnabled(programPath());
    if (process.platform === 'win32') {
      const login = app.getLoginItemSettings({ path: process.execPath, args: ['--hidden'] });
      return login.openAtLogin && login.launchItems.some((item) =>
        item.name === WINDOWS_APP_ID && item.scope === 'user' && item.enabled &&
        item.path.toLowerCase() === process.execPath.toLowerCase() &&
        item.args.length === 1 && item.args[0] === '--hidden');
    }
    const login = app.getLoginItemSettings();
    return login.openAtLogin || login.status === 'requires-approval';
  } catch { return false; }
}
function setLoginItem(enabled) {
  try {
    if (process.platform === 'linux') return enabled ? autostart.enable(programPath()) : autostart.disable();
    if (process.platform === 'win32') {
      app.setLoginItemSettings({ openAtLogin: enabled, path: process.execPath, args: ['--hidden'], name: WINDOWS_APP_ID });
    }
    else app.setLoginItemSettings({ openAtLogin: enabled });
    return true;
  } catch (err) { console.error('[login-item]', err && err.message); return false; }
}

// ─── Spell check languages ────────────────────────────────────────────────────
// macOS uses the system spell checker and its own language choice.
const spellMenuSupported = process.platform !== 'darwin';
function applySpellCheck(cfg = currentPrefs()) {
  const ses = session.defaultSession;
  // Turning spell check on downloads dictionaries: only over the configured
  // route (Change Server and this menu used to turn it on after a failed proxy).
  if (!networkEnabled || !proxyReady(cfg)) { try { ses.setSpellCheckerEnabled(false); } catch {} return; }
  if (!spellMenuSupported) { try { ses.setSpellCheckerEnabled(true); } catch {} return; }
  try {
    const langs = spellLanguagesFor(cfg.spellLanguages, app.getPreferredSystemLanguages(), ses.availableSpellCheckerLanguages);
    if (langs.length && langs.join(',') !== ses.getSpellCheckerLanguages().join(',')) ses.setSpellCheckerLanguages(langs);
    ses.setSpellCheckerEnabled(langs.length > 0);
  } catch (err) { console.error('[spellcheck]', err && err.message); }
}
function setSpellChoice(choice) {
  const cfg = updateConfig((c) => { if (choice === null) delete c.spellLanguages; else c.spellLanguages = choice; });
  if (!cfg) return;
  applySpellCheck(cfg);
  refreshMenus();
}
function spellMenu() {
  const cfg = currentPrefs();
  const ses = session.defaultSession;
  const available = ses.availableSpellCheckerLanguages || [];
  const active = spellLanguagesFor(cfg.spellLanguages, app.getPreferredSystemLanguages(), available);
  const toggle = (lang) => {
    const set = active.filter((l) => l !== lang);
    if (!active.includes(lang)) {
      if (set.length >= 3) {
        showBox({ type: 'info', message: 'Up to three spell-check languages can be on at once.',
          detail: 'Turn one off first.' }).catch(() => {});
        return;
      }
      set.push(lang);
    }
    setSpellChoice(set);
  };
  let names;
  try { names = new Intl.DisplayNames([app.getLocale() || 'en'], { type: 'language' }); } catch { names = null; }
  const label = (l) => { try { return names ? `${names.of(l)} (${l})` : l; } catch { return l; } };
  return [
    { label: 'Use System Languages', type: 'checkbox', checked: !Array.isArray(cfg.spellLanguages), click: () => setSpellChoice(null) },
    { label: 'Off', type: 'checkbox', checked: Array.isArray(cfg.spellLanguages) && cfg.spellLanguages.length === 0, click: () => setSpellChoice([]) },
    { type: 'separator' },
    ...available.map((l) => ({ label: label(l), type: 'checkbox', checked: active.includes(l), click: () => toggle(l) })),
  ];
}

// ─── Proxy (SOCKS5 / Tor) ─────────────────────────────────────────────────────
// Everything the app fetches (the server, its WebSocket, update checks and
// downloads, spell-check dictionaries) goes through the session, so one
// session proxy covers it all. Chromium resolves host names through a SOCKS5
// proxy, so DNS does not leak either. WebRTC is kept off non-proxied UDP.
// proxyState: whether SESSION_PROXY (see "Proxy, part 1") is in effect.
let proxyState = 'pending';
let networkEnabled = false;
// The configured proxy. Blocked settings (only the address is refused) still
// name theirs; unreadable ones name none.
function currentProxy() {
  const s = readSettings();
  const p = s.kind === 'damaged' ? null : s.config.proxy;
  return p && p.mode === 'socks5' ? p : null;
}
async function applyProxy(proxy) {
  const ses = session.defaultSession;
  await ses.setProxy(proxyConfig(proxy));
  await ses.closeAllConnections();
  if (proxy) {
    // A malformed rule can otherwise be accepted as DIRECT. Resolve the
    // route without contacting a server, including Chromium's bypass cases.
    const expected = `SOCKS5 ${proxyKey(proxy)}`;
    for (const url of ['https://cryptirc.invalid/', 'http://127.0.0.1/', 'https://[::1]/']) {
      if (await ses.resolveProxy(url) !== expected) throw new Error('Chromium did not select the configured SOCKS5 proxy');
    }
  }
}
// May anything go online for these settings? Only when the session (and the
// DNS lock-down set at startup) uses exactly the proxy they name.
function proxyReady(cfg) {
  return !!cfg && proxyState === 'applied' && proxyKey(cfg.proxy) === SESSION_PROXY_KEY;
}
// A load found the session not on the configured proxy. A proxy changed since
// startup needs a restart; one that failed to apply is tried once more. Until
// then nothing is loaded.
let proxyRecovering = false;
function recoverProxy(cfg) {
  if (proxyKey(cfg.proxy) !== SESSION_PROXY_KEY) {
    showErrorPage('', 'The proxy setting changed. Restart CryptIRC to use it; nothing is loaded until then', 'proxy');
    return;
  }
  if (proxyRecovering) return;
  proxyRecovering = true;
  applyProxy(SESSION_PROXY).then(() => { proxyState = 'applied'; }, (err) => {
    proxyState = 'failed';
    console.error('[proxy] could not apply:', err && err.message);
  }).finally(() => {
    proxyRecovering = false;
    if (wiping || isQuitting) return;
    if (proxyState === 'applied') loadConfiguredServer();
    else showErrorPage('', 'The proxy setting could not be applied, so nothing was loaded. Change it under Options > Proxy, or restart CryptIRC', 'proxy');
  });
}
// WebRTC must not open UDP around the proxy. Fail closed: if a proxy is in use
// or configured, only proxied (TCP) WebRTC traffic is allowed.
function applyWebRtcPolicy(wc) {
  if (!SESSION_PROXY_KEY) return;
  try { wc.setWebRTCIPHandlingPolicy('disable_non_proxied_udp'); }
  catch (err) {
    // Loading a page with Chromium's default WebRTC policy can bypass SOCKS.
    console.error('[proxy] could not set WebRTC policy:', err && err.message);
    app.exit(1);
  }
}

function showProxyPrompt(existing, { requireProxy = false } = {}) {
  return new Promise((resolve) => {
    const parent = dialogParent();
    const win = new BrowserWindow({
      width: 480, height: 450, resizable: false, minimizable: false, maximizable: false,
      autoHideMenuBar: true, show: false, title: 'CryptIRC — Proxy', icon: iconFile('icon.png'),
      parent: parent || undefined, modal: !!parent,
      webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, sandbox: true, spellcheck: false },
    });
    hardenContents(win.webContents);
    applyContentProtection(win);
    let done = false;
    const onSubmit = (e, value) => {
      if (!fromLocalPage(e, win.webContents, 'proxy')) { console.error('[ipc] proxy-submit from a foreign page ignored'); return; }
      const norm = normalizeProxy(value);
      if (!norm || (requireProxy && norm.mode !== 'socks5')) {
        win.webContents.executeJavaScript(
          `(function(){var e=document.getElementById('err');if(e)e.textContent=${JSON.stringify('Enter a host name or IP address and a port from 1 to 65535.')};})()`).catch(() => {});
        return;
      }
      finish(norm);
    };
    const onCancel = (e) => { if (fromLocalPage(e, win.webContents, 'proxy')) finish(null); };
    function finish(result) {
      if (done) return;
      done = true;
      ipcMain.removeListener('proxy-submit', onSubmit);
      ipcMain.removeListener('proxy-cancel', onCancel);
      if (!win.isDestroyed()) { win.removeAllListeners('closed'); win.close(); }
      resolve(result);
    }
    ipcMain.on('proxy-submit', onSubmit);
    ipcMain.on('proxy-cancel', onCancel);
    win.on('closed', () => finish(null));
    const p = existing && existing.mode === 'socks5' ? existing : null;
    const preset = !p ? (requireProxy ? 'custom' : 'direct') : p.host === '127.0.0.1' && p.port === 9050 ? 'tor'
      : p.host === '127.0.0.1' && p.port === 9150 ? 'torbrowser' : 'custom';
    const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><style>
      *{box-sizing:border-box;margin:0;padding:0}
      body{font-family:system-ui,-apple-system,sans-serif;background:#0a0e13;color:#dce6f2;padding:26px}
      h2{font-size:18px;color:${TEAL};font-weight:700;margin-bottom:8px}
      p{font-size:13px;color:#8aa0b6;line-height:1.4;margin-bottom:12px}
      label{display:flex;gap:8px;align-items:center;font-size:14px;margin:7px 0;cursor:pointer}
      .row{display:flex;gap:8px;margin:6px 0 0 26px}
      input[type=text],input[type=number]{padding:8px 10px;border-radius:8px;border:1px solid #26344a;background:#0f1622;color:#dce6f2;font-size:14px;outline:none}
      input[type=text]{flex:1}input[type=number]{width:96px}
      input:focus{border-color:${TEAL}}input:disabled{opacity:.45}
      .btns{display:flex;gap:10px;justify-content:flex-end;margin-top:18px}
      button{padding:9px 24px;border-radius:8px;border:none;cursor:pointer;font-size:13px;font-weight:600}
      .ok{background:${TEAL};color:#04110d}.ok:hover{background:${TEAL_DK}}
      .cancel{background:#0f1622;color:#8aa0b6;border:1px solid #26344a}
      .err{color:#ff7a7a;font-size:12px;min-height:16px;margin-top:8px}
    </style></head><body>
      <h2>Proxy</h2>
      <p>Send all of CryptIRC's traffic through a SOCKS5 proxy, such as Tor, so the server does not see your IP address.</p>
      ${requireProxy ? '' : '<label><input type="radio" name="m" value="direct"> No proxy (direct connection)</label>'}
      <label><input type="radio" name="m" value="tor"> Tor (127.0.0.1:9050)</label>
      <label><input type="radio" name="m" value="torbrowser"> Tor Browser (127.0.0.1:9150, while it is open)</label>
      <label><input type="radio" name="m" value="custom"> Other SOCKS5 proxy</label>
      <div class="row"><input type="text" id="host" placeholder="host" spellcheck="false" value="${p && preset === 'custom' ? esc(p.host) : ''}"><input type="number" id="port" min="1" max="65535" placeholder="port" value="${p && preset === 'custom' ? esc(p.port) : ''}"></div>
      <div class="err" id="err"></div>
      <p>Saving a different proxy setting restarts CryptIRC.</p>
      <div class="btns"><button class="cancel" id="cancelBtn">Cancel</button><button class="ok" id="okBtn">Save</button></div>
      <script>
        var preset=${JSON.stringify(preset)};
        var radios=[].slice.call(document.querySelectorAll('input[name=m]'));
        var host=document.getElementById('host'),port=document.getElementById('port');
        function sync(){var c=document.querySelector('input[name=m]:checked').value==='custom';host.disabled=!c;port.disabled=!c;}
        radios.forEach(function(r){r.checked=r.value===preset;r.addEventListener('change',sync);});sync();
        document.getElementById('okBtn').addEventListener('click',function(){
          var m=document.querySelector('input[name=m]:checked').value;
          var v=m==='direct'?{mode:'direct'}:m==='tor'?{mode:'socks5',host:'127.0.0.1',port:9050}
            :m==='torbrowser'?{mode:'socks5',host:'127.0.0.1',port:9150}:{mode:'socks5',host:host.value.trim(),port:Number(port.value)};
          window.electronAPI.proxySubmit(v);
        });
        document.getElementById('cancelBtn').addEventListener('click',function(){window.electronAPI.proxyCancel();});
      </script></body></html>`;
    win.webContents.once('render-process-gone', () => finish(null));
    loadLocalPage(win.webContents, 'proxy', html).catch(() => finish(null));
    win.show();
  });
}

// Resolves 'restarting' (a new proxy was saved), 'unchanged' (the session
// already uses the chosen one), or null (canceled / not saved).
let proxyFlowOpen = false;
async function proxyFlow() {
  if (proxyFlowOpen || setupOpen || wiping || isQuitting || updateInstalling) return null;
  proxyFlowOpen = true;
  try {
    const chosen = await showProxyPrompt(currentProxy());
    if (!chosen || wiping || isQuitting || updateInstalling) return null;
    const cfg = updateConfig((c) => { if (chosen.mode === 'direct') delete c.proxy; else c.proxy = chosen; });
    if (!cfg) return null;
    if (proxyKey(cfg.proxy) === SESSION_PROXY_KEY) {
      // Same route as now; if it had failed to apply, this retries it.
      if (proxyState !== 'applied' && mainWindow && !mainWindow.isDestroyed()) loadConfiguredServer();
      refreshMenus();
      return 'unchanged';
    }
    // The proxy and its DNS lock-down are set up only at startup, before any
    // window exists (applying it live left local DNS lookups open), so restart.
    restartWithProxy();
    return 'restarting';
  } finally { proxyFlowOpen = false; }
}

function restartWithProxy() {
  console.error('[proxy] changed: restarting to apply it');
  networkEnabled = false;
  isQuitting = true;
  relaunchApp();
  app.quit();
}

// ─── Hide from screenshots and screen sharing (Windows, macOS) ───────────────
const captureProtectionSupported = process.platform === 'win32' || process.platform === 'darwin';
function applyContentProtection(win) {
  if (!captureProtectionSupported || !win || win.isDestroyed()) return;
  try { win.setContentProtection(!!pref(currentPrefs(), 'hideFromCapture')); } catch {}
}

// ─── Recent servers ───────────────────────────────────────────────────────────
function rememberRecent(cfg, url) {
  const list = Array.isArray(cfg.recentServers) ? cfg.recentServers : [];
  if (list[0] === url) return;
  updateConfigQuietly((c) => { c.recentServers = addRecent(c.recentServers, url); });
  refreshMenus();
}
// Like updateConfig, without dialogs (background bookkeeping).
function updateConfigQuietly(mutate) {
  if (wiping || isQuitting) return null;
  const settings = readSettings();
  if (settings.kind !== 'valid') return null;
  mutate(settings.config);
  return saveConfig(CONFIG_FILE, settings.config) ? settings.config : null;
}
function switchServer(url) {
  if (wiping || isQuitting || setupOpen || proxyFlowOpen || updateInstalling) return;
  const norm = normalizeServerUrl(url);
  if (!norm) return;
  const cfg = updateConfig((c) => {
    if (norm === DEFAULT_URL) delete c.url; else c.url = norm;
    c.recentServers = addRecent(c.recentServers, norm);
  });
  if (!cfg) return;
  crashTimes = [];
  retryAttempt = 0;
  if (mainWindow && !mainWindow.isDestroyed()) { loadConfiguredServer({ kind: 'valid', config: cfg }); restoreMainWindow(); }
  refreshMenus();
}
function serverLabel(u) {
  try {
    const x = new URL(u);
    const label = certpin.cleanText(x.host + (x.pathname === '/' ? '' : x.pathname.replace(/\/$/, '')) + x.search + x.hash, 140);
    return u === DEFAULT_URL ? `${label} (default)` : label;
  } catch { return u; }
}
function recentMenu() {
  const settings = readSettings();
  const cfg = settings.kind === 'valid' ? settings.config : {};
  const current = settings.kind === 'valid' ? (cfg.url || DEFAULT_URL) : null;
  const list = Array.isArray(cfg.recentServers) ? cfg.recentServers : [];
  const items = list.map((u) => ({ label: serverLabel(u), type: 'checkbox', checked: u === current,
    click: () => { if (u !== current) switchServer(u); else refreshMenus(); } }));
  if (!list.includes(DEFAULT_URL)) items.push({ label: serverLabel(DEFAULT_URL), type: 'checkbox', checked: current === DEFAULT_URL, click: () => switchServer(DEFAULT_URL) });
  items.push({ type: 'separator' },
    { label: 'Clear List', enabled: list.length > 0, click: () => {
      if (updateConfig((c) => { c.recentServers = current ? [current] : []; })) refreshMenus();
    } });
  return items;
}

// ─── Wipe local data ──────────────────────────────────────────────────────────
let wiping = false;
let wipePromptOpen = false;
async function wipeFlow() {
  if (wiping || wipePromptOpen || isQuitting) return;
  if (updateInstalling) {
    await showBox({ type: 'info', message: 'An update is being installed. Wipe local data after CryptIRC restarts.' }).catch(() => {});
    return;
  }
  wipePromptOpen = true;
  const r = await showBox({
    type: 'warning',
    buttons: ['Wipe and Restart', 'Cancel'],
    defaultId: 1,
    cancelId: 1,
    noLink: true,
    title: 'Wipe local data?',
    message: 'Erase everything CryptIRC keeps on this computer?',
    detail: 'This signs you out and removes saved logins, cached pages and files, settings, recent servers, ' +
      'trusted server certificates, added spell-check words, downloaded updates and the start-at-login entry.\n\n' +
      (currentProxy() || SESSION_PROXY ? 'The proxy setting is kept, so CryptIRC still connects only through it after restarting.\n\n' : '') +
      'Your account, chats and encrypted vault on the server are not touched. Make sure you know your password and ' +
      'vault passphrase before you continue.',
  }).catch(() => null);
  wipePromptOpen = false;
  if (!r || r.response !== 0 || wiping || isQuitting || updateInstalling) return;
  wiping = true;
  isQuitting = true;
  networkEnabled = false;
  connectionGeneration++;
  cancelAutoRetry();
  clearTimeout(crashReloadTimer);
  clearTimeout(saveBoundsTimer);
  saveBoundsTimer = null;
  layoutDirty = false;
  const ses = session.defaultSession;
  // A proxy is kept: without it the restarted app connected straight to the
  // default server, showing it the IP address the proxy was hiding.
  const settings = readSettings();
  const keepProxy = currentProxy() || SESSION_PROXY;
  // Keep damaged settings offline across a restart when the old route is unknown.
  const replacement = keepProxy || (settings.kind === 'damaged' ? { mode: 'unconfigured' } : null);
  // Destroy all renderers so detached windows cannot write back into storage.
  for (const win of BrowserWindow.getAllWindows()) win.destroy();
  for (const notif of _activeNotifs) { try { notif.close(); } catch {} }
  const failed = [];
  const remove = (file, name, recursive = false) => {
    try { fs.rmSync(file, { recursive, force: true }); }
    catch (err) { console.error('[wipe]', err.code); failed.push(name); }
  };
  // Files first: quitting during the slower steps below left them all behind
  // (quitting is also held off until the wipe ends, see before-quit).
  if (replacement) {
    if (!saveConfig(CONFIG_FILE, { proxy: replacement })) failed.push('settings');
  } else remove(CONFIG_FILE, 'settings');
  remove(PIN_FILE, 'certificate pins');
  try {
    // An interrupted atomic write can leave the old settings or pins in a
    // temporary file. Only remove names generated by saveConfig.
    for (const name of fs.readdirSync(path.dirname(CONFIG_FILE))) {
      if (/^(?:config|cert-pins)\.json\.[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.tmp$/.test(name)) {
        remove(path.join(path.dirname(CONFIG_FILE), name), 'temporary settings');
      }
    }
  } catch (err) { console.error('[wipe]', err.code); failed.push('temporary settings'); }
  if (cleanMacBackup()) remove(UPDATE_DIR, 'downloaded updates', true);
  else failed.push('downloaded updates');
  // Only where this copy manages the entry: a development run (and the smoke
  // test) removed the start-at-login entry of the installed app.
  if (loginItemSupported() && !setLoginItem(false)) failed.push('start at login');
  for (const [name, step] of [
    ['open connections', () => ses.closeAllConnections()],
    ['browsing data', () => ses.clearData()],
    ['session storage', () => ses.clearStorageData()],
    ['cache', () => ses.clearCache()],
    ['cached credentials', () => ses.clearAuthCache()],
    ['DNS cache', () => ses.clearHostResolverCache()],
    ['code cache', () => ses.clearCodeCaches({})],
    ['spell-check words', async () => {
      for (const w of await ses.listWordsInSpellCheckerDictionary()) {
        if (!ses.removeWordFromSpellCheckerDictionary(w)) throw new Error('could not remove a dictionary word');
      }
    }],
    ['storage on disk', () => ses.flushStorageData()],
  ]) {
    try { await step(); } catch (err) { console.error('[wipe]', err && err.message); failed.push(name); }
  }
  if (failed.length) {
    await showBox({ type: 'warning', message: 'Some local data could not be wiped.',
      detail: failed.join(', ') + '.' }).catch(() => {});
  }
  if (!failed.includes('settings')) relaunchApp();
  app.exit(0);
}

// ─── Updates: ask, then download, verify and install ─────────────────────────
// See update.js for the trust model: only a manifest signed with the release
// key counts, and only a file matching its SHA-256 and size is installed.
const UPDATE_FEED = 'https://cryptirc.com/desktop.json';
// The desktop app's own version, including in an unpackaged development run.
const APP_VERSION = require('./package.json').version;
const UPDATE_DIR = path.join(app.getPath('userData'), 'updates');
const UPDATE_INTERVAL_MS = 24 * 60 * 60 * 1000;
// Test hooks, honored only by an unpackaged (development) run.
const feedUrl = () => (!app.isPackaged && process.env.CRYPTIRC_UPDATE_FEED) || UPDATE_FEED;
const feedKey = () => (!app.isPackaged && process.env.CRYPTIRC_UPDATE_KEY) || update.RELEASE_PUBLIC_KEY;
let updateBusy = false;
let updateInstalling = false;
let updateInterval = null;

function fetchCapped(url, maxBytes, onChunk) {
  return update.fetchCapped((options) => net.request({ ...options, session: session.defaultSession }), url, maxBytes, onChunk);
}

async function fetchFeed() {
  const parts = [];
  await fetchCapped(feedUrl(), update.MAX_FEED_BYTES, (chunk) => { parts.push(Buffer.from(chunk)); });
  return Buffer.concat(parts).toString('utf8');
}

function sameFile(a, b) {
  return a.isFile() && b.isFile() &&
    ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].every((key) => a[key] === b[key]);
}

async function verifyUpdateFile(file, expected) {
  const handle = await fs.promises.open(file,
    fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
  try {
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || before.size !== BigInt(expected.size)) throw new Error('the saved update has the wrong size');
    const hash = crypto.createHash('sha256');
    for await (const chunk of handle.createReadStream({ autoClose: false, end: expected.size - 1 })) hash.update(chunk);
    if (hash.digest('hex') !== expected.sha256) throw new Error('the saved update does not match the signed checksum');
    if (!sameFile(before, await handle.stat({ bigint: true }))) throw new Error('the saved update changed during verification');
    return before;
  } finally { await handle.close(); }
}

function requireSameUpdateFile(file, verified) {
  if (!sameFile(verified, fs.lstatSync(file, { bigint: true }))) throw new Error('the saved update was replaced');
}

// Download into a new private directory, checking size and SHA-256.
async function downloadVerified(file, version, work, onProgress) {
  const ext = process.platform === 'win32' ? '.exe' : process.platform === 'darwin' ? '.zip' : '.AppImage';
  const dest = path.join(work, `CryptIRC-Desktop-${version}${ext}`);
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(dest, 'wx', 0o600);
  try {
    const total = await fetchCapped(file.url, file.size, (chunk, got) => {
      hash.update(chunk);
      for (let off = 0; off < chunk.length;) {
        const written = fs.writeSync(fd, chunk, off, chunk.length - off);
        if (!written) throw new Error('the update could not be written');
        off += written;
      }
      onProgress(got / file.size);
    });
    fs.fsyncSync(fd);
    if (total !== file.size) throw new Error('the download is incomplete');
    if (hash.digest('hex') !== file.sha256) throw new Error('the download does not match the signed checksum');
    return dest;
  } finally { fs.closeSync(fd); }
}

function runTool(cmd, args) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, { stdio: 'ignore' });
    p.on('error', reject);
    p.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(`${path.basename(cmd)} exited with ${code}`))));
  });
}

// Where an update can be installed, or null (with the reason) when this copy
// cannot replace itself.
function macBundlePath() {
  const p = path.resolve(path.dirname(process.execPath), '..', '..');
  return p.endsWith('.app') ? p : null;
}
function installTarget() {
  if (!app.isPackaged) {
    // Test hook (unpackaged runs only): install into a scratch "AppImage".
    const t = process.env.CRYPTIRC_TEST_INSTALL_TARGET;
    if (process.platform === 'linux' && t && path.isAbsolute(t)) {
      try {
        const stat = fs.lstatSync(t, { bigint: true });
        if (stat.isFile()) return { path: t, stat };
      } catch {}
    }
    return { reason: 'This is a development build.' };
  }
  try {
    if (process.platform === 'linux') {
      const img = runningAppImage();
      if (!img) return { reason: 'Only the AppImage version can update itself.' };
      const real = fs.realpathSync(img);
      const stat = fs.lstatSync(real, { bigint: true });
      if (!stat.isFile()) return { reason: 'The AppImage is not a regular file.' };
      fs.accessSync(path.dirname(real), fs.constants.W_OK);
      return { path: real, stat };
    }
    if (process.platform === 'darwin') {
      const bundle = macBundlePath();
      if (!bundle) return { reason: 'CryptIRC could not find its app bundle.' };
      if (bundle.includes('/AppTranslocation/') || bundle.startsWith('/Volumes/')) {
        return { reason: 'Move CryptIRC to your Applications folder first, then it can update itself.' };
      }
      fs.accessSync(path.dirname(bundle), fs.constants.W_OK);
      const stat = fs.lstatSync(bundle, { bigint: true });
      if (!stat.isDirectory()) return { reason: 'The app bundle is not a directory.' };
      return { path: bundle, stat };
    }
    if (process.platform === 'win32') {
      const executable = fs.realpathSync(process.execPath);
      const uninstaller = path.join(path.dirname(executable), `Uninstall ${path.parse(executable).name}.exe`);
      const stat = fs.lstatSync(executable, { bigint: true });
      let uninstallStat;
      try { uninstallStat = fs.lstatSync(uninstaller, { bigint: true }); } catch {}
      if (!stat.isFile() || !uninstallStat?.isFile()) return { reason: 'Install CryptIRC using the Windows setup program first.' };
      return { path: executable, stat, uninstaller, uninstallStat };
    }
  } catch { return { reason: 'CryptIRC is installed in a folder it cannot write to.' }; }
  return { reason: 'Updates are not supported on this system.' };
}

async function installLinux(downloaded, target, expected) {
  const work = fs.mkdtempSync(path.join(path.dirname(target.path), '.cryptirc.update-'));
  const staged = path.join(work, 'CryptIRC.AppImage');
  try {
    await fs.promises.copyFile(downloaded, staged, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(staged, 0o755);
    const verified = await verifyUpdateFile(staged, expected);
    const fd = fs.openSync(staged, 'r');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    requireSameUpdateFile(staged, verified);
    requireSameUpdateFile(target.path, target.stat);
    if (isQuitting) return null;
    fs.renameSync(staged, target.path);
  } finally { try { fs.rmSync(work, { recursive: true, force: true }); } catch {} }
  // Persist the rename where directory fsync is supported. The replacement
  // has already happened, so a durability error must not be reported as a rollback.
  try {
    const fd = fs.openSync(path.dirname(target.path), 'r');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } catch (err) { console.error('[update] could not sync install directory:', err.code); }
  return target.path;
}

function removeMacUpdateDir(dir) {
  const noAsar = process.noAsar;
  process.noAsar = true;
  try { fs.rmSync(dir, { recursive: true, force: true }); }
  finally { process.noAsar = noAsar; }
}

async function installMac(zip, target, expected, version) {
  const bundle = target.path;
  const dir = path.dirname(bundle);
  const work = fs.mkdtempSync(path.join(dir, '.cryptirc.update-'));
  const exe = path.basename(process.execPath);
  let keepWork = false;
  try {
    requireSameUpdateFile(zip, await verifyUpdateFile(zip, expected));
    if (isQuitting) return null;
    await runTool('/usr/bin/ditto', ['-x', '-k', zip, work]);
    if (isQuitting) return null;
    const apps = fs.readdirSync(work, { withFileTypes: true }).filter((e) => e.isDirectory() && e.name.endsWith('.app'));
    if (apps.length !== 1) throw new Error('the update archive is not a single app');
    const fresh = path.join(work, apps[0].name);
    const plist = path.join(fresh, 'Contents', 'Info.plist');
    const executable = path.join(fresh, 'Contents', 'MacOS', exe);
    const readPlist = (key) => execFileSync('/usr/bin/plutil', ['-extract', key, 'raw', '-o', '-', plist],
      { encoding: 'utf8', timeout: 5000 }).trim();
    if (readPlist('CFBundleIdentifier') !== 'com.cryptirc.app' || readPlist('CFBundleShortVersionString') !== version ||
        readPlist('CFBundleExecutable') !== exe || !fs.lstatSync(executable).isFile() ||
        fs.realpathSync(executable) !== path.join(fs.realpathSync(fresh), 'Contents', 'MacOS', exe)) {
      throw new Error('the update bundle does not match this CryptIRC release');
    }
    fs.accessSync(executable, fs.constants.X_OK);
    const current = fs.lstatSync(bundle, { bigint: true });
    if (!current.isDirectory() || current.dev !== target.stat.dev || current.ino !== target.stat.ino) {
      throw new Error('the installed app bundle changed before the update completed');
    }
    const old = path.join(work, 'previous.app');
    fs.renameSync(bundle, old);
    try { fs.renameSync(fresh, bundle); }
    catch (err) {
      try { fs.renameSync(old, bundle); }
      catch {
        keepWork = true;
        throw new Error(`The previous app could not be restored. It is at ${old}`);
      }
      throw err;
    }
    // The running copy still uses files in the old bundle; it is removed at the next start.
    keepWork = true;
    if (!saveConfig(MAC_UPDATE_RECEIPT, { work, bundle, version })) console.error('[update] previous bundle kept at', old);
  } finally {
    if (!keepWork) { try { removeMacUpdateDir(work); } catch {} }
  }
  return path.join(bundle, 'Contents', 'MacOS', exe);
}

// Leftovers of a finished update: downloaded files and a replaced Mac bundle.
const MAC_UPDATE_RECEIPT = path.join(UPDATE_DIR, 'mac-backup.json');
function cleanMacBackup() {
  if (process.platform !== 'darwin' || !app.isPackaged) return true;
  // Keep rollback copies until the signed replacement actually starts.
  try {
    const { work, bundle, version } = JSON.parse(readProfileFile(MAC_UPDATE_RECEIPT));
    if (version !== APP_VERSION || bundle !== macBundlePath() || path.dirname(work) !== path.dirname(bundle) ||
        !/^\.cryptirc\.update-[A-Za-z0-9]{6}$/.test(path.basename(work)) || !fs.lstatSync(work).isDirectory()) {
      return false;
    }
    removeMacUpdateDir(work);
    fs.unlinkSync(MAC_UPDATE_RECEIPT);
    return true;
  } catch (err) {
    if (err.code === 'ENOENT') return true;
    console.error('[update] could not clean previous bundle:', err.message);
    return false;
  }
}
function cleanUpdateLeftovers() {
  if (wiping || isQuitting) return;
  if (updateBusy) { setTimeout(cleanUpdateLeftovers, 60 * 1000); return; }
  if (cleanMacBackup()) { try { fs.rmSync(UPDATE_DIR, { recursive: true, force: true }); } catch {} }
}

function setProgress(fraction) {
  if (mainWindow && !mainWindow.isDestroyed()) { try { mainWindow.setProgressBar(fraction); } catch {} }
}

async function installUpdate(info, target) {
  fs.mkdirSync(UPDATE_DIR, { recursive: true, mode: 0o700 });
  if (!fs.lstatSync(UPDATE_DIR).isDirectory()) throw new Error('the updates directory is not a directory');
  const work = fs.mkdtempSync(path.join(UPDATE_DIR, 'download-'));
  let keepWork = false;
  try {
    setProgress(0);
    const downloaded = await downloadVerified(info.file, info.version, work, (f) => setProgress(Math.min(f, 1)));
    if (isQuitting) return;
    if (process.platform === 'win32') {
      // The installer replaces this copy, keeps existing shortcuts and launches the new app.
      const verified = await verifyUpdateFile(downloaded, info.file);
      if (isQuitting) return;
      requireSameUpdateFile(target.path, target.stat);
      requireSameUpdateFile(target.uninstaller, target.uninstallStat);
      requireSameUpdateFile(downloaded, verified);
      const child = spawn(downloaded, ['--updated', '/S', '--force-run'], { detached: true, stdio: 'ignore', windowsHide: true });
      await new Promise((resolve, reject) => { child.once('spawn', resolve); child.once('error', reject); });
      child.unref();
      keepWork = true;
    } else {
      const exec = process.platform === 'darwin'
        ? await installMac(downloaded, target, info.file, info.version)
        : await installLinux(downloaded, target, info.file);
      if (!exec) return;
      relaunchApp(exec);
    }
    isQuitting = true;
    app.quit();
  } finally {
    setProgress(-1);
    if (!keepWork) { try { fs.rmSync(work, { recursive: true, force: true }); } catch {} }
  }
}

const updatesEnabled = () => app.isPackaged || !!process.env.CRYPTIRC_UPDATE_FEED;
async function checkForUpdates({ manual = false } = {}) {
  if (wiping || isQuitting) return;
  if (!updatesEnabled()) {
    if (manual) showBox({ type: 'info', message: 'Update checks are disabled in this development build.' }).catch(() => {});
    return;
  }
  if (updateBusy) {
    if (manual) showBox({ type: 'info', message: 'CryptIRC is already checking for updates.' }).catch(() => {});
    return;
  }
  // Unreadable settings may hide a proxy choice: never go online around it.
  const settings = readSettings();
  if (settings.kind !== 'valid' || !proxyReady(settings.config) || !networkEnabled) {
    if (manual) showBox({ type: 'warning', message: 'CryptIRC cannot check for updates right now.',
      detail: 'Its settings or proxy could not be loaded.' }).catch(() => {});
    return;
  }
  updateBusy = true;
  try {
    let body;
    try { body = await fetchFeed(); } catch (err) {
      if (wiping || isQuitting) return;
      console.error('[update] check failed:', err && err.message);
      if (manual) showBox({ type: 'warning', message: 'CryptIRC could not check for updates.',
        detail: `${certpin.cleanText(err && err.message, 200)}\n\nCheck your connection${currentProxy() ? ' and proxy' : ''} and try again.` }).catch(() => {});
      return;
    }
    if (wiping || isQuitting) return;
    const info = update.checkFeed(body, { currentVersion: APP_VERSION, platform: update.platformKey(), publicKey: feedKey() });
    if (info.kind === 'invalid') {
      console.error('[update] feed rejected:', info.reason);
      if (manual) showBox({ type: 'warning', message: 'The update information failed its security check and was ignored.',
        detail: 'Nothing was downloaded or changed.' }).catch(() => {});
      return;
    }
    if (info.kind === 'current') {
      if (manual) showBox({ type: 'info', message: info.unavailable
        ? `CryptIRC Desktop ${info.version} is out, but not for this system yet.`
        : `There is no newer update available for this installation (${APP_VERSION}).` }).catch(() => {});
      return;
    }
    if (!manual && pref(currentPrefs(), 'skippedVersion') === info.version) return;
    const target = installTarget();
    const canInstall = !!target.path;
    const action = canInstall ? 'Install and Restart' : info.page ? 'Open Download Page' : null;
    const later = action ? 1 : 0;
    const r = await showBox({
      type: 'info',
      buttons: [...(action ? [action] : []), 'Later', 'Skip This Version'],
      defaultId: 0,
      cancelId: later,
      noLink: true,
      title: 'Update available',
      message: `CryptIRC Desktop ${info.version} is available.`,
      detail: `You have ${APP_VERSION}.` + (info.notes ? `\n\n${info.notes}` : '') +
        (canInstall ? '' : `\n\n${target.reason}`),
    }).catch(() => null);
    if (!r || wiping || isQuitting || wipePromptOpen) return;
    if (r.response === later + 1) { updateConfig((c) => { c.skippedVersion = info.version; }); return; }
    if (!action || r.response !== 0) return;
    if (!canInstall) { if (info.page) openExternalSafe(info.page, { user: true }); return; }
    const now = readSettings();
    if (now.kind !== 'valid' || !proxyReady(now.config) || !networkEnabled) {
      await showBox({ type: 'warning', message: 'The update cannot start until CryptIRC’s network settings are ready.' }).catch(() => {});
      return;
    }
    updateInstalling = true;
    try { await installUpdate(info, target); }
    catch (err) {
      if (isQuitting) return;
      console.error('[update] install failed:', err && err.message);
      const again = await showBox({ type: 'error', buttons: info.page ? ['Open Download Page', 'Close'] : ['Close'],
        defaultId: 0, cancelId: info.page ? 1 : 0, noLink: true,
        message: 'The update could not be completed.',
        detail: certpin.cleanText(err && err.message, 300) }).catch(() => null);
      if (again && again.response === 0 && info.page) openExternalSafe(info.page, { user: true });
    } finally { updateInstalling = false; }
  } finally { updateBusy = false; }
}

function scheduleUpdateChecks() {
  if (updateInterval) return;
  if (!updatesEnabled()) return;
  const auto = () => { if (pref(currentPrefs(), 'updateCheck') && !setupOpen && !wiping) checkForUpdates().catch(() => {}); };
  const delay = app.isPackaged ? 0 : Number(process.env.CRYPTIRC_UPDATE_DELAY_MS);
  setTimeout(auto, delay > 0 && delay <= 0x7fffffff ? delay : 20000);
  updateInterval = setInterval(auto, UPDATE_INTERVAL_MS);
}

function showAbout() {
  showBox({ type: 'info', title: 'About CryptIRC Desktop', message: `CryptIRC Desktop ${APP_VERSION}`,
    detail: `Electron ${process.versions.electron} · Chromium ${process.versions.chrome}\n\nThe chat itself comes from your CryptIRC server, so it is always that server's current version.`,
    buttons: ['Check for Updates', 'Close'], defaultId: 1, cancelId: 1, noLink: true,
  }).then((r) => { if (r && r.response === 0) checkForUpdates({ manual: true }); }).catch(() => {});
}

// ─── Change-server flow (shared by tray, menu, error page) ───────────────────
async function changeServerFlow() {
  if (setupOpen || proxyFlowOpen || updateInstalling || wiping || isQuitting) return;
  setupOpen = true;
  try {
    const settings = readSettings();
    const url = await showSetupPrompt(settings.kind === 'valid'
      ? settings.config.url || DEFAULT_URL : settings.previousUrl);
    if (!url || wiping || isQuitting || updateInstalling) return;
    // Unreadable settings are replaced, and a proxy (Tor) chosen in them is
    // lost with them: never fall back to a direct connection without asking.
    // The proxy is chosen BEFORE anything is saved: saving the address first
    // and then canceling the proxy step left valid direct-connect settings.
    let current = readSettings();
    let proxyChoice;
    if (current.kind === 'damaged') {
      const r = await showBox({
        type: 'warning',
        buttons: ['Set Up Proxy…', 'Connect Without Proxy', 'Cancel'],
        defaultId: 0,
        cancelId: 2,
        noLink: true,
        title: 'Replace unreadable settings?',
        message: 'CryptIRC\'s saved settings could not be read and will be replaced.',
        detail: 'If you set up a proxy (such as Tor) before, it is not known any more. Set it up again before connecting, ' +
          'or CryptIRC connects to the server directly and the server sees your IP address.',
      }).catch(() => null);
      if (!r || wiping || isQuitting || updateInstalling || (r.response !== 0 && r.response !== 1)) return;
      proxyChoice = null;
      if (r.response === 0) {
        if (proxyFlowOpen) return;
        proxyFlowOpen = true;
        let chosen;
        try { chosen = await showProxyPrompt(null, { requireProxy: true }); } finally { proxyFlowOpen = false; }
        if (!chosen || wiping || isQuitting || updateInstalling) return;
        proxyChoice = chosen;
      }
      current = readSettings();
    }
    const cfg = { ...current.config, url };
    if (proxyChoice) cfg.proxy = proxyChoice;
    if (!saveConfig(CONFIG_FILE, cfg)) {
      await showBox({ type: 'error', message: 'The server address could not be saved. No server was changed.' });
      return;
    }
    // A proxy other than the session's own takes a restart (see proxyFlow).
    if (proxyKey(cfg.proxy) !== SESSION_PROXY_KEY) {
      restartWithProxy();
      return;
    }
    crashTimes = [];
    retryAttempt = 0;
    if (mainWindow && !mainWindow.isDestroyed()) loadConfiguredServer({ kind: 'valid', config: cfg });
    else createWindow({ kind: 'valid', config: cfg });
    refreshMenus();
  } finally {
    setupOpen = false;
    if (!mainWindow && !isQuitting) app.quit();
  }
}

// ─── Application menu (visible Quit/Ctrl+Q, copy/paste, zoom, reload) ─────────
function optionsMenu() {
  const cfg = currentPrefs();
  const items = [
    { label: 'Close to Tray', type: 'checkbox', checked: !!pref(cfg, 'closeToTray'), enabled: !!tray,
      click: (item) => { if (!updateConfig((c) => { c.closeToTray = item.checked; })) refreshMenus(); } },
    { label: 'Start at Login', type: 'checkbox', checked: loginItemEnabled(), enabled: loginItemSupported(),
      click: (item) => {
        if (wiping || isQuitting) return;
        if (!setLoginItem(item.checked)) showBox({ type: 'error', message: 'The start-at-login setting could not be changed.' }).catch(() => {});
        refreshMenus();
      } },
    { label: `Show/Hide Shortcut (${SHORTCUT_LABEL})`, type: 'checkbox', checked: !!pref(cfg, 'globalShortcut'),
      click: (item) => { if (updateConfig((c) => { c.globalShortcut = item.checked; })) applyGlobalShortcut({ announce: item.checked }); refreshMenus(); } },
  ];
  if (captureProtectionSupported) {
    items.push({ label: 'Hide from Screenshots and Screen Sharing', type: 'checkbox', checked: !!pref(cfg, 'hideFromCapture'),
      click: (item) => {
        if (updateConfig((c) => { c.hideFromCapture = item.checked; })) BrowserWindow.getAllWindows().forEach(applyContentProtection);
        refreshMenus();
      } });
  }
  items.push({ type: 'separator' }, { label: 'Do Not Disturb', submenu: dndMenu() });
  if (spellMenuSupported) items.push({ label: 'Spell Check', submenu: spellMenu() });
  items.push({ label: 'Proxy…', click: () => proxyFlow() },
    { type: 'separator' },
    { label: 'Check for Updates Automatically', type: 'checkbox', checked: !!pref(cfg, 'updateCheck'),
      click: (item) => { if (!updateConfig((c) => { c.updateCheck = item.checked; })) refreshMenus(); } });
  return items;
}

function buildMenu() {
  const isMac = process.platform === 'darwin';
  const template = [
    ...(isMac ? [{ role: 'appMenu' }] : []),
    {
      label: 'File',
      submenu: [
        { label: 'Change Server URL…', click: () => changeServerFlow() },
        { label: 'Recent Servers', submenu: recentMenu() },
        { type: 'separator' },
        { label: 'Wipe Local Data…', click: () => wipeFlow() },
        { type: 'separator' },
        { label: 'Quit', accelerator: 'CmdOrCtrl+Q', click: () => { isQuitting = true; app.quit(); } },
      ],
    },
    { role: 'editMenu' },
    {
      label: 'View',
      submenu: [
        { label: 'Reload', accelerator: 'CmdOrCtrl+R', click: (_item, win) => reloadWindow(win?.webContents) },
        { label: 'Force Reload', accelerator: 'CmdOrCtrl+Shift+R', click: (_item, win) => reloadWindow(win?.webContents, true) },
        { type: 'separator' },
        { role: 'resetZoom' }, { role: 'zoomIn' }, { role: 'zoomOut' }, { type: 'separator' },
        { role: 'togglefullscreen' }, { role: 'toggleDevTools' },
      ],
    },
    { label: 'Options', submenu: optionsMenu() },
    { role: 'windowMenu' },
    {
      label: 'Help',
      submenu: [
        { label: 'Check for Updates…', click: () => checkForUpdates({ manual: true }) },
        { label: 'About CryptIRC Desktop', click: showAbout },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function trayMenu() {
  return Menu.buildFromTemplate([
    { label: 'Show CryptIRC', click: restoreMainWindow },
    { label: 'Do Not Disturb', submenu: dndMenu() },
    { type: 'separator' },
    { label: 'Reload', click: () => reloadWindow(mainWindow?.webContents) },
    { label: 'Change Server URL…', click: () => changeServerFlow() },
    { label: 'Recent Servers', submenu: recentMenu() },
    { label: 'Proxy…', click: () => proxyFlow() },
    { type: 'separator' },
    { label: 'Check for Updates…', click: () => checkForUpdates({ manual: true }) },
    { label: 'Quit', click: () => { isQuitting = true; app.quit(); } },
  ]);
}

// Menus show current state (checkboxes, Do Not Disturb, recent servers):
// rebuild them whenever a setting changes.
let menusReady = false;
function refreshMenus() {
  if (!menusReady) return;
  try { buildMenu(); } catch (err) { console.error('[menu]', err && err.message); }
  if (tray && !tray.isDestroyed()) { try { tray.setContextMenu(trayMenu()); } catch {} }
  updateTrayState();
}

// ─── IPC: native notifications ───────────────────────────────────────────────
const _activeNotifs = new Set();
const notificationTimes = [];
ipcMain.on('show-notification', (e, title, body, meta) => {
  try {
    const wc = mainWindow && !mainWindow.isDestroyed() ? mainWindow.webContents : null;
    const origin = appFrameOrigin(e, wc, trustedAppDocument);
    const input = origin && notificationInput(title, body, meta);
    if (!input || !Notification.isSupported() || isDnd()) return;
    const now = performance.now();
    while (notificationTimes.length && notificationTimes[0] <= now - 10000) notificationTimes.shift();
    if (notificationTimes.length >= 10 || _activeNotifs.size >= 30) return;
    notificationTimes.push(now);
    const generation = documentGeneration;
    // Linux notification servers can interpret body markup. Use visible plain-text
    // equivalents for markup delimiters without relying on entity support.
    const bodyText = process.platform === 'linux' ? input.body.replace(/[<>]/g, (c) => c === '<' ? '＜' : '＞') : input.body;
    const notif = new Notification({ title: input.title, body: bodyText, icon: path.join(__dirname, 'icons', 'icon.png'), silent: true });
    _activeNotifs.add(notif);
    // Always release the reference, even if the platform never fires close/click/
    // failed (some don't), so the Set can't grow unbounded over a long session.
    const fallback = setTimeout(() => _activeNotifs.delete(notif), 30000);
    const cleanup = () => { clearTimeout(fallback); _activeNotifs.delete(notif); };
    notif.on('click', () => {
      restoreMainWindow();
      if (input.meta && mainWindow && !mainWindow.isDestroyed() && mainWindow.webContents === wc &&
          generation === documentGeneration && appFrameOrigin({ sender: wc, senderFrame: wc.mainFrame }, wc, trustedAppDocument) === origin) {
        try { wc.send('notification-click', input.meta); } catch {}
      }
      cleanup();
    });
    notif.on('close', cleanup);
    notif.on('failed', cleanup);
    notif.show();
  } catch (err) { console.error('[notif]', err && err.message); }
});

// ─── IPC: unread badge / retry / change server ───────────────────────────────
ipcMain.on('set-unread', (e, n) => {
  if (mainWindow && !mainWindow.isDestroyed() && appFrameOrigin(e, mainWindow.webContents, trustedAppDocument)) setBadge(n);
});
// Retry / Change Server are buttons on our local error page, which is loaded
// into the main window — only that page may use them (see fromLocalPage).
ipcMain.on('retry-load', (e) => {
  if (!mainWindow || !fromLocalPage(e, mainWindow.webContents, 'error', 'cert-changed')) { console.error('[ipc] retry-load from a foreign page ignored'); return; }
  crashTimes = [];   // an explicit retry starts the crash budget over
  retryAttempt = 0;
  loadConfiguredServer();
});
ipcMain.on('change-server', (e) => {
  if (!mainWindow || !fromLocalPage(e, mainWindow.webContents, 'error', 'cert-changed')) { console.error('[ipc] change-server from a foreign page ignored'); return; }
  changeServerFlow();
});
// The re-trust button of the certificate-changed page (also a local page only).
ipcMain.on('retrust-cert', (e) => {
  if (!mainWindow || !fromLocalPage(e, mainWindow.webContents, 'cert-changed')) { console.error('[ipc] retrust-cert from a foreign page ignored'); return; }
  retrustFlow(mainWindow.webContents);
});

// ─── System tray ─────────────────────────────────────────────────────────────
function createTray() {
  const images = loadTrayImages();
  if (images.normal.isEmpty()) throw new Error('tray icon is unavailable');
  tray = new Tray(unreadNow > 0 ? images.unread : images.normal);
  tray.setToolTip(trayTooltip());
  tray.setContextMenu(trayMenu());
  tray.on('click', restoreMainWindow);
}

// ─── Process-level safety nets ───────────────────────────────────────────────
process.on('uncaughtException', (e) => console.error('[uncaughtException]', e));
process.on('unhandledRejection', (e) => console.error('[unhandledRejection]', e));

// ─── Windows notification app id ─────────────────────────────────────────────
if (process.platform === 'win32') app.setAppUserModelId(WINDOWS_APP_ID);

// ─── App lifecycle ───────────────────────────────────────────────────────────
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', restoreMainWindow);
  // Every webContents (main, setup, proxy, windows the app opens) gets the
  // WebRTC policy when it is created, before anything is loaded into it.
  app.on('web-contents-created', (_e, wc) => applyWebRtcPolicy(wc));

  // Remote servers MUST present a valid TLS cert (this is an encrypted client).
  // A localhost / private-LAN host may use one no authority vouches for, but
  // only when it is the configured server, loaded in the app's own windows, and
  // only the certificate the user trusted on first use (see checkLanCert).
  // Everything else keeps Chromium's default: refused.
  app.on('certificate-error', (event, webContents, url, error, cert, callback, isMainFrame) => {
    let host = '';
    try { host = new URL(url).hostname; } catch {}
    if (!isLocalOrLan(host) || !isAppContents(webContents) || !isAppOriginUrl(url)) { callback(false); return; }
    event.preventDefault();
    checkLanCert(webContents, url, error, cert, isMainFrame === true)
      .then((ok) => callback(!!ok), (err) => { console.error('[cert]', err && err.message); callback(false); });
  });

  app.whenReady().then(async () => {
    try {
      startHidden = process.argv.includes('--hidden') ||
        (process.platform === 'darwin' && !!app.getLoginItemSettings().wasOpenedAtLogin);
    } catch {}
    // Apply the proxy before any window exists, so no request (page, spell-check
    // dictionary, update check) can go around it. Unreadable settings keep the
    // system default, but then nothing goes online: the settings page is shown,
    // spell check stays off and no update check runs.
    session.defaultSession.webRequest.onBeforeRequest({ urls: ['http://*/*', 'https://*/*', 'ws://*/*', 'wss://*/*'] },
      (_details, cb) => cb({ cancel: !networkEnabled || wiping || isQuitting }));
    try {
      await applyProxy(SESSION_PROXY);
      proxyState = 'applied';
    } catch (err) {
      proxyState = 'failed';
      console.error('[proxy] could not apply:', err && err.message);
    }
    const settings = readSettings();
    networkEnabled = settings.kind === 'valid' && proxyReady(settings.config);
    createWindow(settings);
    started = true;
    try { createTray(); }
    catch (err) {
      console.error('[tray] unavailable:', err.message);
      try { tray?.destroy(); } catch {}
      tray = null;
    }
    // Started hidden but there is no tray to come back from: show the window.
    if (!tray && mainWindow && !mainWindow.isDestroyed() && !mainWindow.isVisible()) mainWindow.show();
    if (pendingRestore) { pendingRestore = false; restoreMainWindow(); }
    menusReady = true;
    refreshMenus();
    applyGlobalShortcut();
    scheduleDndEnd();
    cleanMacBackup();
    scheduleUpdateChecks();
    setTimeout(cleanUpdateLeftovers, 60 * 1000);
    // Woke up or unlocked: a connection-error page retries at once.
    powerMonitor.on('resume', () => retryNow('resumed from sleep'));
    powerMonitor.on('unlock-screen', () => retryNow('screen unlocked'));
  });

  app.on('will-quit', () => { try { globalShortcut.unregisterAll(); } catch {} });
  // A wipe ends with its own exit; quitting halfway left data behind.
  app.on('before-quit', (e) => { isQuitting = true; if (wiping) { e.preventDefault(); return; } flushBoundsBeforeExit(); });
  // macOS also sends 'activate' at launch, possibly while whenReady is still
  // applying the proxy: creating the window there made a second main window
  // (and one that did not wait for the proxy).
  app.on('activate', () => {
    if (!started || wiping || isQuitting || setupOpen) return;
    if (!mainWindow) { startHidden = false; createWindow(readSettings()); }
    else restoreMainWindow();
  });
  app.on('window-all-closed', () => { if (!setupOpen && !wiping) app.quit(); });
}
