const { app, BrowserWindow, Tray, Menu, nativeImage, shell, ipcMain, Notification, dialog } = require('electron');
// The AppImage runtime can add this flag on hosts without a working sandbox.
// Do not load remotely served UI in that case, regardless of the launch path.
if (process.platform === 'linux' && app.isPackaged && app.commandLine.hasSwitch('no-sandbox')) {
  console.error('CryptIRC Desktop requires the Chromium sandbox. No server was loaded.');
  app.exit(1);
  return;
}
const path = require('path');
const net = require('net');
const { SERVER_URL_HELP, webUrl, normalizeServerUrl, loadConfig, saveConfig,
  topFrame, appFrameOrigin, allowPermission, notificationInput, unreadCount,
  rateLimiter, downloadAllowed } = require('./policy');
const certpin = require('./certpin');

// ─── Config ──────────────────────────────────────────────────────────────────
const CONFIG_FILE = path.join(app.getPath('userData'), 'config.json');
// Remembered (pinned) certificates of LAN/local servers — see certpin.js.
const PIN_FILE = path.join(app.getPath('userData'), 'cert-pins.json');
// Default server for fresh installs — TwistedNet's hosted CryptIRC. Only a user-chosen
// custom server is persisted (so the default can move with app updates); pointing at
// your own server is done via File ▸ Change Server URL… and is remembered after that.
const DEFAULT_URL = 'https://client.twistednet.org/cryptirc/';

const readSettings = () => loadConfig(CONFIG_FILE);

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
  const v = net.isIP(h);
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
function openExternalSafe(u) {
  let url;
  try { url = new URL(u); } catch { return; }
  if (url.protocol === 'http:' || url.protocol === 'https:') { launchExternal(url.href); return; }
  if (url.protocol === 'mailto:') {
    const addr = url.pathname;
    // one or more plain addresses, no parameters, nothing a shell handler could mis-parse
    if (!addr || addr.length > 320 || !/^[^\s?#&<>"'`\\]+$/.test(addr) || /%[01][0-9a-f]|%7f/i.test(addr)) return;
    launchExternal('mailto:' + addr);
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
function launchExternal(href) {
  if (externalOpenAllowed()) { shell.openExternal(href).catch(() => {}); return; }
  if (externalPromptOpen || Date.now() < externalQuietUntil) {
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
    detail: `${certpin.cleanText(href, 300)}\n\nSeveral links were opened in a short time, so CryptIRC is asking first.`,
  }).then((r) => {
    if (r && r.response === 0) shell.openExternal(href).catch(() => {});
    else externalQuietUntil = Date.now() + 60 * 1000;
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
    items.push({ label: 'Open Link in Browser', click: () => openExternalSafe(params.linkURL) });
    // Electron 44: clipboard.writeText returns a Promise.
    items.push({ label: 'Copy Link', click: () => { Promise.resolve(require('electron').clipboard.writeText(params.linkURL)).catch(() => {}); } });
  }
  if (params.hasImageContents) {
    if (items.length) items.push({ type: 'separator' });
    items.push({ label: 'Copy Image', click: () => { if (live()) wc.copyImageAt(params.x, params.y); } });
    items.push({ label: 'Open Image in Browser', click: () => openExternalSafe(params.srcURL) });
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

function restoreMainWindow() {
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
  if (!mainWindow || mainWindow.isDestroyed()) return;
  const url = normalizeServerUrl(raw);
  if (!url) { showErrorPage('', SERVER_URL_HELP, 'settings'); return; }
  connectionGeneration++;
  documentGeneration++;
  shownCertChange = null;
  certProblems.clear();
  localPages.delete(mainWindow.webContents);
  setBadge(0);
  if (crashReloadTimer) { clearTimeout(crashReloadTimer); crashReloadTimer = null; }
  setAppUrl(url);
  ownLoadUrl = url;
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
  if (!t || !base || isPasteUrl(t.href)) return false;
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
  try {
    const frame = topFrame(e, wc);
    const page = localPages.get(wc);
    return !!frame && !!page && kinds.includes(page.kind) && isLocalPage(wc, frame.url);
  } catch { return false; }
}

// Exact URL and capability of the last local chrome page for these contents.
const localPages = new WeakMap();
const normUrl = (u) => { try { return new URL(String(u)).href; } catch { return null; } };
function loadLocalPage(wc, kind, html) {
  const url = 'data:text/html;charset=utf-8,' + encodeURIComponent(`<!--cryptirc:${kind}-->` + html);
  localPages.set(wc, { url: normUrl(url), kind });
  return Promise.resolve(wc.loadURL(url)).catch(() => {});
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
      title: 'CryptIRC — Server Setup',
      icon: path.join(__dirname, 'icons', 'icon.png'),
      webPreferences: {
        preload: path.join(__dirname, 'preload.js'),
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
      },
    });
    // The same link/navigation policy as the main window.
    hardenContents(setup.webContents);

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
        if(!/^https?:\\/\\//.test(v)){errEl.textContent='URL must start with http:// or https://';return;}
        window.electronAPI.setupSubmit(v);
      }
      document.getElementById('connBtn').addEventListener('click',submit);
      document.getElementById('quitBtn').addEventListener('click',()=>window.electronAPI.setupQuit());
      urlEl.addEventListener('keydown',e=>{if(e.key==='Enter')submit();});
    </script></body></html>`;

    loadLocalPage(setup.webContents, 'setup', html);
  });
}

// ─── Connection-error page (loaded INTO the secure main window) ──────────────
function loadConfiguredServer(settings = readSettings()) {
  if (settings.kind === 'valid') { loadApp(settings.config.url || DEFAULT_URL); return; }
  showErrorPage(settings.previousUrl || '', settings.kind === 'blocked'
    ? `The saved server address is not allowed. ${SERVER_URL_HELP} Use Change Server to replace it.`
    : 'The saved settings are unreadable. They have not been changed. Restore them and retry, or use Change Server to replace them.', 'settings');
}

function showErrorPage(failedUrl, desc, code) {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  connectionGeneration++;
  documentGeneration++;
  ownLoadPending = false;
  appOrigins.clear();
  shownCertChange = null;
  certProblems.clear();
  setBadge(0);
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
  </style></head><body><div class="box">
    <h2>Connection Failed</h2>
    ${failedUrl ? `<p>Could not connect to:<br><code>${esc(failedUrl)}</code></p>` : ''}
    <p>Error: ${esc(desc)} (${esc(code)})</p>
    <div class="btns">
      <button class="change" id="changeBtn">Change Server</button>
      <button class="retry" id="retryBtn">Retry</button>
    </div>
  </div>
  <script>
    document.getElementById('changeBtn').addEventListener('click',()=>window.electronAPI.changeServer());
    document.getElementById('retryBtn').addEventListener('click',()=>window.electronAPI.retryLoad());
  </script></body></html>`;
  loadLocalPage(mainWindow.webContents, 'error', html);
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
  if (generation !== connectionGeneration || !isAppContents(wc) || !isAppOriginUrl(url)) return false;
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
  documentGeneration++;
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
  loadLocalPage(mainWindow.webContents, changed ? 'cert-changed' : 'error', html);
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
  if (!r || r.response !== 0 || shownCertChange !== c || wc.isDestroyed() || !isLocalPage(wc, wc.getURL())) return;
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
const isPasteUrl = (u) => { try { return /\/paste\//.test(new URL(u).pathname); } catch { return false; } };
// Reads the CURRENT app origins on every call, so Change Server takes effect
// without re-hardening (and for windows opened before the change).
const inApp = (u) => { const url = webUrl(u); return !!url && appOrigins.has(url.origin) && !isPasteUrl(url.href); };
// During navigation or while local chrome owns the document, the previous page
// is not allowed to keep using the native bridge or session permissions.
const trustedAppDocument = (u) => !ownLoadPending && mainWindow && !mainWindow.isDestroyed() &&
  !localPages.has(mainWindow.webContents) && inApp(u);

// Apply the policy to a webContents and, recursively, to every window it opens
// (detached channel windows included) — child windows otherwise get no guards.
function hardenContents(wc) {
  wc.setWindowOpenHandler(({ url: linkUrl }) => {
    if (!inApp(linkUrl)) { openExternalSafe(linkUrl); return { action: 'deny' }; }
    return { action: 'allow', overrideBrowserWindowOptions: {
      webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true },
    } };
  });
  const guardNav = (e, navUrl = e.url) => {
    if (isLocalPage(wc, navUrl)) return;     // our own error/setup page
    if (!inApp(navUrl)) { e.preventDefault(); openExternalSafe(navUrl); }
  };
  wc.on('will-navigate', guardNav);
  wc.on('will-redirect', (e, navUrl, isInPlace, isMainFrameArg) => {
    navUrl = e.url ?? navUrl;
    const isMainFrame = (e && typeof e.isMainFrame === 'boolean') ? e.isMainFrame : !!isMainFrameArg;
    // A redirect of the configured URL that WE asked the main window to load
    // and that stays on that server (http->https as in the INSTALL.md nginx
    // example, /cryptirc -> /cryptirc/) is the server itself: follow it and treat
    // the final origin as the app too. Bouncing it to the system browser left an
    // empty window, because the resulting ERR_ABORTED is (rightly) not an error.
    if (isMainFrame && ownLoadPending && mainWindow && !mainWindow.isDestroyed() && wc === mainWindow.webContents) {
      if (ownRedirectAllowed(navUrl)) { setAppUrl(navUrl); return; }
      // Anything else is refused with a clear page instead of a blank window.
      e.preventDefault();
      ownLoadPending = false;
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
    if (!isMainFrame || isLocalPage(wc, navUrl) || inApp(navUrl)) return;
    e.preventDefault();
    const target = webUrl(navUrl);
    if (target && appOrigins.has(target.origin)) openExternalSafe(target.href);   // a same-origin paste
  });
  wc.on('did-create-window', (child) => {
    // A window the app opened is the app too (for the LAN certificate check).
    if (appContents.has(wc)) appContents.add(child.webContents);
    hardenContents(child.webContents);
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
  ses.on('will-download', (e, item) => {
    let chain;
    try { chain = item.getURLChain(); } catch { chain = []; }
    if (!chain || !chain.length) { try { chain = [item.getURL()]; } catch { chain = []; } }
    if (downloadAllowed(chain, (origin) => appOrigins.has(origin)) && downloadAllowedNow()) return;
    e.preventDefault();
    console.error('[download] blocked:', certpin.cleanText(chain.at(-1) || '', 200));
  });
}

// ─── Main window ─────────────────────────────────────────────────────────────
function createWindow(settings) {
  const cfg = settings.config;
  const saved = cfg.bounds || {};
  mainWindow = new BrowserWindow({
    width: saved.width || 1200,
    height: saved.height || 800,
    x: saved.x,
    y: saved.y,
    minWidth: 400,
    minHeight: 300,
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
  if (cfg.isMaximized) mainWindow.maximize();

  mainWindow.webContents.session.setSpellCheckerLanguages(['en-US']);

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
    if (!isMainFrame) return;
    ownLoadPending = false;
    if (code === -3) return;
    if (certPageFor(failedUrl, code)) return;   // a refused/declined LAN certificate: explain it
    showErrorPage(failedUrl, desc, code);
  });
  // The navigation committed (redirects are over): later redirects are the
  // page's own and go through the normal same-origin policy.
  wc.on('did-navigate', (e, url) => {
    url = e.url ?? url;
    ownLoadPending = false;
    documentGeneration++;
    if (!isLocalPage(wc, url)) {
      localPages.delete(wc);
      shownCertChange = null;
    }
  });

  // Restore zoom, then persist it on change.
  mainWindow.webContents.on('did-finish-load', () => {
    if (typeof cfg.zoomLevel === 'number') mainWindow.webContents.setZoomLevel(cfg.zoomLevel);
  });
  mainWindow.webContents.on('zoom-changed', () => persistBounds());

  // External links / foreign navigation open in the browser (see hardenContents).
  appContents.add(mainWindow.webContents);
  hardenContents(mainWindow.webContents);

  loadConfiguredServer(settings);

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
    // Linux tray objects do not tell us whether the desktop displays the icon.
    if (!isQuitting && process.platform !== 'linux' && tray && !tray.isDestroyed()) {
      e.preventDefault(); mainWindow.hide();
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
  mainWindow.on('closed', () => { mainWindow = null; });

  // Flash + badge on unread/mention via the page title.
  mainWindow.webContents.on('page-title-updated', (e, title) => {
    if (!appFrameOrigin({ sender: wc, senderFrame: wc.mainFrame }, wc, trustedAppDocument)) return;
    if (title.includes('*')) mainWindow.flashFrame(true);
    const m = title.match(/[([](\d+)[)\]]/);
    setBadge(m ? Number(m[1]) : 0);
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
      if (response === 0 && mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.reload();
    }).catch(() => { unresponsivePromptOpen = false; });
  });
  mainWindow.on('responsive', () => { unresponsivePromptOpen = false; });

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

function setBadge(n) {
  const count = unreadCount(n);
  if (count !== null) { try { app.setBadgeCount(count); } catch {} }
}

// ─── Change-server flow (shared by tray, menu, error page) ───────────────────
async function changeServerFlow() {
  if (setupOpen) return;
  setupOpen = true;
  try {
    const settings = readSettings();
    const url = await showSetupPrompt(settings.kind === 'valid'
      ? settings.config.url || DEFAULT_URL : settings.previousUrl);
    if (!url) return;
    const cfg = { ...readSettings().config, url };
    if (!saveConfig(CONFIG_FILE, cfg)) {
      await showBox({ type: 'error', message: 'The server address could not be saved. No server was changed.' });
      return;
    }
    if (mainWindow && !mainWindow.isDestroyed()) loadConfiguredServer({ kind: 'valid', config: cfg });
    else createWindow({ kind: 'valid', config: cfg });
  } finally {
    setupOpen = false;
    if (!mainWindow && !isQuitting) app.quit();
  }
}

// ─── Application menu (visible Quit/Ctrl+Q, copy/paste, zoom, reload) ─────────
function buildMenu() {
  const isMac = process.platform === 'darwin';
  const template = [
    ...(isMac ? [{ role: 'appMenu' }] : []),
    {
      label: 'File',
      submenu: [
        { label: 'Change Server URL…', click: () => changeServerFlow() },
        { type: 'separator' },
        { label: 'Quit', accelerator: 'CmdOrCtrl+Q', click: () => { isQuitting = true; app.quit(); } },
      ],
    },
    { role: 'editMenu' },
    {
      label: 'View',
      submenu: [
        { role: 'reload' }, { role: 'forceReload' }, { type: 'separator' },
        { role: 'resetZoom' }, { role: 'zoomIn' }, { role: 'zoomOut' }, { type: 'separator' },
        { role: 'togglefullscreen' }, { role: 'toggleDevTools' },
      ],
    },
    { role: 'windowMenu' },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

// ─── IPC: native notifications ───────────────────────────────────────────────
const _activeNotifs = new Set();
const notificationTimes = [];
ipcMain.on('show-notification', (e, title, body, meta) => {
  try {
    const wc = mainWindow && !mainWindow.isDestroyed() ? mainWindow.webContents : null;
    const origin = appFrameOrigin(e, wc, trustedAppDocument);
    const input = origin && notificationInput(title, body, meta);
    if (!input || !Notification.isSupported()) return;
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
  const iconPath = path.join(__dirname, 'icons', 'icon.png');
  let trayIcon = nativeImage.createFromPath(iconPath).resize({ width: 16, height: 16 });
  if (trayIcon.isEmpty()) trayIcon = nativeImage.createFromPath(iconPath);
  if (trayIcon.isEmpty()) throw new Error('tray icon is unavailable');
  tray = new Tray(trayIcon);
  tray.setToolTip('CryptIRC');
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Show CryptIRC', click: restoreMainWindow },
    { label: 'Reload', click: () => { if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.reload(); } },
    { label: 'Change Server URL…', click: () => changeServerFlow() },
    { type: 'separator' },
    { label: 'Quit', click: () => { isQuitting = true; app.quit(); } },
  ]));
  tray.on('click', restoreMainWindow);
}

// Automatic download and install are intentionally disabled. Build feed metadata
// does not establish a trusted publisher. Re-enable only with a separately
// reviewed, fail-closed authenticity policy for each supported update target.

// ─── Process-level safety nets ───────────────────────────────────────────────
process.on('uncaughtException', (e) => console.error('[uncaughtException]', e));
process.on('unhandledRejection', (e) => console.error('[unhandledRejection]', e));

// ─── Windows notification app id ─────────────────────────────────────────────
if (process.platform === 'win32') app.setAppUserModelId('com.cryptirc.app');

// ─── App lifecycle ───────────────────────────────────────────────────────────
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', restoreMainWindow);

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

  app.whenReady().then(() => {
    buildMenu();
    createWindow(readSettings());
    try { createTray(); }
    catch (err) {
      console.error('[tray] unavailable:', err.message);
      try { tray?.destroy(); } catch {}
      tray = null;
    }
  });

  app.on('before-quit', () => { isQuitting = true; flushBoundsBeforeExit(); });
  app.on('activate', () => { if (!mainWindow) createWindow(readSettings()); else restoreMainWindow(); });
  app.on('window-all-closed', () => { if (!setupOpen) app.quit(); });
}
