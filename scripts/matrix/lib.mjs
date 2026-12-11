// Shared harness for the live test-matrix scripts (scripts/matrix/*.mjs).
// One test = one process: real CryptIRC installations (web + irc_core, own data folders and
// ports), raw IRC clients and headless Chromium over CDP, all inside the network namespace that
// reaches the test IRC servers at IRC_HOST (default 11.22.33.44).
//
// Environment:
//   CRYPTIRC_BIN, CRYPTIRC_CORE_BIN   build under test (required)
//   PREV_CRYPTIRC_BIN, PREV_CRYPTIRC_CORE_BIN   an older release (only tests that use it)
//   CRYPTIRC_WORKTREE                 worktree of the build under test; the browser helpers
//                                     (scripts/e2e-chat-checks.mjs, reaction-checks.mjs) are
//                                     loaded from there so they match its UI (default: ../..)
//   IRC_HOST, IRC_PORT, IRC_PORT_B    IRC server(s); IRC_PORT_B = a linked server (default IRC_PORT)
//   LIVE_DATA                         short folder for data dirs (unix socket paths!), default /tmp
//   CHROMIUM                          default /usr/bin/chromium
//   KEEP_LIVE_DATA=1                  keep the data folders
// Output: "ok …" / "NOT OK …" / "SKIP …" lines, a final "N check(s) failed" or "All live checks
// passed.", exit 1 on any failure. Nothing is assumed about how the build splits long
// messages: tests look only at what people see (rows in the chat), what the server relays
// (irc_message events) and what an ordinary IRC client receives.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import fs from 'node:fs/promises';
import {existsSync} from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
export const ENV = process.env;
export const {CRYPTIRC_BIN, CRYPTIRC_CORE_BIN, CHROMIUM} = ENV;
export const IRC_HOST = ENV.IRC_HOST || '11.22.33.44';
export const IRC_PORT = Number(ENV.IRC_PORT || 17020);
export const IRC_PORT_B = Number(ENV.IRC_PORT_B || IRC_PORT);
export const LINKED = IRC_PORT_B !== IRC_PORT;
export const WORKTREE = path.resolve(ENV.CRYPTIRC_WORKTREE || path.join(here, '..', '..'));
assert(CRYPTIRC_BIN && CRYPTIRC_CORE_BIN, 'Set CRYPTIRC_BIN and CRYPTIRC_CORE_BIN');
// The IRC core and IRC_HOST must agree (irc_core only dials public addresses).
process.env.IRC_HOST = IRC_HOST;

async function helper(name) {
  const own = path.join(WORKTREE, 'scripts', name);
  return import(pathToFileURL(existsSync(own) ? own : path.join(here, '..', name)).href);
}
const chat = await helper('e2e-chat-checks.mjs');
const reactions = await helper('reaction-checks.mjs');
export const {login, setUpRecovery, rememberDevice, acceptIdentity} = chat;
export const {reactionRow, reactionButton} = reactions;

export const q = JSON.stringify;
export const stamp = randomBytes(3).toString('hex');
export const password = 'TestOnly-Password-91!', vault = 'TestOnly-Vault-92!';
export const BUNDLE_WAIT = 150000;   // key bundles over CTCP are paced (flood limits)
export const pause = ms => new Promise(r => setTimeout(r, ms));
export const children = [], sockets = [], tcp = [], accounts = [];
export let root = null;
let failures = 0, passes = 0, skips = 0;

export async function begin(tag) {
  root = await fs.mkdtemp(path.join(ENV.LIVE_DATA || os.tmpdir(), tag + '-'));
  console.log(`# ${tag}: IRC ${IRC_HOST}:${IRC_PORT}${LINKED ? ' + ' + IRC_PORT_B : ''}, build ${CRYPTIRC_BIN}, stamp ${stamp}`);
  return root;
}
export const check = (message, value) => {
  if (value) { passes++; console.log('ok ' + message); }
  else { failures++; console.log('NOT OK ' + message); }
  return !!value;
};
export const skip = (message, why) => { skips++; console.log(`SKIP ${message} (${why})`); };
export const note = message => console.log('# ' + message);
export async function waitFor(fn, name, timeout = 30000) {
  const stop = Date.now() + timeout;
  while (Date.now() < stop) {
    const result = await fn();
    if (result) return result;
    await pause(150);
  }
  throw new Error('Timed out: ' + name);
}
export const settles = (fn, timeout) => waitFor(async () => { try { return await fn(); } catch (_) { return false; } }, '', timeout).then(() => true, () => false);

export function start(file, args, env) {
  // stdout too: the web server's tracing log (e.g. push decisions at debug level) goes there.
  const child = spawn(file, args, {env, stdio: ['ignore', 'pipe', 'pipe'], detached: true});
  child.logs = '';
  // Every complete stderr line also goes through child.hooks (count log lines over a long run).
  child.hooks = [];
  let part = '';
  const take = c => {
    child.logs = (child.logs + c).slice(-20000);
    if (!child.hooks.length) return;
    const lines = (part + c).split('\n'); part = lines.pop();
    for (const l of lines) for (const h of child.hooks) h(l);
  };
  child.stderr.on('data', take);
  child.stdout.on('data', take);
  children.push(child);
  return child;
}
export const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer();
  s.once('error', reject);
  s.listen(0, '127.0.0.1', () => { const {port} = s.address(); s.close(e => e ? reject(e) : resolve(port)); });
});

// ── One CryptIRC installation (web + irc_core) ──
export async function installation(name, {web = CRYPTIRC_BIN, core = CRYPTIRC_CORE_BIN, port = null, data = null, env: extra = {}} = {}) {
  data ||= path.join(root, name);
  await fs.mkdir(data, {recursive: true});
  const settings = path.join(data, 'admin_settings.json');
  if (!existsSync(settings)) await fs.writeFile(settings, JSON.stringify({registration_open: true, captcha_enabled: false}));
  port ||= await freePort();
  const base = `http://localhost:${port}/cryptirc`;
  const env = {...process.env, CRYPTIRC_DATA: data, CRYPTIRC_BASE_PATH: '/cryptirc', CRYPTIRC_BASE_URL: base,
    CRYPTIRC_PORT: String(port), CRYPTIRC_HSTS: 'off', RUST_LOG: ENV.MATRIX_RUST_LOG || 'warn', ...extra};
  const inst = {name, data, base, port, env, webBin: web, coreBin: core};
  inst.core = start(core, [], env);
  await waitFor(() => fs.stat(path.join(data, 'irc-core.sock')).catch(() => null), name + ' irc core');
  inst.web = start(web, [], env);
  await waitFor(() => fetch(base + '/auth/status').then(r => r.ok).catch(() => false), name + ' web');
  return inst;
}
async function stopChild(child, name) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  try { process.kill(-child.pid, 'SIGTERM'); } catch (_) {}
  await waitFor(() => child.exitCode !== null || child.signalCode !== null, name + ' stopped', 20000)
    .catch(async () => { try { process.kill(-child.pid, 'SIGKILL'); } catch (_) {} await pause(1000); });
}
// Restart only the web server (the IRC core keeps the IRC connections).
export async function restartWeb(inst, {web = inst.webBin, downMs = 0} = {}) {
  await stopChild(inst.web, inst.name + ' web');
  await waitFor(() => fetch(inst.base + '/auth/status').then(() => false, () => true), inst.name + ' web port free', 10000).catch(() => {});
  if (downMs) await pause(downMs);
  inst.webBin = web;
  inst.web = start(web, [], inst.env);
  await waitFor(() => fetch(inst.base + '/auth/status').then(r => r.ok).catch(() => false), inst.name + ' web restarted', 30000);
}
// Stop web + core and start the given binaries on the same data folder and port (upgrade,
// rollback, or a full restart).
export async function replaceInstallation(inst, {web = inst.webBin, core = inst.coreBin} = {}) {
  await stopChild(inst.web, inst.name + ' web');
  await stopChild(inst.core, inst.name + ' core');
  await fs.rm(path.join(inst.data, 'irc-core.sock'), {force: true}).catch(() => {});
  inst.webBin = web; inst.coreBin = core;
  inst.core = start(core, [], inst.env);
  await waitFor(() => fs.stat(path.join(inst.data, 'irc-core.sock')).catch(() => null), inst.name + ' irc core (replaced)');
  inst.web = start(web, [], inst.env);
  await waitFor(() => fetch(inst.base + '/auth/status').then(r => r.ok).catch(() => false), inst.name + ' web (replaced)', 30000);
}
export async function request(base, route, body, token) {
  const res = await fetch(base + route, {method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined,
    headers: {...(body ? {'Content-Type': 'application/json'} : {}), ...(token ? {Authorization: 'Bearer ' + token} : {})}});
  return {status: res.status, data: await res.json().catch(() => null)};
}
// A WebSocket of the account (no browser): sees every event the server sends the account,
// including irc_message events with the text exactly as it travelled over IRC.
export async function observer(base, token) {
  const socket = new WebSocket(base.replace('http', 'ws') + '/ws');
  sockets.push(socket);
  const events = [];
  socket.onmessage = e => { try { events.push(JSON.parse(e.data)); } catch (_) {} };
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  const send = m => socket.send(JSON.stringify(m));
  send({type: 'auth', token, e2e: 2});
  const wait = (pred, name, timeout) => waitFor(() => events.find(pred), name, timeout);
  const waitAfter = (at, pred, name, timeout) => waitFor(() => events.slice(at).find(pred), name, timeout);
  await wait(e => e.type === 'auth_ok', 'websocket auth');
  return {socket, events, send, wait, waitAfter};
}
// An account with a connected IRC network (registered over HTTP, vault unlocked, the
// private-message encryption setting answered). Returns {nick, inst, obs, id, token}.
export async function account(inst, nick, enabled, port = IRC_PORT, {network = {}} = {}) {
  const reg = await request(inst.base, '/auth/register', {username: nick, password});
  assert.equal(reg.status, 200, nick + ' register: ' + q(reg.data));
  const {data} = await request(inst.base, '/auth/login', {username: nick, password});
  const obs = await observer(inst.base, data.token);
  obs.send({type: 'unlock_vault', passphrase: vault});
  await obs.wait(e => e.type === 'vault_unlocked', nick + ' vault');
  if (enabled !== null) {
    obs.send({type: 'e2e_set_dm_policy', enabled, asked: true});
    await obs.wait(e => e.type === 'e2e_dm_policy' && e.enabled === enabled, nick + ' encryption setting');
  }
  const label = 'Test IRC ' + nick;
  obs.send({type: 'add_network', network: {id: crypto.randomUUID(), label, server: IRC_HOST, port, tls: false,
    tls_accept_invalid_certs: false, nick, username: nick, realname: 'matrix live', auto_join: [], sasl_external: false,
    auto_reconnect: false, ...network}});
  const state = await obs.wait(e => e.type === 'state' && e.networks.some(n => n.config.label === label), nick + ' network');
  const id = state.networks.find(n => n.config.label === label).config.id;
  obs.send({type: 'connect', id});
  await obs.wait(e => e.type === 'connected' && e.conn_id === id, nick + ' registered on IRC', 60000);
  const acct = {nick, inst, obs, id, token: data.token, port};
  accounts.push(acct);
  return acct;
}
// The nick the IRC server knows the account by right now (after 433 retries / NICK changes).
export const liveNick = acct => acct.page.evaluate(`(networks.find(n=>n.config.id===${q(acct.id)})||{}).nick||null`);

// ── Chromium over CDP ──
export async function chromium(profile, base, {mobile = false} = {}) {
  const dir = path.join(root, 'chrome-' + profile);
  const chrome = start(CHROMIUM || '/usr/bin/chromium', ['--headless=new', '--no-sandbox', '--disable-gpu',
    '--disable-dev-shm-usage', '--disable-background-networking', '--disable-component-update',
    '--remote-debugging-port=0', '--user-data-dir=' + dir, '--no-first-run', 'about:blank'], process.env);
  const cdpPort = await waitFor(async () => {
    if (chrome.exitCode !== null) throw new Error('Chromium exited: ' + chrome.logs);
    return Number((await fs.readFile(path.join(dir, 'DevToolsActivePort'), 'utf8').catch(() => '')).split('\n')[0]);
  }, 'Chromium DevTools');
  const targets = await (await fetch(`http://127.0.0.1:${cdpPort}/json`)).json();
  const socket = new WebSocket(targets.find(x => x.type === 'page').webSocketDebuggerUrl);
  sockets.push(socket);
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  let id = 0;
  const pending = new Map(), errors = [], frames = [], received = [];
  socket.onmessage = e => {
    const m = JSON.parse(e.data);
    if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
    if (m.method === 'Network.webSocketFrameSent') frames.push(m.params.response.payloadData);
    if (m.method === 'Network.webSocketFrameReceived') { received.push(m.params.response.payloadData); if (received.length > 4000) received.splice(0, 2000); }
    // A native confirm()/alert() blocks the page (and every evaluate): answer it like a user who
    // agrees, and say so in the log.
    if (m.method === 'Page.javascriptDialogOpening') {
      console.log(`# ${profile}: browser dialog (${m.params.type}) "${String(m.params.message).slice(0, 160)}" — accepted`);
      socket.send(JSON.stringify({id: ++id, method: 'Page.handleJavaScriptDialog', params: {accept: true}}));
    }
    if (!pending.has(m.id)) return;
    const {resolve, reject} = pending.get(m.id);
    pending.delete(m.id);
    if (m.error) reject(new Error(m.error.message)); else resolve(m.result);
  };
  socket.onclose = () => { for (const {reject} of pending.values()) reject(new Error('CDP socket closed')); pending.clear(); };
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const commandId = ++id;
    pending.set(commandId, {resolve, reject});
    try { socket.send(JSON.stringify({id: commandId, method, params})); } catch (e) { pending.delete(commandId); reject(e); }
  });
  const evaluate = async expression => {
    const r = await send('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true, userGesture: true});
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  await send('Runtime.enable');
  await send('Network.enable');
  await send('Page.enable');
  if (mobile) await send('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 2, mobile: true});
  await send('Page.addScriptToEvaluateOnNewDocument', {source:
    "try{localStorage.setItem('cryptirc_e2e_fix_popups','off')}catch(_){}"});
  await send('Page.navigate', {url: base + '/'});
  await waitFor(() => evaluate("document.readyState==='complete' && typeof doLogin==='function'").catch(() => false), 'login page');
  return {send, evaluate, errors, frames, received, chrome, dir, profile};
}
export async function closeChromium(page) {
  try { process.kill(-page.chrome.pid, 'SIGKILL'); } catch (_) {}
  await waitFor(() => page.chrome.exitCode !== null || page.chrome.signalCode !== null, 'Chromium stopped', 10000).catch(() => {});
}
export const promptOpen = "document.getElementById('custom-prompt-overlay').classList.contains('open')";
export const promptText = "document.getElementById('custom-prompt-msg').textContent";
export const promptInput = "document.getElementById('custom-prompt-input')";
// Sign the account in in a new browser. setup: set encryption up on it (new recovery code);
// code: a fresh browser of an account with encryption: enter the recovery code.
export async function device(acct, profile, {setup = true, code = null, remember = true, mobile = false, encryption = null} = {}) {
  const page = await chromium(profile, acct.inst.base, {mobile});
  await login(page, acct.nick, password, waitFor, {encryption});
  await waitFor(() => page.evaluate('!!window.E2E && E2E._vaultUp && E2E._krReceived && networks.some(n=>n.connected)').catch(() => false),
    acct.nick + ' browser ready (' + profile + ')', 60000);
  await page.evaluate("document.getElementById('e2e-dm-question')?.remove()");
  if (code) {
    await page.evaluate('void e2ePromptDeviceUnlock()');
    await waitFor(() => page.evaluate(`${promptOpen}&&${promptText}.includes('Enter your E2E recovery code')`), profile + ' recovery prompt');
    await page.evaluate(`${promptInput}.value=${q(code)};document.getElementById('custom-prompt-ok').click()`);
    await waitFor(() => page.evaluate("E2E.keyReady&&E2E._bootPhase==='ready'"), profile + ' unlocked with the recovery code', 40000);
  } else if (setup) {
    await page.evaluate('void e2ePromptDeviceUnlock()');
    acct.code = await setUpRecovery(page, waitFor, check, {remember});
  }
  acct.remember = remember;
  if (!acct.page) acct.page = page;
  return page;
}
export async function compose(page, network, target, text) {
  await page.evaluate('setActive(' + q(network) + ',' + q(target) + ');' +
    "document.getElementById('msg-input').focus();document.getElementById('msg-input').value=" + q(text));
  await page.send('Input.dispatchKeyEvent', {type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r'});
  await page.send('Input.dispatchKeyEvent', {type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13});
}
export const buf = (acct, target, page = acct.page) => page.evaluate(`getBuf(${q(acct.id)},${q(target)}).map(m=>({text:String(m.text),
  encrypted:!!m.encrypted,from:m.from||null,kind:m.kind||m.type||null,action:m.e2eSetupAction||null}))`);
export const hasLine = async (acct, target, re, page) => (await buf(acct, target, page)).some(m => re.test(m.text));
// Is this reaction chip SHOWN on the message, as the page renders it (messageReactionFor: the live
// reaction state or this browser's saved reactions — never a private map that only some paths
// fill; plain messages have no reactionRef at all)? own: it is the account's own reaction (the
// pressed chip); gone: the message is shown and can be reacted to, and has NO such chip (a
// missing row is never "gone"). Opens the chat only when it is not the open one (each switch
// sends a Sync).
export const chipShown = (acct, target, text, emoji, {page = acct.page, own = false, gone = false} = {}) => page.evaluate(`(()=>{
  if(!isActive(${q(acct.id)},${q(target)}))_sidebarActivate(${q(acct.id)},${q(target)});
  const r=${reactionRow(text)};const x=r&&messageReactionFor(r);if(!x)return false;
  const who=x.counts&&x.counts.get(${q(emoji)});
  return ${gone ? '!who' : `!!who&&(${own ? "who.has('')" : 'true'})`};})()`);
// Record every toast the page shows (window.__toasts): "Too many reactions…" and the like are
// toasts, not chat lines.
export const watchToasts = page => page.evaluate(`(()=>{if(!window.__toasts){window.__toasts=[];const o=showToast;
  showToast=function(m,...a){try{window.__toasts.push(String(m));}catch(_){}return o.call(this,m,...a);};}return true;})()`);
export const toasts = page => page.evaluate('window.__toasts||[]');
export const hasMsg = (acct, target, text, {encrypted = null, page = acct.page} = {}) =>
  page.evaluate(`getBuf(${q(acct.id)},${q(target)}).some(m=>m.text===${q(text)}${encrypted === null ? '' : `&&!!m.encrypted===${encrypted}`})`);
export const countMsg = (acct, target, text, page = acct.page) =>
  page.evaluate(`getBuf(${q(acct.id)},${q(target)}).filter(m=>m.text===${q(text)}).length`);
export const draftIs = (page, text) => page.evaluate(`document.getElementById('msg-input').value===${q(text)}`);
// Rows SHOWN in the chat with `peer` whose text contains `token`: their text (zero-width
// marks removed). The black-box view of "one row with the whole message".
export async function shownRows(acct, peer, token, page = acct.page) {
  return page.evaluate(`(()=>{setActive(${q(acct.id)},${q(peer)});if(typeof renderChat==='function')renderChat();
    return [...document.querySelectorAll('#chat-area .msg-row')].filter(r=>r.textContent.includes(${q(token)}))
      .map(r=>{const b=r.querySelector('.msg-body')||r;return {text:b.textContent.replace(/[\\u2063\\u200b]/g,''),marker:/\\u2063/.test(b.textContent)};});})()`);
}
// The full message is shown exactly once, as one row whose body contains the whole text.
export async function shownOnce(acct, peer, text, page = acct.page) {
  const head = text.slice(0, 24);
  const rows = await shownRows(acct, peer, head, page);
  return rows.length === 1 && rows[0].text.includes(text);
}
// Did any irc_message the account's server relayed contain this text (i.e. it travelled in clear)?
export const clearOnWire = (acct, text, at = 0) => acct.obs.events.slice(at).some(e => ['irc_message', 'irc_echo', 'irc_notice'].includes(e.type) &&
  typeof e.text === 'string' && e.text.includes(text.slice(0, 40)));
export async function reload(acct, peer, page = acct.page) {
  const old = await page.evaluate('performance.timeOrigin');
  await page.send('Page.reload');
  if (!acct.remember) {
    await waitFor(() => page.evaluate(`performance.timeOrigin!==${old}&&document.readyState==='complete'&&!!window._appShown&&
      !!window.E2E&&E2E._vaultUp&&E2E._krReceived&&networks.some(n=>n.connected)`).catch(() => false), acct.nick + ' reopened (locked)', 60000);
    await page.evaluate(`document.getElementById('e2e-dm-question')?.remove()`);
    await pause(1000);
    await page.evaluate('void e2ePromptDeviceUnlock()');
    await waitFor(() => page.evaluate(promptOpen), 'recovery prompt');
    await page.evaluate(`${promptInput}.value=${q(acct.code)};document.getElementById('custom-prompt-ok').click()`);
  }
  await waitFor(() => page.evaluate(`performance.timeOrigin!==${old}&&document.readyState==='complete'&&
    !!window._appShown&&!!window.E2E&&E2E.keyReady&&E2E.identityReady&&E2E._bootPhase==='ready'&&networks.some(n=>n.connected)`).catch(() => false),
    acct.nick + ' reopened with encryption ready', 60000);
  await page.evaluate(`document.getElementById('e2e-dm-question')?.remove();${peer ? `setActive(${q(acct.id)},${q(peer)})` : ''}`);
}
// Bring an open page back after its server restarted (or was replaced): sign in again if it
// was signed out, unlock the vault if asked, enter the recovery code if encryption is locked.
// Returns what had to be done ({signedOut, vault, code}).
export async function resume(acct, page = acct.page, timeout = 90000) {
  const did = {signedOut: false, vault: false, code: false};
  const stop = Date.now() + timeout;
  while (Date.now() < stop) {
    const s = await page.evaluate(`({auth:document.getElementById('auth-screen')?.style.display==='flex',
      vault:!!document.getElementById('vault-overlay')?.classList.contains('show'),shown:!!window._appShown,ws:typeof _wsReady==='function'&&_wsReady(),
      net:typeof networks!=='undefined'&&networks.some(n=>n.connected),e2e:!!window.E2E&&E2E.keyReady&&E2E._bootPhase==='ready',
      vaultUp:!!window.E2E&&E2E._vaultUp,kr:!!window.E2E&&E2E._krReceived,prompt:${promptOpen}})`).catch(() => null);
    if (!s) { await pause(500); continue; }
    if (s.auth) {
      did.signedOut = true;
      await login(page, acct.nick, password, waitFor, {encryption: null}).catch(() => {});
    } else if (s.vault) {
      did.vault = true;
      await page.evaluate(`document.getElementById('vault-pass').value=(document.getElementById('vault-pass2')||{}).value=${q(vault)};doUnlock()`);
      await pause(1500);
    } else if (s.shown && s.ws && s.vaultUp && s.kr && !s.e2e && acct.code) {
      if (!s.prompt) await page.evaluate('void e2ePromptDeviceUnlock()').catch(() => {});
      if (await settles(() => page.evaluate(promptOpen), 5000)) {
        did.code = true;
        await page.evaluate(`${promptInput}.value=${q(acct.code)};document.getElementById('custom-prompt-ok').click()`);
        await settles(() => page.evaluate("E2E.keyReady&&E2E._bootPhase==='ready'"), 30000);
      }
    } else if (s.shown && s.ws && s.e2e && s.net) {
      await page.evaluate("document.getElementById('e2e-dm-question')?.remove()");
      return did;
    }
    await pause(700);
  }
  throw new Error('Timed out: ' + acct.nick + ' page back after the restart');
}
export async function logs(acct, target) {
  const at = acct.obs.events.length;
  acct.obs.send({type: 'get_logs', conn_id: acct.id, target, limit: 500});
  const ev = await acct.obs.waitAfter(at, e => e.type === 'log_lines' && e.target === target, 'logs ' + target, 15000).catch(() => null);
  return ev ? ev.lines : null;
}
export async function join(acct, channel) {
  await compose(acct.page, acct.id, 'status', '/join ' + channel);
  await waitFor(() => acct.page.evaluate(`!!networks.find(n=>n.config.id===${q(acct.id)})?.channels?.some(c=>c.name.toLowerCase()===${q(channel.toLowerCase())})`),
    acct.nick + ' joined ' + channel, 30000);
}
// Turn the Signal chat with `peer` on from `acct` and wait for the session (CTCP key exchange
// on networks without the module).
export const dmKey = (acct, peerNick) => `_e2eDmKey(${q(peerNick)},${q(acct.id)})`;
export async function encryptOn(acct, peer, timeout = BUNDLE_WAIT) {
  await compose(acct.page, acct.id, peer.nick || peer, '/encrypt on ' + (peer.nick || peer));
  const key = dmKey(acct, peer.nick || peer);
  await waitFor(() => acct.page.evaluate(`!!E2E.dmSessions[${key}] && !E2E._pendingOn?.[${key}]`).catch(() => false),
    `${acct.nick} has a Signal session with ${peer.nick || peer}`, timeout);
}
// Both directions encrypted: a sets it up, b's /encrypt on finds the session.
export async function encryptedPair(a, b) {
  await encryptOn(a, b);
  const hello = 'pair hello ' + stamp + ' ' + a.nick;
  await compose(a.page, a.id, b.nick, hello);
  await waitFor(() => hasMsg(b, a.nick, hello, {encrypted: true}), `${b.nick} decrypts ${a.nick}`, 60000);
  await compose(b.page, b.id, a.nick, '/encrypt on ' + a.nick);
  await waitFor(() => b.page.evaluate(`!!E2E.dmSessions[${dmKey(b, a.nick)}] && !E2E._pendingOn?.[${dmKey(b, a.nick)}]`), `${b.nick} turned the chat on`, 60000);
  const back = 'pair back ' + stamp + ' ' + b.nick;
  await compose(b.page, b.id, a.nick, back);
  await waitFor(() => hasMsg(a, b.nick, back, {encrypted: true}), `${a.nick} decrypts ${b.nick}`, 60000);
}

// ── Ordinary IRC clients (raw sockets: no CAP, no tags) ──
export async function rawClient(nick, {port = IRC_PORT, errmsg = false, onLine = null} = {}) {
  const socket = net.createConnection(port, IRC_HOST);
  tcp.push(socket);
  const lines = [], isupport = {};
  const send = line => socket.write(line + '\r\n');
  let input = '';
  socket.setEncoding('utf8');
  socket.on('error', () => {});
  socket.on('data', chunk => {
    input += chunk;
    const got = input.split('\r\n');
    input = got.pop();
    for (const line of got) {
      lines.push(line);
      if (line.startsWith('PING ')) send('PONG ' + line.slice(5));
      const sp = line.split(' ');
      if (sp[1] === '005') for (const t of sp.slice(3)) { if (t.startsWith(':')) break; const [k, v] = t.split('='); isupport[k] = v ?? true; }
      const m = /^:([^! ]+)![^ ]+ PRIVMSG [^ ]+ :\u0001([A-Za-z]+)(.*?)\u0001?$/.exec(line);
      if (m && errmsg && m[2] !== 'ACTION') send(`NOTICE ${m[1]} :\u0001ERRMSG ${m[2]}${m[3]} :Unknown CTCP query\u0001`);
      if (onLine) onLine(line, send);
    }
  });
  await new Promise((resolve, reject) => { socket.once('connect', resolve); socket.once('error', reject); });
  send('NICK ' + nick);
  send(`USER ${nick.slice(0, 9)} 0 * :plain IRC client`);
  await waitFor(() => lines.some(l => / 001 /.test(l)), nick + ' registered', 45000);
  const self = {nick, lines, send, socket, isupport, close: () => { try { send('QUIT :bye'); } catch (_) {} socket.destroy(); }};
  // ratbox / bahamut style servers: the welcome may name a truncated nick
  const welcome = lines.find(l => / 001 /.test(l));
  self.nick = welcome.split(' ')[2];
  return self;
}
// PRIVMSG texts `from` sent to `target`, as the ordinary client received them.
export const said = (client, from, target, at = 0) => client.lines.slice(at)
  .filter(l => l.toLowerCase().startsWith(`:${from.toLowerCase()}!`) && l.split(' ')[1] === 'PRIVMSG' && l.split(' ')[2].toLowerCase() === target.toLowerCase())
  .map(l => l.slice(l.indexOf(' :', l.indexOf(' PRIVMSG ')) + 2));
// (The key-exchange CTCP is "CRYPTIRC <version> <letter> …"; a notice that names a release,
// "CryptIRC 0.5.48 or older", is not wire text.)
export const leaked = t => /\u0001|CRYPTIRC [0-9]+ [a-z]( |$)|CTCP CRYPTIRC|ERRMSG|^e2r1p?:|\[e2e|^\+?OK |e2edm|e2epsk/i.test(String(t));

export async function dump() {
  for (const acct of accounts) {
    for (const page of [acct.page, acct.page2].filter(Boolean)) {
      const info = await page.evaluate(`({block:E2E.lastBlockReason||null,draft:document.getElementById('msg-input').value,
        rows:Object.entries(buffers).map(([k,v])=>[k,v.slice(-10).map(m=>(m.encrypted?'[enc] ':'')+String(m.text).slice(0,160))])})`).catch(e => String(e));
      console.log('--- ' + acct.nick + (page === acct.page2 ? ' (2nd browser)' : '') + ' ' + JSON.stringify(info, null, 1).slice(0, 6000));
    }
  }
}
// What an account's page shows right now (for a failed check): connection, send queue, the
// last status-window lines (server refusals such as 439/707, Excess Flood) and the chat.
export async function diag(acct, peer, page = acct.page) {
  const d = await page.evaluate(`(()=>{const n=networks.find(n=>n.config.id===${q(acct.id)});
    const st=getBuf(${q(acct.id)},'status').slice(-8).map(m=>String(m.text).slice(0,160));
    const ch=${peer ? `getBuf(${q(acct.id)},${q(peer)}).slice(-4).map(m=>(m.encrypted?'[enc] ':'')+String(m.text).slice(0,120))` : '[]'};
    let rq=null;try{rq=_rateQueue.length}catch(_){}
    return {connected:!!n?.connected,nick:n?.nick,queue:rq,block:window.E2E?.lastBlockReason||null,status:st,chat:ch};})()`).catch(e => String(e));
  const ev = acct.obs.events.filter(e => /error|disconnect|refus|flood|warn/i.test(e.type) || /flood|too fast|target change|439|707/i.test(String(e.text || ''))).slice(-6)
    .map(e => ({type: e.type, text: String(e.text || e.message || e.reason || '').slice(0, 160)}));
  note(`diag ${acct.nick}: ${q(d)} events ${q(ev)}`);
}
// After a disconnect (Excess Flood, …): connect the account again so the rest of a test still
// tells something. Returns true if it had to.
export async function ensureConnected(acct) {
  const up = await acct.page.evaluate(`!!networks.find(n=>n.config.id===${q(acct.id)})?.connected`).catch(() => true);
  if (up) return false;
  note(`${acct.nick} was disconnected; connecting again`);
  const at = acct.obs.events.length;
  acct.obs.send({type: 'connect', id: acct.id});
  await acct.obs.waitAfter(at, e => e.type === 'connected' && e.conn_id === acct.id, acct.nick + ' reconnected', 60000).catch(() => {});
  await pause(3000);
  return true;
}
export function noPageErrors() {
  for (const acct of accounts) for (const page of [acct.page, acct.page2].filter(Boolean))
    check(acct.nick + ': no page errors', page.errors.length === 0 || (console.log('# page errors: ' + q(page.errors.slice(0, 5))), false));
}

// Run the test body, then stop everything and exit with the result.
export async function main(tag, body) {
  try {
    await begin(tag);
    await body();
  } catch (error) {
    failures++;
    console.log('NOT OK ' + (error?.stack || error).toString().split('\n').slice(0, 3).join(' | '));
    await dump().catch(() => {});
    for (const c of children) if (!String(c.spawnfile).includes('chrom') && c.logs && /panic|error/i.test(c.logs)) console.log('--- process log ---\n' + c.logs.slice(-3000));
  } finally {
    for (const s of tcp) s.destroy();
    for (const s of sockets) try { s.close(); } catch (_) {}
    for (const c of children) try { process.kill(-c.pid, 'SIGTERM'); } catch (_) {}
    await pause(1500);
    for (const c of children) try { process.kill(-c.pid, 'SIGKILL'); } catch (_) {}
    if (!ENV.KEEP_LIVE_DATA && root) await fs.rm(root, {recursive: true, force: true}).catch(() => {});
  }
  console.log(`# ${passes} passed, ${failures} failed, ${skips} skipped`);
  console.log(failures ? `${failures} check(s) failed` : 'All live checks passed.');
  process.exit(failures ? 1 : 0);
}
