// Live check: private chats closed on a phone stay closed when the phone app is closed right
// away and reopened, with a second ("desktop") browser on the same account.
// One CryptIRC installation (web + irc_core, own data folder), one account, ordinary IRC
// clients that private-message it, and two headless Chromium profiles over CDP.
//
// Run it inside the network namespace that reaches the test IRC server:
//   CRYPTIRC_BIN=…/release/cryptirc CRYPTIRC_CORE_BIN=…/release/irc_core \
//   IRC_HOST=11.22.33.44 IRC_PORT=17020 [CHROMIUM=/usr/bin/chromium] [LIVE_DATA=dir] [ROUNDS=n] \
//   testnet-ns.sh <workdir> node scripts/test-closed-pms-live.mjs
//
// Scenarios (each round, phone = mobile viewport):
//  A  close each chat with its ✕ in Messages, kill the phone's browser at once (no page-hide).
//  B  "Close all" in Messages, the page is hidden, then the browser is killed.
//  C  close while the desktop keeps saving preferences in the background, kill at once.
//  D  close, kill at once, then the web server restarts and the phone signs in again.
//  F  like A, but only the page's process dies (the browser and its storage survive).
//  G  like A, but the phone stays open 4 s first.
//  H  every save of the phone is lost (vault locked / dead socket), then its page dies.
//  E  a chat closed on the phone is reopened on purpose on the desktop: it must come back
//     on the phone; a new message from a closed chat's nick must reopen that chat.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {login} from './e2e-chat-checks.mjs';

const {CRYPTIRC_BIN, CRYPTIRC_CORE_BIN, CHROMIUM} = process.env;
const IRC_HOST = process.env.IRC_HOST || '11.22.33.44';
const IRC_PORT = Number(process.env.IRC_PORT || 17020);
const ROUNDS = Number(process.env.ROUNDS || 1);
const ONLY = process.env.SCENARIOS || 'ABCDEFGH';
assert(CRYPTIRC_BIN && CRYPTIRC_CORE_BIN, 'Set CRYPTIRC_BIN and CRYPTIRC_CORE_BIN');
const q = JSON.stringify;
const stamp = randomBytes(3).toString('hex');
const password = 'TestOnly-Password-91!', vault = 'TestOnly-Vault-92!';
const root = await fs.mkdtemp(path.join(process.env.LIVE_DATA || os.tmpdir(), 'cpm-'));
const children = [], sockets = [], tcp = [];
const pause = ms => new Promise(r => setTimeout(r, ms));
let failures = 0;
const check = (message, value) => {
  if (value) console.log('ok ' + message);
  else { failures++; console.log('NOT OK ' + message); }
  return !!value;
};
async function waitFor(fn, name, timeout = 30000) {
  const stop = Date.now() + timeout;
  while (Date.now() < stop) {
    const result = await fn();
    if (result) return result;
    await pause(150);
  }
  throw new Error('Timed out: ' + name);
}
function start(file, args, env) {
  const child = spawn(file, args, {env, stdio: ['ignore', 'ignore', 'pipe'], detached: true});
  child.logs = '';
  child.stderr.on('data', c => { child.logs = (child.logs + c).slice(-20000); });
  children.push(child);
  return child;
}
const kill = (child, sig = 'SIGKILL') => { try { process.kill(-child.pid, sig); } catch (_) {} };
const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer();
  s.once('error', reject);
  s.listen(0, '127.0.0.1', () => { const {port} = s.address(); s.close(e => e ? reject(e) : resolve(port)); });
});

// ── CryptIRC ──
const inst = {};
async function startWeb() {
  inst.web = start(CRYPTIRC_BIN, [], inst.env);
  await waitFor(() => fetch(inst.base + '/auth/status').then(r => r.ok).catch(() => false), 'web');
}
async function installation() {
  const data = path.join(root, 'd');
  await fs.mkdir(data, {recursive: true});
  await fs.writeFile(path.join(data, 'admin_settings.json'), JSON.stringify({registration_open: true, captcha_enabled: false}));
  const port = await freePort();
  inst.base = `http://localhost:${port}/cryptirc`;
  inst.env = {...process.env, CRYPTIRC_DATA: data, CRYPTIRC_BASE_PATH: '/cryptirc', CRYPTIRC_BASE_URL: inst.base,
    CRYPTIRC_PORT: String(port), CRYPTIRC_HSTS: 'off', RUST_LOG: 'warn'};
  inst.core = start(CRYPTIRC_CORE_BIN, [], inst.env);
  await waitFor(() => fs.stat(path.join(data, 'irc-core.sock')).catch(() => null), 'irc core');
  await startWeb();
}
async function request(route, body) {
  const res = await fetch(inst.base + route, {method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined,
    headers: body ? {'Content-Type': 'application/json'} : {}});
  return {status: res.status, data: await res.json().catch(() => null)};
}
// A passive session: sees every preferences broadcast (what the server stored).
async function observer(token) {
  const socket = new WebSocket(inst.base.replace('http', 'ws') + '/ws');
  sockets.push(socket);
  const events = [];
  socket.onmessage = e => events.push(JSON.parse(e.data));
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  const send = m => socket.send(JSON.stringify(m));
  send({type: 'auth', token, e2e: 2});
  const wait = (pred, name, timeout) => waitFor(() => events.find(pred), name, timeout);
  await wait(e => e.type === 'auth_ok', 'websocket auth');
  return {events, send, wait, socket};
}
const acct = {};
async function account() {
  acct.nick = 'cpm' + stamp;
  assert.equal((await request('/auth/register', {username: acct.nick, password})).status, 200);
  const {data} = await request('/auth/login', {username: acct.nick, password});
  acct.token = data.token;
  const obs = await observer(data.token);
  obs.send({type: 'unlock_vault', passphrase: vault});
  await obs.wait(e => e.type === 'vault_unlocked', 'vault');
  obs.send({type: 'e2e_set_dm_policy', enabled: false, asked: true});
  await obs.wait(e => e.type === 'e2e_dm_policy' && e.enabled === false, 'encryption setting');
  const label = 'Test IRC ' + acct.nick;
  obs.send({type: 'add_network', network: {id: crypto.randomUUID(), label, server: IRC_HOST, port: IRC_PORT, tls: false,
    tls_accept_invalid_certs: false, nick: acct.nick, username: acct.nick, realname: 'closed pms', auto_join: [], sasl_external: false, auto_reconnect: true}});
  const state = await obs.wait(e => e.type === 'state' && e.networks.some(n => n.config.label === label), 'network');
  acct.id = state.networks.find(n => n.config.label === label).config.id;
  obs.send({type: 'connect', id: acct.id});
  await obs.wait(e => e.type === 'connected' && e.conn_id === acct.id, 'registered on IRC', 45000);
  acct.obs = obs;
}
// The closed set / open list the server holds now (newest preferences broadcast).
function serverPrefs() {
  const ev = [...acct.obs.events].reverse().find(e => e.type === 'preferences' && e.prefs);
  return ev ? JSON.parse(ev.prefs) : {};
}

// ── Ordinary IRC clients that private-message the account ──
async function rawClient(nick) {
  const socket = net.createConnection(IRC_PORT, IRC_HOST);
  tcp.push(socket);
  const lines = [];
  const send = line => socket.write(line + '\r\n');
  let input = '';
  socket.setEncoding('utf8');
  socket.on('data', chunk => {
    input += chunk;
    const got = input.split('\r\n');
    input = got.pop();
    for (const line of got) { lines.push(line); if (line.startsWith('PING ')) send('PONG ' + line.slice(5)); }
  });
  await new Promise((resolve, reject) => { socket.once('connect', resolve); socket.once('error', reject); });
  send('NICK ' + nick);
  send(`USER ${nick} 0 * :plain IRC client`);
  await waitFor(() => lines.some(l => l.includes(` 001 ${nick} `)), nick + ' registered');
  return {nick, lines, send};
}

// ── Chromium over CDP ──
const MOBILE_UA = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
async function launch(profile) {
  const dir = path.join(root, 'c-' + profile);
  await fs.rm(path.join(dir, 'DevToolsActivePort'), {force: true});
  const chrome = start(CHROMIUM || '/usr/bin/chromium', ['--headless=new', '--no-sandbox', '--disable-gpu',
    '--remote-debugging-port=0', '--user-data-dir=' + dir, '--no-first-run', 'about:blank'], process.env);
  const cdpPort = await waitFor(async () => {
    if (chrome.exitCode !== null) throw new Error('Chromium exited: ' + chrome.logs);
    return Number((await fs.readFile(path.join(dir, 'DevToolsActivePort'), 'utf8').catch(() => '')).split('\n')[0]);
  }, 'Chromium DevTools');
  return {chrome, cdpPort};
}
// `browser`: reuse a running Chromium (a new tab after the old one crashed).
async function chromium(profile, mobile, browser) {
  const {chrome, cdpPort} = browser || await launch(profile);
  let wsUrl;
  if (browser) wsUrl = (await (await fetch(`http://127.0.0.1:${cdpPort}/json/new?about:blank`, {method: 'PUT'})).json()).webSocketDebuggerUrl;
  else wsUrl = (await (await fetch(`http://127.0.0.1:${cdpPort}/json`)).json()).find(x => x.type === 'page').webSocketDebuggerUrl;
  const socket = new WebSocket(wsUrl);
  sockets.push(socket);
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  let id = 0;
  const pending = new Map(), errors = [], frames = [];
  socket.onmessage = e => {
    const m = JSON.parse(e.data);
    if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
    if (m.method === 'Network.webSocketFrameSent') frames.push({at: Date.now(), data: m.params.response.payloadData});
    if (!pending.has(m.id)) return;
    const {resolve, reject} = pending.get(m.id);
    pending.delete(m.id);
    if (m.error) reject(new Error(m.error.message)); else resolve(m.result);
  };
  socket.onclose = () => { for (const {reject} of pending.values()) reject(new Error('CDP closed')); pending.clear(); };
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const commandId = ++id;
    const timer = setTimeout(() => { pending.delete(commandId); reject(new Error('CDP timeout: ' + method)); }, 20000);
    pending.set(commandId, {resolve: v => { clearTimeout(timer); resolve(v); }, reject: e => { clearTimeout(timer); reject(e); }});
    try { socket.send(JSON.stringify({id: commandId, method, params})); } catch (e) { reject(e); }
  });
  const evaluate = async expression => {
    const r = await send('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true, userGesture: true});
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  await send('Runtime.enable');
  await send('Network.enable');
  await send('Page.enable');
  if (mobile) {
    await send('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, deviceScaleFactor: 3, mobile: true});
    await send('Emulation.setTouchEmulationEnabled', {enabled: true, maxTouchPoints: 5});
    await send('Emulation.setUserAgentOverride', {userAgent: MOBILE_UA});
  }
  await send('Page.addScriptToEvaluateOnNewDocument', {source:
    "try{localStorage.setItem('cryptirc_e2e_fix_popups','off')}catch(_){}"});
  // (A new tab next to a crashed one can stall its first navigation: try again.)
  for (let i = 0; ; i++) {
    try { await send('Page.navigate', {url: inst.base + '/'}); break; } catch (e) { if (i === 2) throw e; }
  }
  await waitFor(() => evaluate("document.readyState==='complete' && typeof doLogin==='function'").catch(() => false), profile + ' page');
  return {profile, mobile, send, evaluate, errors, frames, chrome, cdpPort, socket};
}
const ready = page => waitFor(() => page.evaluate(`window._appShown&&_wsReady()&&_pmInboxPrefsReady&&
  networks.some(n=>n.connected)`).catch(() => false), page.profile + ' ready', 60000).catch(async e => {
  console.log('   ', page.profile, q(await page.evaluate(`({shown:window._appShown,ws:_wsReady(),prefs:_pmInboxPrefsReady,
    nets:networks.map(n=>n.connected),token:!!sessionToken,auth:document.getElementById('auth-screen').style.display,
    vault:document.getElementById('vault-overlay').classList.contains('show'),dev:encryptionDeviceLocked(),ls:Object.keys(localStorage).length})`).catch(x => x.message)));
  throw e;
});
async function device(profile, mobile) {
  let page = await chromium(profile, mobile);
  await login(page, acct.nick, password, waitFor, {encryption: null});
  await ready(page);
  await page.evaluate("document.getElementById('e2e-dm-question')?.remove()");
  // A real phone has used the app for a while: its sign-in is on disk. Close the browser
  // cleanly once so the profile holds it, then start it again.
  await page.send('Browser.close').catch(() => {});
  await waitFor(() => page.chrome.exitCode !== null, profile + ' browser closed', 15000);
  page = await chromium(profile, mobile);
  await ready(page);
  return page;
}
// Reopen the "app": a fresh browser on the same profile (the session token is stored), or
// a new tab in the same browser after the old tab's process died (mode 'crash').
async function reopen(profile, mobile, old, mode, signIn) {
  const page = mode === 'crash' ? await chromium(profile, mobile, {chrome: old.chrome, cdpPort: old.cdpPort}) : await chromium(profile, mobile);
  if (signIn) {
    await waitFor(() => page.evaluate(`document.getElementById('auth-screen').style.display==='flex'`).catch(() => false), 'phone sign-in screen', 30000);
    await login(page, acct.nick, password, waitFor, {encryption: null});
  }
  await ready(page);
  // Give the load reply, the recovered-thread scan and history replays time to land.
  await pause(6000);
  return page;
}
const openChats = page => page.evaluate(`[...(queryBufs[${q(acct.id)}]||new Map()).keys()].sort()`);
const closedSet = page => page.evaluate(`({closed:closedQueries,ts:localStorage.getItem('cryptirc_closed_queries_ts')})`);

let pals = [];
async function pmFrom(pal, text) {
  pal.send(`PRIVMSG ${acct.nick} :${text}`);
}
async function seedChats(pages, who) {
  for (const p of who) await pmFrom(p, 'hello from ' + p.nick + ' ' + Date.now());
  const want = who.map(p => p.nick.toLowerCase());
  for (const page of pages)
    await waitFor(async () => { const o = await openChats(page); return want.every(n => o.includes(n)); }, page.profile + ' sees the chats', 30000);
}
const sentPrefs = page => page.frames.filter(f => f.data.includes('"type":"save_preferences"'));

async function closeOnPhone(phone, how) {
  await phone.evaluate(`setActive(MSGS_CONN,MSGS_TARGET)`);
  await waitFor(() => phone.evaluate(`document.querySelectorAll('.msgs-row-close').length>0`), 'Messages rows');
  if (how === 'all') {
    await phone.evaluate(`document.querySelector('.msgs-closeall').click()`);
    await waitFor(() => phone.evaluate(`_confirmDialogs.length>0`).catch(() => false), 'confirm');
    await phone.evaluate(`[..._confirmDialogs.at(-1).querySelectorAll('button')].find(b=>b.textContent==='Close all').click()`);
  } else {
    await phone.evaluate(`(async()=>{let b;while((b=document.querySelector('.msgs-row-close'))){b.click();await new Promise(r=>setTimeout(r,60));}})()`);
  }
  await waitFor(async () => (await openChats(phone)).length === 0, 'phone list empty', 5000);
}
// mode 'kill': the whole browser is killed (an app the OS kills: what was not yet written to
// disk is lost, like localStorage); 'crash': only the page's process dies.
async function hideAndKill(phone, hide, mode = 'kill') {
  if (hide) {
    await phone.evaluate(`Object.defineProperty(document,'hidden',{configurable:true,get:()=>true});
      Object.defineProperty(document,'visibilityState',{configurable:true,get:()=>'hidden'});
      document.dispatchEvent(new Event('visibilitychange'));`);
    await pause(150);
  }
  if (mode === 'crash') { phone.send('Page.crash').catch(() => {}); await pause(500); try { phone.socket.close(); } catch (_) {} }
  else kill(phone.chrome);
  await pause(300);
}

async function run() {
  await installation();
  await account();
  pals = [];
  for (let i = 1; i <= 3; i++) pals.push(await rawClient('pal' + i + stamp.slice(0, 5)));
  let desktop = await device('desktop', false);
  let phone = await device('phone', true);
  const ids = () => pals.map(p => p.nick.toLowerCase()).sort();
  const scenarios = [
    ['A', 'close each chat with ✕, kill the phone at once', async () => { await closeOnPhone(phone, 'each'); await hideAndKill(phone, false); }],
    ['B', 'Close all, page hidden, then killed', async () => { await closeOnPhone(phone, 'all'); await hideAndKill(phone, true); }],
    ['C', 'desktop saving in the background, close, kill at once', async () => {
      const t = setInterval(() => desktop.evaluate(`toggleMute(${q(acct.id)},'#bg${stamp}')`).catch(() => {}), 700);
      await pause(1500);
      await closeOnPhone(phone, 'each'); await hideAndKill(phone, false);
      await pause(2500); clearInterval(t);
    }],
    ['D', 'close, kill at once, web server restart, sign in again', async () => {
      await closeOnPhone(phone, 'each'); await hideAndKill(phone, false);
      kill(inst.web, 'SIGTERM'); await pause(1500); kill(inst.web); await startWeb();
      // Every session is signed out by the restart; the desktop signs in and unlocks again.
      await waitFor(() => desktop.evaluate(`document.getElementById('auth-screen').style.display==='flex'`).catch(() => false), 'desktop signed out', 30000);
      await login(desktop, acct.nick, password, waitFor, {encryption: null});
      await waitFor(() => desktop.evaluate(`document.getElementById('vault-overlay').classList.contains('show')`).catch(() => false), 'desktop vault prompt', 30000);
      await desktop.evaluate(`document.getElementById('vault-pass').value=(document.getElementById('vault-pass2')||{}).value=${q(vault)};doUnlock()`);
      await ready(desktop);
      const {data} = await request('/auth/login', {username: acct.nick, password});
      acct.token = data.token; acct.obs = await observer(data.token);
    }],
    ['F', 'close each chat, only the page process dies (browser stays)', async () => { await closeOnPhone(phone, 'each'); await hideAndKill(phone, false, 'crash'); }, 'crash'],
    ['G', 'close each chat, wait 4 s, kill', async () => { await closeOnPhone(phone, 'each'); await pause(4000); await hideAndKill(phone, false); }],
    // The server never gets the phone's saves (the vault was locked: SavePreferences is
    // dropped silently; or the socket was already dead), the browser itself survives.
    ['H', 'every save of the phone is lost, then its page dies', async () => {
      await phone.evaluate(`(()=>{const o=ws.send.bind(ws);ws.send=s=>{if(String(s).includes('"save_preferences"'))return;o(s);};})()`);
      await closeOnPhone(phone, 'each'); await pause(1000); await hideAndKill(phone, false, 'crash');
    }, 'crash'],
  ];
  for (let round = 1; round <= ROUNDS; round++) {
    for (const [key, name, act, mode] of scenarios) {
      if (!ONLY.includes(key)) continue;
      await seedChats([desktop, phone], pals);
      const before = sentPrefs(phone).length;
      const t0 = Date.now();
      await act();
      const sent = sentPrefs(phone).slice(before);
      console.log(`  [${key}${round}] phone sent ${sent.length} save(s) before it was killed (${sent.map(f => f.at - t0 + 'ms').join(', ')})`);
      const old = phone;
      phone = await reopen('phone', true, old, mode, key === 'D');
      const open = await openChats(phone);
      const sp = serverPrefs();
      const srvClosed = Object.keys(sp.closedQueries || {}).filter(k => k.startsWith(acct.id + '|')).map(k => k.slice(acct.id.length + 1));
      if (!check(`[${key}${round}] ${name}: closed chats stay closed on the reopened phone`, ids().every(n => !open.includes(n)))) {
        console.log('    phone open:', q(open), 'phone closed:', q(await closedSet(phone)));
        console.log('    server closed:', q(srvClosed), '_closedQueriesTs', sp._closedQueriesTs, 'server queries:', q(sp.queries?.[acct.id]));
      }
      const dOpen = await openChats(desktop);
      check(`[${key}${round}] the desktop shows them closed too`, await waitFor(async () => { const o = await openChats(desktop); return ids().every(n => !o.includes(n)); }, 'desktop', 8000).catch(() => (console.log('    desktop open:', q(dOpen)), false)));
    }
    if (ONLY.includes('E')) {
      // Reopen on purpose on the desktop → comes back on the phone; a new PM reopens its chat.
      await seedChats([desktop, phone], pals);
      await closeOnPhone(phone, 'each');
      await waitFor(async () => (await openChats(desktop)).length === 0, 'desktop adopts the close', 15000);
      const [p1, p2] = pals;
      await desktop.evaluate(`(async()=>{setActive(${q(acct.id)},'status');await handleInput('/query '+${q(p1.nick)});})()`);
      check(`[E${round}] a chat reopened on purpose on the desktop appears on the phone`,
        await waitFor(async () => (await openChats(phone)).includes(p1.nick.toLowerCase()), 'phone sees the reopen', 15000).catch(() => false));
      await pause(1500);
      await pmFrom(p2, 'new message after the close ' + Date.now());
      check(`[E${round}] a new message reopens its closed chat on both`,
        await waitFor(async () => (await openChats(phone)).includes(p2.nick.toLowerCase()) && (await openChats(desktop)).includes(p2.nick.toLowerCase()), 'reopen by message', 15000).catch(() => false));
    }
  }
  check('no page errors', phone.errors.length + desktop.errors.length === 0 || (console.log(phone.errors, desktop.errors), false));
}

try {
  await run();
} catch (error) {
  failures++;
  console.log('NOT OK ' + error.stack);
  for (const c of children) if (!c.spawnfile.includes('chrom') && c.logs && /panic|error/i.test(c.logs)) console.log('--- process log ---\n' + c.logs.slice(-3000));
} finally {
  for (const s of tcp) { try { s.write('QUIT :done\r\n'); } catch (_) {} s.destroy(); }
  for (const s of sockets) try { s.close(); } catch (_) {}
  for (const c of children) kill(c, 'SIGTERM');
  await pause(1500);
  for (const c of children) kill(c);
  if (!process.env.KEEP_LIVE_DATA) await fs.rm(root, {recursive: true, force: true}).catch(() => {});
}
console.log(failures ? `${failures} check(s) failed` : 'All live checks passed.');
process.exit(failures ? 1 : 0);
