// R4 live: several long encrypted messages sent back to back — Signal DMs and a shared-key
// channel — on a real IRC network with its default flood settings: every message arrives
// whole and once, in order, the sender's IRC connection never drops or lags out, and the
// lines are compact (f1 fragments, sized for the learned user@host).
// Two CryptIRC installations, headless Chromium over CDP (helpers as in test-r3-C-live.mjs).
// Run it inside the network namespace that reaches the test IRC servers:
//   CRYPTIRC_BIN=…/release/cryptirc CRYPTIRC_CORE_BIN=…/release/irc_core \
//   IRC_HOST=11.22.33.44 IRC_PORT=17020 [IRC_PORT_B=…] [CHROMIUM=/usr/bin/chromium] [LIVE_DATA=dir] \
//   [R4_SIZES=1000,2000,3000] testnet-ns-all.sh <workdir> node scripts/test-r4-flood-live.mjs
// With PEER_CRYPTIRC_BIN=<an older web binary> (e.g. 0.5.48) it runs the compatibility check
// instead: bob runs that release; short messages must work both ways, long messages from bob
// (older pieces) must be read here, and what the older release shows for a long message from
// this one is recorded (lines starting with OLD-VIEW).
//   testnet-ns.sh <workdir> node scripts/test-r3-C-live.mjs
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {login, setUpRecovery, compose} from './e2e-chat-checks.mjs';

const {CRYPTIRC_BIN, CRYPTIRC_CORE_BIN, CHROMIUM} = process.env;
const IRC_HOST = process.env.IRC_HOST || '11.22.33.44';
const IRC_PORT = Number(process.env.IRC_PORT || 17020);
const IRC_PORT_B = Number(process.env.IRC_PORT_B || IRC_PORT);
assert(CRYPTIRC_BIN && CRYPTIRC_CORE_BIN, 'Set CRYPTIRC_BIN and CRYPTIRC_CORE_BIN');
const q = JSON.stringify;
const stamp = randomBytes(3).toString('hex');
const password = 'TestOnly-Password-91!', vault = 'TestOnly-Vault-92!';
const root = await fs.mkdtemp(path.join(process.env.LIVE_DATA || os.tmpdir(), 'r4f-'));
const children = [], sockets = [];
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
  const child = spawn(file, args, {env, stdio: ['ignore', process.env.R4_DEBUG ? 'pipe' : 'ignore', 'pipe'], detached: true});
  child.logs = '';
  child.stderr.on('data', c => { child.logs = (child.logs + c).slice(-20000); });
  if (process.env.R4_DEBUG) child.stdout.on('data', c => {
    const keep = String(c).split('\n').filter(l => /SEND|f1|lane|refus|block|WARN|ERROR|PRIVMSG|panic/i.test(l)).join('\n');
    if (keep) child.logs = (child.logs + '\n' + keep).slice(-40000);
  });
  children.push(child);
  return child;
}
const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer();
  s.once('error', reject);
  s.listen(0, '127.0.0.1', () => { const {port} = s.address(); s.close(e => e ? reject(e) : resolve(port)); });
});

// ── One CryptIRC installation ──
async function installation(name, webBin = CRYPTIRC_BIN) {
  const data = path.join(root, name);
  await fs.mkdir(data, {recursive: true});
  await fs.writeFile(path.join(data, 'admin_settings.json'), JSON.stringify({registration_open: true, captcha_enabled: false}));
  const port = await freePort();
  const base = `http://localhost:${port}/cryptirc`;
  const env = {...process.env, CRYPTIRC_DATA: data, CRYPTIRC_BASE_PATH: '/cryptirc', CRYPTIRC_BASE_URL: base,
    CRYPTIRC_PORT: String(port), CRYPTIRC_HSTS: 'off', RUST_LOG: process.env.R4_DEBUG ? 'debug' : 'warn'};
  const core = start(CRYPTIRC_CORE_BIN, [], env);
  await waitFor(() => fs.stat(path.join(data, 'irc-core.sock')).catch(() => null), name + ' irc core');
  const web = start(webBin, [], env);
  await waitFor(() => fetch(base + '/auth/status').then(r => r.ok).catch(() => false), name + ' web');
  return {name, data, base, core, web};
}
async function request(base, route, body, token) {
  const res = await fetch(base + route, {method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined,
    headers: {...(body ? {'Content-Type': 'application/json'} : {}), ...(token ? {Authorization: 'Bearer ' + token} : {})}});
  return {status: res.status, data: await res.json().catch(() => null)};
}
async function observer(base, token) {
  const socket = new WebSocket(base.replace('http', 'ws') + '/ws');
  sockets.push(socket);
  const events = [];
  socket.onmessage = e => events.push(JSON.parse(e.data));
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  const send = m => socket.send(JSON.stringify(m));
  send({type: 'auth', token, e2e: 2});
  const wait = (pred, name, timeout) => waitFor(() => events.find(pred), name, timeout);
  await wait(e => e.type === 'auth_ok', 'websocket auth');
  return {events, send, wait};
}
// An account with a connected IRC network; returns its observer socket and network id.
async function account(inst, nick, enabled, port = IRC_PORT) {
  assert.equal((await request(inst.base, '/auth/register', {username: nick, password})).status, 200);
  const {data} = await request(inst.base, '/auth/login', {username: nick, password});
  const obs = await observer(inst.base, data.token);
  obs.send({type: 'unlock_vault', passphrase: vault});
  await obs.wait(e => e.type === 'vault_unlocked', nick + ' vault');
  obs.send({type: 'e2e_set_dm_policy', enabled, asked: true});
  await obs.wait(e => e.type === 'e2e_dm_policy' && e.enabled === enabled, nick + ' encryption setting');
  const label = 'Test IRC ' + nick;
  obs.send({type: 'add_network', network: {id: crypto.randomUUID(), label, server: IRC_HOST, port, tls: false,
    tls_accept_invalid_certs: false, nick, username: nick, realname: 'r2-F live', auto_join: [], sasl_external: false, auto_reconnect: false}});
  const state = await obs.wait(e => e.type === 'state' && e.networks.some(n => n.config.label === label), nick + ' network');
  const id = state.networks.find(n => n.config.label === label).config.id;
  obs.send({type: 'connect', id});
  await obs.wait(e => e.type === 'connected' && e.conn_id === id, nick + ' registered on IRC', 45000);
  return {nick, inst, obs, id, token: data.token};
}

// ── Chromium over CDP ──
async function chromium(profile, base) {
  const dir = path.join(root, 'chrome-' + profile);
  const chrome = start(CHROMIUM || '/usr/bin/chromium', ['--headless=new', '--no-sandbox', '--disable-gpu',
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
  const pending = new Map(), errors = [], frames = [];
  socket.onmessage = e => {
    const m = JSON.parse(e.data);
    if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
    if (m.method === 'Network.webSocketFrameSent') frames.push(m.params.response.payloadData);
    if (process.env.R4_DEBUG && m.method === 'Network.webSocketFrameReceived' && /"type":"(error|irc_send_lane|irc_echo|irc_delivery_warning)"/.test(m.params.response.payloadData)) frames.push('RECV ' + m.params.response.payloadData);
    if (!pending.has(m.id)) return;
    const {resolve, reject} = pending.get(m.id);
    pending.delete(m.id);
    if (m.error) reject(new Error(m.error.message)); else resolve(m.result);
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const commandId = ++id;
    pending.set(commandId, {resolve, reject});
    socket.send(JSON.stringify({id: commandId, method, params}));
  });
  const evaluate = async expression => {
    const r = await send('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true, userGesture: true});
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  await send('Runtime.enable');
  await send('Network.enable');
  await send('Page.enable');
  await send('Page.addScriptToEvaluateOnNewDocument', {source:
    "try{localStorage.setItem('cryptirc_e2e_fix_popups','off')}catch(_){}"});
  await send('Page.navigate', {url: base + '/'});
  await waitFor(() => evaluate("document.readyState==='complete' && typeof doLogin==='function'"), 'login page');
  return {send, evaluate, errors, frames, chrome};
}
async function device(acct, profile, {setup, remember = true}) {
  const page = await chromium(profile, acct.inst.base);
  await login(page, acct.nick, password, waitFor, {encryption: null});
  await waitFor(() => page.evaluate('E2E._vaultUp && E2E._krReceived && networks.some(n=>n.connected)'), acct.nick + ' browser ready', 45000);
  await page.evaluate("document.getElementById('e2e-dm-question')?.remove()");
  if (setup) {
    await page.evaluate('void e2ePromptDeviceUnlock()');
    acct.code = await setUpRecovery(page, waitFor, check, {remember});
    acct.remember = remember;
  }
  acct.page = page;
  return page;
}
const buf = (acct, target) => acct.page.evaluate(`getBuf(${q(acct.id)},${q(target)}).map(m=>({text:String(m.text),encrypted:!!m.encrypted,from:m.from,action:m.e2eSetupAction||null}))`);
const hasLine = async (acct, target, re) => (await buf(acct, target)).some(m => re.test(m.text));

const tcp = [];
// An ordinary IRC client (not CryptIRC).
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
const accounts = [];
async function dump() {
  if (process.env.R4_DEBUG) for (const c of children) console.log('--- child log\n' + c.logs.split('\n').filter(l => !/dbus|DEBUG/.test(l) || /SEND/.test(l)).slice(-40).join('\n'));
  for (const acct of accounts) {
    if (!acct.page) continue;
    const info = await acct.page.evaluate(`({block:E2E.lastBlockReason||null,draft:document.getElementById('msg-input').value,
      rows:Object.entries(buffers).map(([k,v])=>[k,v.slice(-14).map(m=>(m.encrypted?'[enc] ':'')+(m._dmHistoryState||'')+' '+String(m.text).slice(0,120))])})`).catch(e => String(e));
    console.log('--- ' + acct.nick + ' ' + JSON.stringify(info, null, 1));
    if (process.env.R4_DEBUG) {
      const ev = acct.obs.events.filter(e => !/^(irc_message|log_lines|preferences|lag_update|e2e_session_moved)$/.test(e.type) || (e.type === 'irc_message' && e.target !== 'status')).slice(-30)
        .map(e => JSON.stringify(e).slice(0, 300));
      console.log('--- events ' + acct.nick + '\n' + ev.join('\n'));
      console.log('--- frames ' + acct.nick + '\n' + acct.page.frames.filter(f => /send|RECV/.test(f)).slice(-16).map(f => f.slice(0, 300)).join('\n'));
      await fs.writeFile(path.join(process.env.LIVE_DATA || os.tmpdir(), 'r4-frames-' + acct.nick + '.json'), JSON.stringify(acct.page.frames));
      console.log('--- page errors ' + acct.nick + ' ' + JSON.stringify(await acct.page.evaluate('(window.__r4errs||[]).slice(-10)').catch(e => String(e))));
    }
  }
}
// Rows shown in the chat with `peer` that contain `token`, and whether each also contains `end`.
async function shownRows(acct, peer, token, end) {
  return acct.page.evaluate(`(()=>{setActive(${q(acct.id)},${q(peer)});renderChat();
    return [...document.querySelectorAll('#chat-area .msg-row')].filter(r=>r.textContent.includes(${q(token)}))
      .map(r=>({whole:r.textContent.includes(${q(end)}),marker:r.textContent.includes('\\u2063')}));})()`);
}
async function reload(acct, peer) {
  const old = await acct.page.evaluate('performance.timeOrigin');
  await acct.page.send('Page.reload');
  if (!acct.remember) {
    // Like a browser that does not remember encryption: the history loads locked, then the
    // user unlocks with the recovery code.
    await waitFor(() => acct.page.evaluate(`performance.timeOrigin!==${old}&&document.readyState==='complete'&&!!window._appShown&&
      !!window.E2E&&E2E._vaultUp&&E2E._krReceived&&networks.some(n=>n.connected)`).catch(() => false), acct.nick + ' reopened (locked)', 60000);
    await acct.page.evaluate(`document.getElementById('e2e-dm-question')?.remove();setActive(${q(acct.id)},${q(peer)})`);
    await pause(1500);
    await acct.page.evaluate('void e2ePromptDeviceUnlock()');
    await waitFor(() => acct.page.evaluate("document.getElementById('custom-prompt-overlay')?.classList.contains('open')"), 'recovery prompt');
    await acct.page.evaluate("document.getElementById('custom-prompt-input').value=" + q(acct.code) + ";document.getElementById('custom-prompt-ok').click()");
  }
  await waitFor(() => acct.page.evaluate(`performance.timeOrigin!==${old}&&document.readyState==='complete'&&
    !!window._appShown&&!!window.E2E&&E2E.keyReady&&E2E.identityReady&&E2E._bootPhase==='ready'&&networks.some(n=>n.connected)`).catch(() => false),
    acct.nick + ' reopened with encryption ready', 60000);
  await acct.page.evaluate(`document.getElementById('e2e-dm-question')?.remove();setActive(${q(acct.id)},${q(peer)})`);
}
const SIZES = (process.env.R4_SIZES || '1000,2000,3000').split(',').map(Number);
const words = 'Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. ';
const longMsg = (tag, n) => { const head = `START-${tag}-${stamp} `, tail = ` END-${tag}-${stamp}`;
  return head + words.repeat(Math.ceil(n / words.length)).slice(0, Math.max(0, n - head.length - tail.length)) + tail; };
// How many times `text` arrived, encrypted (rows joined: an older sender's pieces count too).
const has = (acct, target, text) => acct.page.evaluate(`getBuf(${q(acct.id)},${q(target)}).filter(m=>m.encrypted&&m.from!==getNick(${q(acct.id)}))
  .map(m=>String(m.text).replace(/\u2063/g,'')).join('').split(${q(text)}).length-1`);

async function setup(peerBin) {
  const A = await installation('server-a'), B = await installation('server-b', peerBin || CRYPTIRC_BIN);
  const alice = await account(A, 'fa' + stamp, true);
  const bob = await account(B, 'fb' + stamp, true, IRC_PORT_B);
  accounts.push(alice, bob);
  await device(alice, 'alice', {setup: true});
  await device(bob, 'bob', {setup: true});
  // An encrypted chat both ways.
  await compose(bob.page, bob.id, alice.nick, '/encrypt on ' + alice.nick);
  const bobKey = `_e2eDmKey(${q(alice.nick)},${q(bob.id)})`, aliceKey = `_e2eDmKey(${q(bob.nick)},${q(alice.id)})`;
  await waitFor(() => bob.page.evaluate(`!!E2E.dmSessions[${bobKey}] && !E2E._pendingOn?.[${bobKey}]`), 'bob gets alice\'s keys', 150000);
  const hello = 'hello from bob ' + stamp;
  await compose(bob.page, bob.id, alice.nick, hello);
  await waitFor(() => has(alice, bob.nick, hello), 'alice reads bob', 60000);
  await compose(alice.page, alice.id, bob.nick, '/encrypt on ' + bob.nick);
  await waitFor(() => alice.page.evaluate(`!!E2E.dmSessions[${aliceKey}] && !E2E._pendingOn?.[${aliceKey}]`), 'alice\'s session', 60000);
  const reply = 'hello from alice ' + stamp;
  await compose(alice.page, alice.id, bob.nick, reply);
  await waitFor(() => has(bob, alice.nick, reply), 'bob reads alice', 60000);
  check('an encrypted chat both ways', true);
  // A shared-key channel both are in.
  const chan = '#r4f' + stamp;
  await compose(alice.page, alice.id, alice.nick, '/join ' + chan);
  await compose(bob.page, bob.id, bob.nick, '/join ' + chan);
  await waitFor(() => alice.page.evaluate(`networks.find(n=>n.config.id===${q(alice.id)})?.channels?.some(c=>c.name.toLowerCase()===${q(chan)})||!!getBuf(${q(alice.id)},${q(chan)}).length`), 'alice joined', 30000);
  await waitFor(() => bob.page.evaluate(`!!getBuf(${q(bob.id)},${q(chan)}).length`), 'bob joined', 30000);
  await compose(alice.page, alice.id, chan, '/encrypt keygen');
  await waitFor(() => alice.page.evaluate("document.getElementById('custom-prompt-overlay')?.classList.contains('open')||!!E2E.channelKeys[_e2ePskSlot(" + q(chan) + "," + q(alice.id) + ")]"), 'key generated', 20000);
  await alice.page.evaluate("document.getElementById('custom-prompt-ok')?.click()");
  const share = await waitFor(() => alice.page.evaluate(`(async()=>{const k=E2E.channelKeys[_e2ePskSlot(${q(chan)},${q(alice.id)})];if(!k)return null;
    const b=new Uint8Array(await crypto.subtle.exportKey('raw',k));const w=bytesToMnemonic(b).join(' ');const s=_e2ePskScopes.get(k);return w+(s?' scope:'+s:'');})()`), 'key words', 20000);
  await compose(bob.page, bob.id, chan, '/encrypt add ' + share);
  await waitFor(() => bob.page.evaluate(`e2eTargetState(${q(chan)},{conn_id:${q(bob.id)}}).mode==='psk'`), 'bob has the key', 30000);
  const ping = 'channel hello ' + stamp;
  await compose(alice.page, alice.id, chan, ping);
  await waitFor(() => has(bob, chan, ping), 'bob reads the channel', 60000);
  check('a shared-key channel both ways', true);
  return {alice, bob, chan};
}

async function run() {
  if (process.env.PEER_CRYPTIRC_BIN) return runCompat();
  const {alice, bob, chan} = await setup();
  // The flood: every message composed at once, back to back (DMs, then channel messages).
  const lagMax = () => Math.max(0, ...alice.obs.events.filter(e => e.type === 'lag_update' && e.conn_id === alice.id).map(e => e.ms));
  const drops = () => alice.obs.events.filter(e => ['reconnecting', 'disconnected'].includes(e.type) && e.conn_id === alice.id).length;
  const evStart = alice.obs.events.length;
  const lagStart = alice.obs.events.length;
  const dms = SIZES.map((n, i) => longMsg('dm' + i, n)), chans = SIZES.map((n, i) => longMsg('ch' + i, n));
  const framesBefore = alice.page.frames.length;
  const t0 = Date.now();
  for (const m of dms) await compose(alice.page, alice.id, bob.nick, m);
  for (const m of chans) await compose(alice.page, alice.id, chan, m);
  const arrived = {};
  await waitFor(async () => {
    for (const [i, m] of dms.entries()) if (!arrived['dm' + i] && await has(bob, alice.nick, m)) arrived['dm' + i] = Date.now() - t0;
    for (const [i, m] of chans.entries()) if (!arrived['ch' + i] && await has(bob, chan, m)) arrived['ch' + i] = Date.now() - t0;
    return Object.keys(arrived).length === dms.length + chans.length;
  }, 'every long message arrives', 600000).catch(() => null);
  console.log('# arrival (ms after the first send): ' + JSON.stringify(arrived));
  check(`all ${dms.length} long DMs arrive whole at bob`, dms.every((_, i) => arrived['dm' + i]));
  check(`all ${chans.length} long channel messages arrive whole at bob`, chans.every((_, i) => arrived['ch' + i]));
  // In order within each conversation (the two conversations encrypt independently).
  const inOrder = list => list.every((t, i) => i === 0 || (t && list[i - 1] && t >= list[i - 1]));
  check('the DMs arrive in the order they were sent', inOrder(dms.map((_, i) => arrived['dm' + i])));
  check('the channel messages arrive in the order they were sent', inOrder(chans.map((_, i) => arrived['ch' + i])));
  for (const [i, m] of dms.entries()) check(`DM ${i} exactly once`, await has(bob, alice.nick, m) === 1);
  for (const [i, m] of chans.entries()) check(`channel message ${i} exactly once`, await has(bob, chan, m) === 1);
  check(`alice's IRC connection never dropped (${drops()} reconnects)`, drops() === 0);
  const lags = alice.obs.events.slice(lagStart).filter(e => e.type === 'lag_update' && e.conn_id === alice.id).map(e => e.ms);
  console.log('# alice lag samples during the run (ms): ' + JSON.stringify(lags));
  check(`no lag-out (max measured lag ${Math.max(0, ...lags)} ms)`, Math.max(0, ...lags) < 30000);
  const errors = alice.page.frames.slice(framesBefore).length;
  const sent = alice.page.frames.slice(framesBefore).filter(f => /"type":"send"/.test(f)).map(f => JSON.parse(f).raw);
  const fragments = sent.map(r => r.slice(r.indexOf(' :') + 2).split(' ').length);
  console.log(`# ${sent.length} sends, IRC lines per message: ${JSON.stringify(fragments)}`);
  const lanes = alice.obs.events.slice(evStart).filter(e => e.type === 'irc_send_lane').map(e => e.eta_ms);
  console.log(`# lane reports: ${lanes.length}, longest eta ${Math.max(0, ...lanes)} ms`);
  // Fifteen short encrypted DMs typed quickly (each one IRC line of ~300–400 bytes): every
  // chat line is paced to the server's flood allowance, so none is lost and nothing drops.
  const shorts = Array.from({length: 15}, (_, i) => `quick ${i} ${stamp} ` + 'x'.repeat(60));
  const ts = Date.now();
  for (const m of shorts) await compose(alice.page, alice.id, bob.nick, m);
  const quick = await waitFor(async () => (await Promise.all(shorts.map(m => has(bob, alice.nick, m)))).every(n => n === 1), 'every quick DM', 300000).catch(() => false);
  console.log(`# 15 quick short DMs: ${quick ? 'all arrived in ' + (Date.now() - ts) + ' ms' : 'NOT all arrived'}`);
  check('15 quick short encrypted DMs all arrive, once', !!quick);
  check(`still no reconnect (${drops()})`, drops() === 0);
  // The connection still works right after.
  const after = 'after the flood ' + stamp;
  await compose(alice.page, alice.id, bob.nick, after);
  await waitFor(() => has(bob, alice.nick, after), 'a short message after the flood', 120000).catch(() => null);
  check('a short message after the flood arrives (and after the long ones)', await has(bob, alice.nick, after) === 1);
  const warnings = alice.obs.events.slice(evStart).filter(e => e.type === 'irc_delivery_warning').map(e => e.text);
  check(`no delivery warnings (${JSON.stringify(warnings)})`, warnings.length === 0);
  void errors;
  for (const acct of accounts) check(acct.nick + ': no page errors', acct.page.errors.length === 0 || (console.log(acct.page.errors), false));
}
// An older release on bob's side (PEER_CRYPTIRC_BIN).
const oldView = async (acct, target, since) => acct.page.evaluate(`getBuf(${q(acct.id)},${q(target)}).slice(${since})
  .filter(m=>m.from!==getNick(${q(acct.id)})).map(m=>(m.encrypted?'[enc] ':'')+String(m.text).slice(0,90))`);
async function runCompat() {
  const {alice, bob, chan} = await setup(process.env.PEER_CRYPTIRC_BIN);
  const len = target => bob.page.evaluate(`getBuf(${q(bob.id)},${q(target)}).length`);
  const sentSince = (acct, at) => acct.page.frames.slice(at).filter(f => /"type":"send"/.test(f)).map(f => JSON.parse(f).raw);
  const hints = (acct, target, re) => acct.page.evaluate(`getBuf(${q(acct.id)},${q(target)}).filter(m=>${re}.test(String(m.text))).length`);
  for (const [target, peer, label] of [[alice.nick, bob.nick, 'Signal DM'], [chan, chan, 'shared-key channel']]) {
    // Short, both ways (each fits one line: the v2 wire every release reads).
    const s1 = `short new→old ${label} ${stamp}`, s2 = `short old→new ${label} ${stamp}`;
    await compose(alice.page, alice.id, peer, s1);
    check(`${label}: the older release reads a short message from this one`, !!await waitFor(() => has(bob, target, s1), 'old reads short', 60000).catch(() => false));
    await compose(bob.page, bob.id, target, s2);
    check(`${label}: this release reads a short message from the older one`, !!await waitFor(() => has(alice, target === chan ? chan : bob.nick, s2), 'new reads short', 60000).catch(() => false));
    // Long, new → older while nothing is known about bob's version: f1, and alice is told once.
    const at0 = await len(target), frames0 = alice.page.frames.length;
    const l0 = longMsg('new0-' + (target === chan ? 'ch' : 'dm'), 1000);
    await compose(alice.page, alice.id, peer, l0);
    await pause(15000);
    const f1Lines = sentSince(alice, frames0).filter(r => r.includes('~f1.'));
    check(`${label} (M5): unknown version → the long message goes as f1`, f1Lines.length === 1);
    check(`${label} (M5): alice is told once that 0.5.48 or older cannot read it`,
      await hints(alice, peer, '/0\\.5\\.48 or older/') === 1);
    console.log(`OLD-VIEW ${label}, a long f1 message while bob's version is unknown: ${JSON.stringify(await oldView(bob, target, at0))}`);
    // Long, older → new: its pieces are read here, and alice learns bob runs an older release.
    const lo = longMsg('old-' + (target === chan ? 'ch' : 'dm'), 1000);
    const aliceConv = target === chan ? chan : bob.nick;
    const bobEvAt = bob.obs.events.length, bobFramesAt = bob.page.frames.length, aliceEvAt = alice.obs.events.length;
    const aliceRowsAt = await alice.page.evaluate(`getBuf(${q(alice.id)},${q(aliceConv)}).length`);
    await compose(bob.page, bob.id, target, lo);
    const end = `END-old-${target === chan ? 'ch' : 'dm'}-${stamp}`;
    // 0.5.48 sends a long message as many small v3 pieces (a 1000-char Signal DM: ~33 lines),
    // 2 per second, with nothing that keeps it within the IRC server's flood limits. A
    // Libera-like server (Solanum: default_floodcount 10, client_flood_message_num 2) lets the
    // sender through at that rate but protects the RECIPIENT: once it got ~10 more lines than it
    // shed (1/s), every further line is dropped with "*** Message to <nick> throttled due to
    // flooding" to the sender. A DALnet-like one (Bahamut: 2560-byte recvq) disconnects the
    // sender ("Excess Flood"). Those pieces never reach this release; nothing here can recover
    // them (an older-release limitation). What this release must still do: open every line its
    // IRC connection got from bob.
    const bobSide = () => {
      const ev = bob.obs.events.slice(bobEvAt);
      return {
        throttled: ev.filter(e => e.type === 'irc_message' && /throttled due to flooding/i.test(String(e.text || ''))).length,
        dropped: ev.filter(e => e.type === 'disconnected' || /excess flood|closing link/i.test(String(e.text || ''))).length,
        received: alice.obs.events.slice(aliceEvAt).filter(e => e.type === 'irc_message' && String(e.from || '').toLowerCase() === bob.nick.toLowerCase() &&
          String(e.target || '').toLowerCase() === aliceConv.toLowerCase()).length,
      };
    };
    let lastSeen = -1, quietSince = Date.now();
    const got = await waitFor(async () => {
      if (await alice.page.evaluate(`getBuf(${q(alice.id)},${q(aliceConv)}).filter(m=>m.encrypted).map(m=>String(m.text).replace(/\u2063/g,'')).join('').includes(${q(end)})`)) return 'whole';
      // Dropped pieces never come: stop waiting 20 s after the last line arrived.
      const {throttled, dropped, received} = bobSide();
      if (received !== lastSeen) { lastSeen = received; quietSince = Date.now(); }
      return (throttled || dropped) && Date.now() - quietSince > 20000 ? 'cut off' : false;
    }, 'new reads old long', 120000).catch(() => false);
    const {throttled, dropped, received} = bobSide();
    if (got !== 'whole' && (throttled || dropped)) {
      const sent = bob.page.frames.slice(bobFramesAt).filter(f => /"type":"send"/.test(f) && JSON.parse(f).raw?.startsWith(`PRIVMSG ${target} :`)).length;
      const read = await alice.page.evaluate(`getBuf(${q(alice.id)},${q(aliceConv)}).slice(${aliceRowsAt})
        .filter(m=>m.encrypted&&String(m.from||'').toLowerCase()===${q(bob.nick.toLowerCase())}&&(m._dmHistoryState||m._pskHistoryState)==='ready').length`);
      console.log(`# ${label}: 0.5.48 sent ${sent} lines of its long message; this release's IRC connection got ${received}` +
        (throttled ? `; the IRC server dropped ${throttled} ("throttled due to flooding")` : '') + (dropped ? '; the IRC server disconnected 0.5.48 (Excess Flood)' : ''));
      check(`${label}: this release opened every piece its IRC connection got from the older release (${read} of ${received})`, received > 0 && read >= received);
      console.log(`SKIP ${label}: this release reads a long message from the older one (its pieces) ` +
        `(older-release limitation: IRC flood control stopped 0.5.48's unpaced pieces)`);
      if (dropped) {
        // The rest of that message still waits in 0.5.48's send queue and would only flood it
        // off again: drop it ("not sent", as that release does when its session ends), reconnect.
        await bob.page.evaluate('typeof _failRateQueue==="function"&&_failRateQueue()').catch(() => {});
        const at = bob.obs.events.length;
        bob.obs.send({type: 'connect', id: bob.id});
        await bob.obs.wait(e => bob.obs.events.indexOf(e) >= at && e.type === 'connected' && e.conn_id === bob.id, 'bob reconnected', 60000).catch(() => {});
        bob.obs.send({type: 'send', conn_id: bob.id, raw: 'JOIN ' + chan});
        await pause(5000);
      }
    } else check(`${label}: this release reads a long message from the older one (its pieces)`, got === 'whole');
    console.log(`OLD-VIEW ${label}: the older release's connection while it sent its long message: ` + JSON.stringify(bob.obs.events.slice(bobEvAt)
      .filter(e => ['reconnecting', 'disconnected', 'connected'].includes(e.type)).map(e => ({type: e.type, reason: e.reason || null}))));
    const mode = target === chan ? 'psk' : 'dm';
    const conv = target === chan ? `_e2ePskSlot(${q(chan)},${q(alice.id)})` : `_e2eDmKey(${q(bob.nick)},${q(alice.id)})`;
    check(`${label} (M5): alice learned that bob runs an older release`,
      await waitFor(() => alice.page.evaluate(`_e2eFmtOf(${q(mode)},${q(alice.id)},${conv})`).then(v => v === 'old'), 'learned old', 20000).catch(() => false));
    // Long, new → older again: now as v3 pieces, which the older release reads whole.
    const ln = longMsg('new-' + (target === chan ? 'ch' : 'dm'), 1000);
    const framesAt = alice.page.frames.length;
    await compose(alice.page, alice.id, peer, ln);
    const readable = await waitFor(() => has(bob, target, ln), 'old reads the long message', 240000).catch(() => false);
    const lines = sentSince(alice, framesAt).filter(r => r.startsWith(`PRIVMSG ${peer} :`) && /:(\[e2edm2\]|sd8~)/.test(r));
    console.log(`# ${label}: alice's long message to the older release went as ${lines.length} IRC lines (${lines.filter(r => r.includes('~f1.')).length} f1)`);
    check(`${label} (M5): the long message to the older release goes as v3 pieces (no f1)`, lines.length > 1 && !lines.some(r => r.includes('~f1.')));
    check(`${label} (M5): the older release (0.5.48) reads alice's long message whole`, readable === 1);
    check(`${label} (M5): alice is told once why it went in the older format`, await hints(alice, peer, '/uses an older CryptIRC/') === 1);
    // Both still work afterwards.
    const s3 = `short again new→old ${label} ${stamp}`, s4 = `short again old→new ${label} ${stamp}`;
    await compose(alice.page, alice.id, peer, s3);
    check(`${label}: the older release still reads short messages afterwards`, !!await waitFor(() => has(bob, target, s3), 'old reads short again', 60000).catch(() => false));
    await compose(bob.page, bob.id, target, s4);
    check(`${label}: this release still reads the older one afterwards`, !!await waitFor(() => has(alice, target === chan ? chan : bob.nick, s4), 'new reads short again', 60000).catch(() => false));
  }
  // M5: a long FIRST message to a contact on the older release (version not known yet) still
  // sets up the session there: the offer goes in the legacy form 0.5.48 reads.
  const carol = await account(bob.inst, 'fc' + stamp, true, IRC_PORT_B);
  accounts.push(carol);
  await device(carol, 'carol', {setup: true});
  await compose(alice.page, alice.id, carol.nick, '/encrypt on ' + carol.nick);
  const toCarol = `_e2eDmKey(${q(carol.nick)},${q(alice.id)})`, toAlice = `_e2eDmKey(${q(alice.nick)},${q(carol.id)})`;
  await waitFor(() => alice.page.evaluate(`!!E2E.dmSessions[${toCarol}] && !E2E._pendingOn?.[${toCarol}]`), 'alice gets carol\'s keys', 150000);
  const framesAt = alice.page.frames.length;
  const first = longMsg('first-dm', 1000);
  await compose(alice.page, alice.id, carol.nick, first);
  const readFirst = await waitFor(() => has(carol, alice.nick, first), 'carol reads the first long message', 240000).catch(() => false);
  const sent = sentSince(alice, framesAt).filter(r => r.startsWith(`PRIVMSG ${carol.nick} :`));
  const offer = sent.filter(r => r.includes(':[e2ex3dh]')), body = sent.filter(r => r.includes(':[e2edm2]'));
  console.log(`# first long message to carol: ${offer.length} offer lines (${offer.filter(r => r.includes('~f1.')).length} f1), ${body.length} message lines (${body.filter(r => r.includes('~f1.')).length} f1)`);
  check('M5: the offer of a long first message to a contact of unknown version goes in the legacy form', offer.length > 1 && !offer.some(r => r.includes('~f1.')));
  check('M5: … and the message itself as v3 pieces', body.length > 1 && !body.some(r => r.includes('~f1.')));
  check('M5: the older release sets up the session from it and reads the first long message whole', readFirst === 1);
  const c1 = 'carol answers ' + stamp, c2 = 'alice short to carol ' + stamp;
  await compose(carol.page, carol.id, alice.nick, c1);
  check('M5: … and the two talk encrypted right after (carol → alice)', !!await waitFor(() => has(alice, carol.nick, c1), 'alice reads carol', 60000).catch(() => false));
  await compose(alice.page, alice.id, carol.nick, c2);
  check('M5: … (alice → carol)', !!await waitFor(() => has(carol, alice.nick, c2), 'carol reads alice', 60000).catch(() => false));
  for (const acct of accounts) if (acct.page.errors.length) console.log(acct.nick + ' page errors: ' + JSON.stringify(acct.page.errors.slice(0, 5)));
}

try {
  await run();
} catch (error) {
  failures++;
  console.log('NOT OK ' + error.message);
  await dump().catch(() => {});
  for (const c of children) if (!c.spawnfile.includes('chrom') && c.logs && /panic|error/i.test(c.logs)) console.log('--- process log ---\n' + c.logs.slice(-3000));
} finally {
  for (const s of tcp) s.destroy();
  for (const s of sockets) try { s.close(); } catch (_) {}
  for (const c of children) try { process.kill(-c.pid, 'SIGTERM'); } catch (_) {}
  await pause(1500);
  for (const c of children) try { process.kill(-c.pid, 'SIGKILL'); } catch (_) {}
  if (!process.env.KEEP_LIVE_DATA) await fs.rm(root, {recursive: true, force: true}).catch(() => {});
}
console.log(failures ? `${failures} check(s) failed` : 'All live checks passed.');
process.exit(failures ? 1 : 0);
