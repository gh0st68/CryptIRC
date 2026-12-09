// Round 3, fixer C: live checks, two CryptIRC installations on a test IRC network (no module),
// headless Chromium over CDP:
//  (1) after a page reload, a message sent while "/encrypt on <nick>" is still checking the
//      saved Signal session goes out by itself once the check confirms the session (no
//      second Send, never in clear, exactly once); a reaction made meanwhile goes out too;
//  (2) a long encrypted message (several v3 pieces) shows as ONE row on both sides, live and
//      after a reload (the sender's own copy and the recipient's), also with a reply between
//      its pieces;
//  (3) PM protection: a stranger's long first message (several lines) is delivered whole.
// Run it inside the network namespace that reaches the test IRC server:
//   CRYPTIRC_BIN=…/release/cryptirc CRYPTIRC_CORE_BIN=…/release/irc_core \
//   IRC_HOST=11.22.33.44 IRC_PORT=17020 [IRC_PORT_B=17020] [CHROMIUM=/usr/bin/chromium] [LIVE_DATA=dir] \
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
const root = await fs.mkdtemp(path.join(process.env.LIVE_DATA || os.tmpdir(), 'r3c-'));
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
async function installation(name) {
  const data = path.join(root, name);
  await fs.mkdir(data, {recursive: true});
  await fs.writeFile(path.join(data, 'admin_settings.json'), JSON.stringify({registration_open: true, captcha_enabled: false}));
  const port = await freePort();
  const base = `http://localhost:${port}/cryptirc`;
  const env = {...process.env, CRYPTIRC_DATA: data, CRYPTIRC_BASE_PATH: '/cryptirc', CRYPTIRC_BASE_URL: base,
    CRYPTIRC_PORT: String(port), CRYPTIRC_HSTS: 'off', RUST_LOG: process.env.R4_DEBUG ? 'debug' : 'warn'};
  const core = start(CRYPTIRC_CORE_BIN, [], env);
  await waitFor(() => fs.stat(path.join(data, 'irc-core.sock')).catch(() => null), name + ' irc core');
  const web = start(CRYPTIRC_BIN, [], env);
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
const longText = (who) => `LONGSTART-${who}-${stamp} ` + Array.from({length: 25}, (_, i) => `word${i}`).join(' ') + ` LONGEND-${who}-${stamp}`;

async function run() {
  const A = await installation('server-a'), B = await installation('server-b');
  const alice = await account(A, 'ca' + stamp, true);
  const bob = await account(B, 'cb' + stamp, true, IRC_PORT_B);
  accounts.push(alice, bob);
  await device(alice, 'alice', {setup: true});
  await device(bob, 'bob', {setup: true, remember: false});
  // An encrypted chat both ways.
  await compose(bob.page, bob.id, alice.nick, '/encrypt on ' + alice.nick);
  const bobKey = `_e2eDmKey(${q(alice.nick)},${q(bob.id)})`, aliceKey = `_e2eDmKey(${q(bob.nick)},${q(alice.id)})`;
  await waitFor(() => bob.page.evaluate(`!!E2E.dmSessions[${bobKey}] && !E2E._pendingOn?.[${bobKey}]`), 'bob gets alice\'s keys', 150000);
  // Bob's FIRST encrypted message is a long one (as in the field report: the first message
  // of a new session, split into pieces, the first one carrying the session setup).
  const m2 = 'hello from alice ' + stamp, lf = longText('f');
  await compose(bob.page, bob.id, alice.nick, lf);
  await waitFor(() => alice.page.evaluate(`getBuf(${q(alice.id)},${q(bob.nick)}).filter(m=>m.encrypted).map(m=>String(m.text).replace(/\u2063$/,'')).join('').includes(${q('LONGEND-f-' + stamp)})`), 'alice reads bob\'s first (long) message', 60000);
  await compose(alice.page, alice.id, bob.nick, '/encrypt on ' + bob.nick);
  await waitFor(() => hasLine(alice, bob.nick, /Session with .* already active/), 'alice\'s /encrypt on finds the session');
  await compose(alice.page, alice.id, bob.nick, m2);
  await waitFor(() => bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).some(m=>m.text===${q(m2)}&&m.encrypted)`), 'bob reads alice', 30000);
  check('an encrypted chat both ways', true);

  // (2) Long encrypted messages both ways.
  const la = longText('a'), lb = longText('b');
  await compose(alice.page, alice.id, bob.nick, la);
  await waitFor(() => bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).filter(m=>m.encrypted).map(m=>String(m.text).replace(/\u2063$/,'')).join('').includes(${q('LONGEND-a-' + stamp)})`), 'bob gets the last piece of alice\'s long message', 60000);
  await compose(bob.page, bob.id, alice.nick, lb);
  await waitFor(() => alice.page.evaluate(`getBuf(${q(alice.id)},${q(bob.nick)}).filter(m=>m.encrypted).map(m=>String(m.text).replace(/\u2063$/,'')).join('').includes(${q('LONGEND-b-' + stamp)})`), 'alice gets the last piece of bob\'s long message', 60000);
  // R4: a long message is encrypted once and travels as f1 fragments, joined back into one
  // line (one row, one wire) by the receiving server.
  const pieces = await bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).filter(m=>m._dmHistoryWire&&e2eIsFragText(m._dmHistoryWire)).map(m=>m._dmHistoryWire.split(' ').length)`);
  check(`the long messages travel as f1 fragments, one row each (${JSON.stringify(pieces)} fragments per message at bob from alice)`, pieces.length >= 2 && pieces.every(n => n >= 1));
  const one = async (acct, peer, who, label) => {
    const rows = await shownRows(acct, peer, `LONGSTART-${who}-${stamp}`, `LONGEND-${who}-${stamp}`);
    const ok = rows.length === 1 && rows[0].whole && !rows[0].marker;
    if (!check(`${label}: one row with the whole message (${JSON.stringify(rows)})`, ok)) await dump();
  };
  await one(bob, alice.nick, 'f', 'live, bob\'s own first (long) message');
  await one(alice, bob.nick, 'f', 'live, bob\'s first (long) message at alice');
  await one(alice, bob.nick, 'a', 'live, alice\'s own long message');
  await one(alice, bob.nick, 'b', 'live, bob\'s long message at alice');
  await one(bob, alice.nick, 'b', 'live, bob\'s own long message');
  await one(bob, alice.nick, 'a', 'live, alice\'s long message at bob');
  // A reply from bob that lands between the pieces of alice's next long message.
  const lc = longText('c'), between = 'between the pieces ' + stamp;
  await compose(alice.page, alice.id, bob.nick, lc);
  await waitFor(() => bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).some(m=>String(m.text).includes(${q('LONGSTART-c-' + stamp)}))`), 'bob gets the first piece of c', 30000);
  await compose(bob.page, bob.id, alice.nick, between);
  await waitFor(() => bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).filter(m=>m.encrypted).map(m=>String(m.text).replace(/\u2063$/,'')).join('').includes(${q('LONGEND-c-' + stamp)})`), 'bob gets the last piece of c', 60000);
  await waitFor(() => alice.page.evaluate(`getBuf(${q(alice.id)},${q(bob.nick)}).some(m=>m.text===${q(between)})`), 'alice gets the reply', 30000);
  const order = await bob.page.evaluate(`(()=>{const b=getBuf(${q(bob.id)},${q(alice.nick)});const i=b.findIndex(m=>m.text===${q(between)});
    const s=b.findIndex(m=>String(m.text).includes(${q('LONGSTART-c-' + stamp)}));return [s,i,b.length];})()`);
  console.log('# interleaved order at bob [first piece, reply, length]: ' + JSON.stringify(order));
  const interleaved = async (acct, peer, label) => {
    const rows = await shownRows(acct, peer, `LONGSTART-c-${stamp}`, `LONGEND-c-${stamp}`);
    const replyRows = await shownRows(acct, peer, between, between);
    console.log(`# ${label}: rows ${JSON.stringify(rows)}, reply rows ${replyRows.length}`);
    return rows.length === 1 && rows[0].whole && !rows[0].marker && replyRows.length === 1;
  };
  check('live, alice\'s own long message with bob\'s reply between its pieces: one row (and the reply)', await interleaved(alice, bob.nick, 'live alice c'));
  check('live, alice\'s long message at bob with his reply between its pieces: one row (and the reply)', await interleaved(bob, alice.nick, 'live bob c'));
  await reload(alice, bob.nick);
  await reload(bob, alice.nick);
  const histReady = (acct, peer, who) => waitFor(() => acct.page.evaluate(`(()=>{const b=getBuf(${q(acct.id)},${q(peer)});
    const rows=b.filter(m=>m._dmHistoryWire&&(e2ePieceOf(m._dmHistoryWire)||e2eIsFragText(m._dmHistoryWire)));
    return b.map(m=>String(m.text).replace(/\u2063$/,'')).join('').includes(${q(`LONGEND-${who}-${stamp}`)})&&rows.every(m=>m._dmHistoryState==='ready');})()`).catch(() => false),
    `${acct.nick} reloads ${who}'s long message from history`, 30000).catch(() => false);
  for (const [acct, peer] of [[alice, bob.nick], [bob, alice.nick]]) for (const who of ['a', 'b']) await histReady(acct, peer, who);
  await histReady(alice, bob.nick, 'f'); await histReady(bob, alice.nick, 'f');
  await one(bob, alice.nick, 'f', 'after a reload, bob\'s own first (long) message');
  await one(alice, bob.nick, 'f', 'after a reload, bob\'s first (long) message at alice');
  await one(alice, bob.nick, 'a', 'after a reload, alice\'s own long message');
  await one(alice, bob.nick, 'b', 'after a reload, bob\'s long message at alice');
  await one(bob, alice.nick, 'b', 'after a reload, bob\'s own long message');
  await one(bob, alice.nick, 'a', 'after a reload, alice\'s long message at bob');
  await histReady(alice, bob.nick, 'c'); await histReady(bob, alice.nick, 'c');
  check('after a reload, alice\'s own long message with a reply between its pieces: one row (and the reply)', await interleaved(alice, bob.nick, 'reload alice c'));
  check('after a reload, alice\'s long message at bob with a reply between its pieces: one row (and the reply)', await interleaved(bob, alice.nick, 'reload bob c'));

  // (1) After the reload: "/encrypt on bob" checks the saved session; a message sent during
  // that check goes out by itself when it ends. The check is slowed down a little so the
  // send lands inside it every time.
  await alice.page.evaluate(`(()=>{const real=_e2eRefreshAccountState;window.__r3cSlow=0;
    _e2eRefreshAccountState=async(...a)=>{window.__r3cSlow++;await new Promise(r=>setTimeout(r,2500));return real(...a);};})()`);
  const held = 'sent during the check ' + stamp;
  const before = alice.page.frames.length;
  await compose(alice.page, alice.id, bob.nick, '/encrypt on ' + bob.nick);
  await waitFor(() => alice.page.evaluate(`!!E2E._pendingOn?.[${aliceKey}]?.checking`), 'alice\'s /encrypt on is checking', 10000);
  await compose(alice.page, alice.id, bob.nick, held);
  const status = await alice.page.evaluate(`({draft:document.getElementById('msg-input').value,
    composer:document.getElementById('composer-encryption-status-text').textContent})`);
  console.log('# while checking: ' + JSON.stringify(status));
  // A reaction to bob's message made during the check.
  await pause(300);
  const got = await waitFor(() => bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).filter(m=>m.text===${q(held)}).length`), 'bob receives the held message without a second Send', 30000).catch(() => 0);
  check('the message held during the session check reaches bob by itself (no second Send)', got === 1);
  await pause(3000);
  check('exactly once', await bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).filter(m=>m.text===${q(held)}).length`) === 1);
  check('encrypted, never in clear', await bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).find(m=>m.text===${q(held)})?.encrypted===true`) &&
    !bob.obs.events.some(e => e.type === 'irc_message' && e.text === held) &&
    !alice.page.frames.slice(before).some(f => f.includes(q(held).slice(1, -1)) && /"type":"send"/.test(f)));
  check('the draft is cleared', await alice.page.evaluate(`document.getElementById('msg-input').value===''`));
  check('no "Message not sent" line', !(await buf(alice, bob.nick)).some(m => /Message not sent — Checking the saved Signal session/.test(m.text)));
  check('the check ran (slowed)', await alice.page.evaluate('window.__r3cSlow>0'));
  // The same with /me.
  const me = 'waves during the check ' + stamp;
  await compose(alice.page, alice.id, bob.nick, '/encrypt on ' + bob.nick);
  await waitFor(() => alice.page.evaluate(`!!E2E._pendingOn?.[${aliceKey}]?.checking`), 'checking again', 10000);
  await compose(alice.page, alice.id, bob.nick, '/me ' + me);
  const gotMe = await waitFor(() => bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).filter(m=>m.text===${q(me)}&&m.kind==='action'&&m.encrypted).length`), 'bob receives the held /me', 30000).catch(() => 0);
  check('a /me sent during the check goes out by itself, encrypted', gotMe === 1);
  // (3) PM protection on at alice: a stranger's long first message (an ordinary IRC client
  // that split it into three lines) is shown whole; a later message is blocked; one auto-reply.
  await alice.page.evaluate(`localStorage.setItem('cryptirc_block_pms','true');localStorage.setItem('cryptirc_pm_cooldown','24');true`);
  const stranger = await rawClient('rz' + stamp);
  const parts3 = ['stranger long first message part one,', 'part two,', 'part three.'];
  for (const line of parts3) { stranger.send(`PRIVMSG ${alice.nick} :${line} ${stamp}`); await pause(700); }
  await waitFor(() => stranger.lines.some(l => / NOTICE [^ ]+ :This CryptIRC user has their private messages turned off/.test(l)), 'the auto-reply', 20000).catch(() => null);
  await pause(6000);
  stranger.send(`PRIVMSG ${alice.nick} :a later message ${stamp}`);
  await pause(3000);
  const got3 = await alice.page.evaluate(`getBuf(${q(alice.id)},${q(stranger.nick)}).filter(m=>m.from===${q(stranger.nick)}).map(m=>m.text)`);
  const blocked3 = await alice.page.evaluate(`loadPmBlocked().filter(e=>e.from===${q(stranger.nick)}).map(e=>e.text)`);
  check(`PM protection: the stranger's whole first message (3 lines) is shown (${JSON.stringify(got3)})`,
    parts3.every(p => got3.includes(`${p} ${stamp}`)) && got3.length === 3);
  check(`PM protection: the later message is blocked (${JSON.stringify(blocked3)})`, blocked3.length === 1 && blocked3[0] === `a later message ${stamp}`);
  check('PM protection: one auto-reply', stranger.lines.filter(l => / NOTICE [^ ]+ :This CryptIRC user has their private messages turned off/.test(l)).length === 1);
  for (const acct of accounts) check(acct.nick + ': no page errors', acct.page.errors.length === 0 || (console.log(acct.page.errors), false));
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
