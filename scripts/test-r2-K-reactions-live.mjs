// Round 2, fixer K: live check of message reactions WITHOUT any IRC server module, on a stock
// UnrealIRCd (no cryptirc-* modules). One CryptIRC installation (web + irc_core, own data
// folder) with two accounts in headless Chromium, plus one raw-socket ordinary IRC client.
//
// Run it inside the network namespace that reaches the test IRC server:
//   CRYPTIRC_BIN=…/release/cryptirc CRYPTIRC_CORE_BIN=…/release/irc_core \
//   IRC_HOST=11.22.33.44 IRC_PORT=17020 [CHROMIUM=/usr/bin/chromium] [LIVE_DATA=dir] \
//   testnet-ns.sh <workdir> node scripts/test-r2-K-reactions-live.mjs
//
// Proves: (1) in a channel and in a private chat, adding and taking back reactions shows chips
// on both CryptIRC sides, also after a reload, and nothing else (no line, no unread); (2) the
// ordinary client receives exactly the readable lines ("* alice hearted bob's "…"", "* alice
// took back ❤️ from bob's "…""), no tags; (3) an ordinary client typing the exact wording
// gives a chip; an ordinary /me (or a quote that matches no message) stays a /me line; (4) the
// reaction lines are kept in the log but never come back as messages; (5) a shared-key channel
// and a Signal private chat react with sealed PRIVMSG lines that CryptIRC never shows.
// R2-B fixes: (6, M1) after "load older" and a search served hundreds of old lines, a reaction
// line still lands on the NEWEST message with those words, and reacting to it is not refused;
// (7, M2) the longest picker emoji (a flag tag sequence) and a ZWJ family fit one IRC line in
// a Signal chat and a shared-key channel, with 30-character nicks and a 50-character channel;
// (8, L3) an e2r1:/e2r1p: line in an unencrypted channel is shown as the ordinary line it is.
// Uses 3 IRC connections (2 CryptIRC, 1 ordinary); everything started here is stopped at the end.
// IRC_PORT_B (optional): bob's account uses another server of a linked network (for example
// UnrealIRCd 17001 / 17003 or InspIRCd 17050 / 17051), so every reaction line crosses a server link.
// The ordinary client stays on IRC_PORT with alice.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {login, setUpRecovery, compose} from './e2e-chat-checks.mjs';
import {reactionRow, reactionButton} from './reaction-checks.mjs';

const {CRYPTIRC_BIN, CRYPTIRC_CORE_BIN, CHROMIUM} = process.env;
const IRC_HOST = process.env.IRC_HOST || '11.22.33.44';
const IRC_PORT = Number(process.env.IRC_PORT || 17020);
const IRC_PORT_B = Number(process.env.IRC_PORT_B || IRC_PORT);
assert(CRYPTIRC_BIN && CRYPTIRC_CORE_BIN, 'Set CRYPTIRC_BIN and CRYPTIRC_CORE_BIN');
const q = JSON.stringify;
const stamp = randomBytes(3).toString('hex');
const password = 'TestOnly-Password-81!', vault = 'TestOnly-Vault-82!';
const root = await fs.mkdtemp(path.join(process.env.LIVE_DATA || os.tmpdir(), 'r2k-live-'));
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
const settles = (fn, timeout) => waitFor(fn, '', timeout).then(() => true, () => false);
function start(file, args, env) {
  const child = spawn(file, args, {env, stdio: ['ignore', 'ignore', 'pipe'], detached: true});
  child.logs = '';
  child.stderr.on('data', c => { child.logs = (child.logs + c).slice(-20000); });
  children.push(child);
  return child;
}
const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer();
  s.once('error', reject);
  s.listen(0, '127.0.0.1', () => { const {port} = s.address(); s.close(e => e ? reject(e) : resolve(port)); });
});

// ── The CryptIRC installation ──
async function installation(name) {
  const data = path.join(root, name);
  await fs.mkdir(data, {recursive: true});
  await fs.writeFile(path.join(data, 'admin_settings.json'), JSON.stringify({registration_open: true, captcha_enabled: false}));
  const port = await freePort();
  const base = `http://localhost:${port}/cryptirc`;
  const env = {...process.env, CRYPTIRC_DATA: data, CRYPTIRC_BASE_PATH: '/cryptirc', CRYPTIRC_BASE_URL: base,
    CRYPTIRC_PORT: String(port), CRYPTIRC_HSTS: 'off', RUST_LOG: 'warn'};
  const core = start(CRYPTIRC_CORE_BIN, [], env);
  await waitFor(() => fs.stat(path.join(data, 'irc-core.sock')).catch(() => null), name + ' irc core');
  const web = start(CRYPTIRC_BIN, [], env);
  await waitFor(() => fetch(base + '/auth/status').then(r => r.ok).catch(() => false), name + ' web');
  return {name, data, base, core, web};
}
async function request(base, route, body) {
  const res = await fetch(base + route, {method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined,
    headers: body ? {'Content-Type': 'application/json'} : {}});
  return {status: res.status, data: await res.json().catch(() => null)};
}
async function observer(base, token) {
  const socket = new WebSocket(base.replace('http', 'ws') + '/ws');
  sockets.push(socket);
  const events = [];
  socket.onmessage = e => events.push(JSON.parse(e.data));
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  const send = m => socket.send(JSON.stringify(m));
  // (Announced as a current CryptIRC page: encrypted reaction events reach pages only.)
  send({type: 'auth', token, e2e: 4});
  const wait = (pred, name, timeout) => waitFor(() => events.find(pred), name, timeout);
  await wait(e => e.type === 'auth_ok', 'websocket auth');
  return {events, send, wait, socket};
}
async function account(inst, nick, port = IRC_PORT) {
  assert.equal((await request(inst.base, '/auth/register', {username: nick, password})).status, 200);
  const {data} = await request(inst.base, '/auth/login', {username: nick, password});
  const obs = await observer(inst.base, data.token);
  obs.send({type: 'unlock_vault', passphrase: vault});
  await obs.wait(e => e.type === 'vault_unlocked', nick + ' vault');
  // Private-message encryption stays off until the Signal part turns it on.
  obs.send({type: 'e2e_set_dm_policy', enabled: false, asked: true});
  await obs.wait(e => e.type === 'e2e_dm_policy' && e.enabled === false, nick + ' encryption setting');
  const label = 'Test IRC ' + port + ' ' + nick;
  obs.send({type: 'add_network', network: {id: crypto.randomUUID(), label, server: IRC_HOST, port, tls: false,
    tls_accept_invalid_certs: false, nick, username: nick, realname: 'r2-K live', auto_join: [], sasl_external: false, auto_reconnect: false}});
  const state = await obs.wait(e => e.type === 'state' && e.networks.some(n => n.config.label === label), nick + ' network');
  const id = state.networks.find(n => n.config.label === label).config.id;
  obs.send({type: 'connect', id});
  await obs.wait(e => e.type === 'connected' && e.conn_id === id, nick + ' registered on IRC', 45000);
  return {nick, inst, obs, id, token: data.token};
}
async function join(acct, channel) {
  acct.obs.send({type: 'send', conn_id: acct.id, raw: 'JOIN ' + channel});
  await acct.obs.wait(e => ['irc_join', 'irc_join_ex'].includes(e.type) && e.channel === channel && e.nick === acct.nick, acct.nick + ' joins ' + channel);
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
async function device(acct, profile) {
  const page = await chromium(profile, acct.inst.base);
  await login(page, acct.nick, password, waitFor, {encryption: null});
  await waitFor(() => page.evaluate('E2E._vaultUp && E2E._krReceived && networks.some(n=>n.connected)'), acct.nick + ' browser ready', 45000);
  await page.evaluate("document.getElementById('e2e-dm-question')?.remove()");
  await page.evaluate('void e2ePromptDeviceUnlock()');
  acct.code = await setUpRecovery(page, waitFor, check);
  acct.page = page;
  return page;
}
async function reload(acct, channel) {
  const before = await acct.page.evaluate('performance.timeOrigin');
  await acct.page.send('Page.reload');
  await waitFor(() => acct.page.evaluate(`performance.timeOrigin!==${before}&&document.readyState==='complete'&&
    window._appShown&&_wsReady()&&reactionEnabled(${q(acct.id)})&&E2E._bootPhase==='ready'`).catch(() => false), acct.nick + ' reopened', 45000);
  await acct.page.evaluate(`_sidebarActivate(${q(acct.id)},${q(channel)})`);
}
// What a CryptIRC window shows: the message's chips ("❤️ 1 👍 2"), and whether any reaction
// line made it into the conversation as a message.
const chips = (acct, target, text) => acct.page.evaluate(`(()=>{_sidebarActivate(${q(acct.id)},${q(target)});
  const row=${reactionRow(text)};return row?[...row.querySelectorAll('.reaction-count')].map(c=>c.textContent).sort().join(' '):null;})()`);
const chipsAre = (acct, target, text, want, name) =>
  waitFor(async () => (await chips(acct, target, text)) === want, name, 30000).then(() => true, async () => {
    console.log('  chips on ' + acct.nick + ': ' + q(await chips(acct, target, text)) + ', want ' + q(want));
    return false;
  });
const REACTION_LINE = /^(liked|disliked|hearted|laughed at|reacted \S+ to|took back \S+ from) \S+'s "/;
// `kept`: lines in the reaction wording that match no message, so they stay ordinary /me lines.
const reactionLinesIn = (acct, target, kept = []) => acct.page.evaluate(`getBuf(${q(acct.id)},${q(target)}).filter(m=>
  (${REACTION_LINE}.test(String(m.text))&&!${q(kept)}.includes(m.text))||/^e2r1p?:/.test(String(m.text))).map(m=>m.text)`);
async function logs(acct, target) {
  const at = acct.obs.events.length;
  acct.obs.send({type: 'get_logs', conn_id: acct.id, target, limit: 500});
  const ev = await acct.obs.wait(e => acct.obs.events.indexOf(e) >= at && e.type === 'log_lines' && e.target === target, 'logs ' + target, 15000).catch(() => null);
  return ev ? ev.lines : null;
}

// ── The ordinary IRC client (no CAP, no tags) ──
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
    for (const line of got) {
      lines.push(line);
      if (line.startsWith('PING ')) send('PONG ' + line.slice(5));
    }
  });
  await new Promise((resolve, reject) => { socket.once('connect', resolve); socket.once('error', reject); });
  send('NICK ' + nick);
  send(`USER ${nick} 0 * :plain IRC client`);
  await waitFor(() => lines.some(l => l.includes(` 001 ${nick} `)), nick + ' registered');
  return {nick, lines, send};
}
// The PRIVMSGs an ordinary client received from `from` to `target`, as "text".
const said = (client, from, target, at = 0) => client.lines.slice(at)
  .filter(l => l.startsWith(`:${from}!`) && l.split(' ')[1] === 'PRIVMSG' && l.split(' ')[2] === target)
  .map(l => l.slice(l.indexOf(' :', l.indexOf(' PRIVMSG ')) + 2));
const act = body => `\u0001ACTION ${body}\u0001`;
// The longest emoji the picker offers (28 bytes: a flag tag sequence) and a ZWJ family.
const LONGEST_EMOJI = '🏴󠁧󠁢󠁥󠁮󠁧󠁿', FAMILY = '👨‍👩‍👧‍👦';

const accounts = [];
async function dump() {
  for (const acct of accounts) {
    if (!acct.page) continue;
    const info = await acct.page.evaluate(`({rows:Object.entries(buffers).map(([k,v])=>[k,v.slice(-8).map(m=>(m.encrypted?'[enc] ':'')+String(m.text).slice(0,120))])})`).catch(e => String(e));
    console.log('--- ' + acct.nick + ' ' + JSON.stringify(info, null, 1));
  }
}

async function run() {
  const inst = await installation('server');
  // 30-character nicks (the longest realistic ones; the reaction lines must still fit).
  const long = prefix => (prefix + stamp).padEnd(30, 'x');
  const alice = await account(inst, long('rka'));
  const bob = await account(inst, long('rkb'), IRC_PORT_B);
  accounts.push(alice, bob);
  const plain = await rawClient(long('rkp'));
  const channel = '#rk' + stamp;
  await join(alice, channel); await join(bob, channel);
  plain.send('JOIN ' + channel);
  await waitFor(() => plain.lines.some(l => l.includes(' 366 ') && l.includes(channel)), 'ordinary client joined');
  check(`no reactions capability in use (IRC ports ${IRC_PORT} and ${IRC_PORT_B}; any server module is ignored)`,
    !alice.obs.events.concat(bob.obs.events).some(e => e.type === 'irc_message' && /cryptirc\.com\/reactions/.test(e.text)));
  await device(alice, 'alice');
  await device(bob, 'bob');
  check('reactions are on for this connection anyway', await alice.page.evaluate(`reactionEnabled(${q(alice.id)})`) &&
    await bob.page.evaluate(`reactionEnabled(${q(bob.id)})`));

  // (1)+(2) Channel: bob writes, alice reacts and takes one back.
  const text = 'pizza tonight ' + stamp + '?';
  bob.obs.send({type: 'send', conn_id: bob.id, raw: `PRIVMSG ${channel} :${text}`});
  await waitFor(() => alice.page.evaluate(`(()=>{_sidebarActivate(${q(alice.id)},${q(channel)});const r=${reactionRow(text)};return !!r&&!!messageReactionFor(r);})()`), 'alice has bob\'s message');
  await waitFor(() => alice.page.evaluate(`reactionMode(${q(alice.id)},${q(channel)})==='none'`), 'plain reaction mode');
  const plainAt = plain.lines.length;
  for (const emoji of ['❤️', '🦄', '🖕']) {
    check('alice reacts ' + emoji + ' from the message menu', await alice.page.evaluate(reactionButton(text, emoji)));
    await settles(async () => (await chips(alice, channel, text))?.includes(emoji), 20000);
  }
  check('alice sees her three chips', await chipsAre(alice, channel, text, '❤️ 1 🖕 1 🦄 1', 'alice chips'));
  check('bob sees alice\'s three chips on his message', await chipsAre(bob, channel, text, '❤️ 1 🖕 1 🦄 1', 'bob chips'));
  check('alice takes ❤️ back', await alice.page.evaluate(reactionButton(text, '❤️')));
  check('both sides drop ❤️', await chipsAre(alice, channel, text, '🖕 1 🦄 1', 'alice removal') &&
    await chipsAre(bob, channel, text, '🖕 1 🦄 1', 'bob removal'));
  await settles(() => said(plain, alice.nick, channel, plainAt).length >= 4, 10000);
  const lines = said(plain, alice.nick, channel, plainAt);
  const want = [`hearted ${bob.nick}'s "${text}"`, `reacted 🦄 to ${bob.nick}'s "${text}"`, `reacted 🖕 to ${bob.nick}'s "${text}"`,
    `took back ❤️ from ${bob.nick}'s "${text}"`].map(act);
  if (!check('the ordinary client receives exactly the readable lines, in order', q(lines) === q(want))) console.log('  got ' + q(lines));
  check('no reaction tag and no TAGMSG reach the ordinary client', !plain.lines.slice(plainAt).some(l => /TAGMSG|\+draft\/|sealed-reaction|cryptirc\.com/.test(l)));
  check('no reaction line shows as a message in either CryptIRC', !(await reactionLinesIn(alice, channel)).length && !(await reactionLinesIn(bob, channel)).length);

  // (3) The ordinary client types the exact wording: a chip. Other /me lines stay lines.
  const fromPlain = act(`liked ${bob.nick}'s "${text}"`);
  plain.send(`PRIVMSG ${channel} :${fromPlain}`);
  check('an ordinary client\'s exact line becomes a 👍 chip for both', await chipsAre(alice, channel, text, '👍 1 🖕 1 🦄 1', 'plain 👍 on alice') &&
    await chipsAre(bob, channel, text, '👍 1 🖕 1 🦄 1', 'plain 👍 on bob'));
  const ordinary = 'waves at everyone ' + stamp, unmatched = `liked ${bob.nick}'s "nothing like this was said ${stamp}"`,
    otherAuthor = `liked ${alice.nick}'s "${text}"`, older = `liked "${text}"`;
  for (const body of [ordinary, unmatched, otherAuthor, older]) plain.send(`PRIVMSG ${channel} :${act(body)}`);
  const shown = body => alice.page.evaluate(`getBuf(${q(alice.id)},${q(channel)}).some(m=>m.kind==='action'&&m.text===${q(body)})`);
  check('an ordinary /me stays a /me line', await settles(() => shown(ordinary), 15000));
  check('the exact wording that matches no message stays a /me line', await settles(() => shown(unmatched), 15000));
  check('the right quote from the wrong author stays a /me line', await settles(() => shown(otherAuthor), 15000));
  check('an older CryptIRC\'s wording (no author) stays a /me line', await settles(() => shown(older), 15000));
  check('none of them changed the chips', (await chips(alice, channel, text)) === '👍 1 🖕 1 🦄 1');

  // (4) After a reload (history from the log + the reaction log): the same chips, no lines.
  await reload(alice, channel);
  await reload(bob, channel);
  check('after a reload alice still sees the chips', await chipsAre(alice, channel, text, '👍 1 🖕 1 🦄 1', 'alice after reload'));
  check('after a reload bob still sees the chips', await chipsAre(bob, channel, text, '👍 1 🖕 1 🦄 1', 'bob after reload'));
  const kept = [unmatched, otherAuthor];
  check('after a reload no reaction line shows as a message', !(await reactionLinesIn(alice, channel, kept)).length && !(await reactionLinesIn(bob, channel, kept)).length);
  check('after a reload the non-matching /me lines are still there', await shown(ordinary) && await shown(unmatched));
  // Another device (nothing kept locally): the chips come from the server's reaction log.
  await alice.page.evaluate(`(async()=>{await _e2eIdbOp('readwrite',store=>store.delete(reactionHistorySlot(false)),2000);
    reactionHistory.clear();chatReactions.clear();return 1;})()`);
  await reload(alice, channel);
  check('a device with no local reaction history shows the same chips', await chipsAre(alice, channel, text, '👍 1 🖕 1 🦄 1', 'fresh device'));
  // A reaction while looking at another chat: no unread, no highlight, just the chip.
  await alice.page.evaluate(`_sidebarActivate(${q(alice.id)},'status')`);
  const unreadAt = await alice.page.evaluate(`[unread.get(bk(${q(alice.id)},${q(channel)}))||0,mentionUnread.get(bk(${q(alice.id)},${q(channel)}))||0]`);
  const aliceAt = alice.obs.events.length;
  check('bob reacts 🎉 to his own message', await bob.page.evaluate(reactionButton(text, '🎉')));
  await alice.obs.wait(e => alice.obs.events.indexOf(e) >= aliceAt && e.type === 'irc_reaction' && e.emoji === '🎉' && e.from === bob.nick, 'alice gets bob\'s 🎉');
  await pause(500);
  check('a reaction in a chat you are not looking at adds no unread or highlight', q(await alice.page.evaluate(
    `[unread.get(bk(${q(alice.id)},${q(channel)}))||0,mentionUnread.get(bk(${q(alice.id)},${q(channel)}))||0]`)) === q(unreadAt) &&
    !alice.obs.events.slice(aliceAt).some(e => e.type === 'irc_message' && REACTION_LINE.test(e.text)));
  check('and the chip is there', await chipsAre(alice, channel, text, '🎉 1 👍 1 🖕 1 🦄 1', 'bob 🎉'));
  const history = await logs(alice, channel);
  check('history (get_logs) carries the message and the /me lines, never a reaction line',
    history?.some(l => l.text === text) && history.some(l => l.text === unmatched) && !history.some(l => l.kind === 'reaction' ||
      [`hearted ${bob.nick}'s "${text}"`, `liked ${bob.nick}'s "${text}"`].includes(l.text)));

  // A /me alice types by hand in exactly the wording: her own view keeps the line she wrote,
  // everyone else's CryptIRC shows a chip (it cannot tell it from a reaction).
  const text2 = 'second message ' + stamp, typed = `liked ${bob.nick}'s "${text2}"`;
  bob.obs.send({type: 'send', conn_id: bob.id, raw: `PRIVMSG ${channel} :${text2}`});
  await waitFor(() => alice.page.evaluate(`(()=>{_sidebarActivate(${q(alice.id)},${q(channel)});return !!${reactionRow(text2)};})()`), 'alice has bob\'s second message');
  await compose(alice.page, alice.id, channel, '/me ' + typed);
  check('a hand-typed /me in the wording is a chip for bob', await chipsAre(bob, channel, text2, '👍 1', 'typed chip on bob'));
  check('and stays the typed line (no chip) for alice', await settles(() => shown(typed), 15000) && !(await chips(alice, channel, text2)));

  // (8, R2-B L3) An e2r1:/e2r1p: line in an unencrypted channel is not a sealed reaction there:
  // every CryptIRC shows it as the line it is (and keeps it in history).
  const fakeSealed = [`e2r1p:${'A'.repeat(16)}.${'B'.repeat(40)}.1700000000.0`,
    'e2r1p:' + Buffer.from(JSON.stringify({v: 2, n: 'AAAA', c: 'BBBB', t: 1})).toString('base64'),
    `e2r1:${'A'.repeat(87)}.0.1.${'B'.repeat(40)}`];
  for (const line of fakeSealed) plain.send(`PRIVMSG ${channel} :${line}`);
  const visible = acct => acct.page.evaluate(`${q(fakeSealed)}.every(t=>getBuf(${q(acct.id)},${q(channel)}).some(m=>m.text===t))`);
  check('e2r1:/e2r1p: lines in an unencrypted channel show as ordinary lines for both CryptIRC users',
    await settles(() => visible(alice), 15000) && await settles(() => visible(bob), 15000));
  const plainHistory = await logs(bob, channel);
  check('and are in its history', fakeSealed.every(t => plainHistory?.some(l => l.text === t)));

  // (6) needs the IRC server's message IDs (IRCv3 msgid): the reference a reaction carries is
  // the server's ID of the newest copy. Servers without them (InspIRCd without its tag modules)
  // use text references, covered in (1)-(4); there this part is skipped and said so.
  const msgIds = alice.obs.events.some(e => e.type === 'reaction_anchor' && e.target === channel);
  if (!msgIds) console.log('SKIP (6): this IRC server sends no message IDs, so the newest-copy check by server ID does not apply');
  else {
  // (6, R2-B M1) bob says "lol …" (O), 560 lines follow, bob says it again (N, the newest).
  // (The server sends one anchor event per served line to every socket of the account; a much
  // bigger page can make a busy socket miss the page itself, which this check does not need.)
  // Then both load older history and search: hundreds of old lines are served. A reaction line
  // quoting it must still land on N, and alice's own reaction to N must not be refused.
  const lol = 'lol ' + stamp, FILL = 560;
  const lolsFor = acct => acct.obs.events.filter(e => ['irc_message', 'irc_echo'].includes(e.type) && e.target === channel && e.text === lol);
  bob.obs.send({type: 'send', conn_id: bob.id, raw: `PRIVMSG ${channel} :${lol}`});
  await waitFor(() => lolsFor(alice).length === 1, 'alice gets the first lol');
  // The filler comes from several extra ordinary clients, each well inside an IRC server's
  // flood limits (one line a second each, six a second in all): a single client sending 560
  // lines at once is killed for flooding on servers with the usual limits (UnrealIRCd recvq 8000
  // with fake lag), and UnrealIRCd's target-flood limit (45 lines in 5 s to one channel) drops
  // the rest with "Channel is being flooded". The
  // ordinary client above keeps its own connection for the later checks.
  // UnrealIRCd 6 puts its default channel flood profile (+F normal) on every channel: dozens
  // of lines in a few seconds get the senders banned or the channel set +R. alice opened the
  // channel (she is its operator) and turns the profile off; other servers ignore this mode.
  alice.obs.send({type: 'send', conn_id: alice.id, raw: `MODE ${channel} +F off`});
  await pause(1000);
  const FILLERS = Number(process.env.K_FILLERS || 6);
  const fillers = [];
  for (let f = 0; f < FILLERS; f++) {
    const c = await rawClient(('rkf' + f + stamp).slice(0, 16));
    c.send('JOIN ' + channel);
    await waitFor(() => c.lines.some(l => l.includes(' 366 ') && l.includes(channel)), 'filler client joined');
    fillers.push(c);
  }
  for (let i = 0; i < FILL; i += FILLERS) {
    for (let f = 0; f < FILLERS && i + f < FILL; f++) fillers[f].send(`PRIVMSG ${channel} :filler ${stamp} ${i + f}`);
    await pause(1000);
  }
  const fillerTexts = new Set(Array.from({length: FILL}, (_, i) => `filler ${stamp} ${i}`));
  await waitFor(() => [alice, bob].every(a => a.obs.events.filter(e => e.type === 'irc_message' && fillerTexts.has(e.text)).length === FILL), 'the filler lines arrive', 180000)
    .catch(error => {
      console.log('  filler lines seen: ' + [alice, bob].map(a => a.obs.events.filter(e => e.type === 'irc_message' && fillerTexts.has(e.text)).length));
      for (const c of fillers) console.log('  ' + c.nick + ': ' + q(c.lines.filter(l => /^ERROR|^:\S+ (4\d\d|NOTICE|KICK|MODE) /.test(l) && !/ 4(22|51) /.test(l)).slice(-3)));
      console.log('  plain client saw: ' + q(plain.lines.filter(l => / (KICK|MODE) /.test(l) || /^ERROR/.test(l)).slice(-5)));
      throw error;
    });
  bob.obs.send({type: 'send', conn_id: bob.id, raw: `PRIVMSG ${channel} :${lol}`});
  await waitFor(() => lolsFor(alice).length === 2 && lolsFor(bob).length === 2 && lolsFor(alice)[1].msg_id > 0, 'both have the newest lol', 30000);
  const refOf = (acct, msgId) => acct.obs.events.find(e => e.type === 'reaction_anchor' && e.msg_id === msgId && e.target === channel)?.reference;
  await waitFor(() => refOf(alice, lolsFor(alice)[1].msg_id) && refOf(bob, lolsFor(bob)[1].msg_id), 'msgids of the newest lol', 15000);
  // Every event of the account goes to all its sockets (a bounded broadcast): a page sends one
  // anchor event per line right behind the page, so a socket may miss the page itself; ask again.
  // (No extra socket is opened here: with one, the Signal key exchange further down stalled.)
  const ask = async (acct, frame, type, name) => {
    for (let attempt = 0; attempt < 4; attempt++) {
      const at = acct.obs.events.length;
      acct.obs.send(frame);
      const got = await acct.obs.wait(e => acct.obs.events.indexOf(e) >= at && e.type === type && e.target === channel, name, 10000).catch(() => null);
      if (got) return got;
      console.log(`  (${name}: no answer yet, socket ${acct.obs.socket.readyState}; asking again)`);
    }
    throw new Error('Timed out: ' + name);
  };
  await pause(3000);
  const newestRef = {}, middles = {};
  for (const acct of [alice, bob]) {
    newestRef[acct.nick] = refOf(acct, lolsFor(acct)[1].msg_id);
    middles[acct.nick] = acct.obs.events.find(e => e.type === 'irc_message' && e.text === `filler ${stamp} 300`);
  }
  for (const acct of [alice, bob]) {
    const middle = middles[acct.nick];
    // 300 lines from before the newest 256 (none of them in the matching window).
    const older = await ask(acct, {type: 'get_logs', conn_id: acct.id, target: channel, limit: 300, before: middle.ts, before_id: middle.msg_id},
      'log_lines', acct.nick + ' loads older');
    const found = await ask(acct, {type: 'search_logs', conn_id: acct.id, target: channel, query: lol, limit: 50},
      'search_results', acct.nick + ' searches');
    check(acct.nick + ' was served hundreds of old lines, and the search found both lol', older.lines.length >= 290 &&
      found.lines.filter(l => l.text === lol).length === 2);
    await pause(1000);
  }
  const at6 = [alice.obs.events.length, bob.obs.events.length];
  plain.send(`PRIVMSG ${channel} :${act(`liked ${bob.nick}'s "${lol}"`)}`);
  for (const [i, acct] of [alice, bob].entries()) {
    const got = await acct.obs.wait(e => acct.obs.events.indexOf(e) >= at6[i] && e.type === 'irc_reaction' && e.from === plain.nick, acct.nick + ' gets the 👍', 15000).catch(() => null);
    check(`after loading older history, the reaction line lands on the newest message for ${acct.nick}`,
      got?.reference && got.reference === newestRef[acct.nick]);
  }
  await alice.page.evaluate(`(()=>{window.__toasts=[];const shown=showToast;showToast=(t,...a)=>{__toasts.push(String(t));return shown(t,...a);};})()`);
  const plain6 = plain.lines.length, alice6 = alice.obs.events.length;
  check('alice reacts ❤️ to the newest lol', await alice.page.evaluate(`(()=>{_sidebarActivate(${q(alice.id)},${q(channel)});
    const row=[...document.querySelectorAll('#chat-area .msg-row')].filter(r=>r._msgRef?.text===${q(lol)}).at(-1);
    if(!row||!messageReactionFor(row))return false;reactToMessage(row,'❤️');return true;})()`));
  const ownLol = await alice.obs.wait(e => alice.obs.events.indexOf(e) >= alice6 && e.type === 'irc_reaction' && e.own && e.emoji === '❤️', 'alice\'s own ❤️', 15000).catch(() => null);
  check('it is sent (not refused as "the same words were sent again later") and lands on the newest message',
    ownLol?.reference === newestRef[alice.nick] && said(plain, alice.nick, channel, plain6).includes(act(`hearted ${bob.nick}'s "${lol}"`)) &&
    !(await alice.page.evaluate('__toasts')).some(t => /same words/i.test(t)));

  }

  // (1) Private chat: alice ↔ bob (plain), and the ordinary client's private message to alice.
  const dmText = 'private ping ' + stamp;
  bob.obs.send({type: 'send', conn_id: bob.id, raw: `PRIVMSG ${alice.nick} :${dmText}`});
  await waitFor(() => alice.page.evaluate(`(()=>{_sidebarActivate(${q(alice.id)},${q(bob.nick)});const r=${reactionRow(dmText)};return !!r&&!!messageReactionFor(r);})()`), 'alice has bob\'s private message');
  await waitFor(() => alice.page.evaluate(`reactionMode(${q(alice.id)},${q(bob.nick)})==='none'`), 'plain private reaction mode');
  check('alice reacts 😂 in the private chat', await alice.page.evaluate(reactionButton(dmText, '😂')));
  check('both sides of the private chat show 😂', await chipsAre(alice, bob.nick, dmText, '😂 1', 'alice dm chip') &&
    await chipsAre(bob, alice.nick, dmText, '😂 1', 'bob dm chip'));
  check('bob reacts 👍 to his own message too', await bob.page.evaluate(reactionButton(dmText, '👍')));
  check('both show 😂 and 👍', await chipsAre(alice, bob.nick, dmText, '👍 1 😂 1', 'alice dm 2') &&
    await chipsAre(bob, alice.nick, dmText, '👍 1 😂 1', 'bob dm 2'));
  const pmText = 'hello from an ordinary client ' + stamp, pmAt = plain.lines.length;
  plain.send(`PRIVMSG ${alice.nick} :${pmText}`);
  await waitFor(() => alice.page.evaluate(`(()=>{_sidebarActivate(${q(alice.id)},${q(plain.nick)});const r=${reactionRow(pmText)};return !!r&&!!messageReactionFor(r);})()`), 'alice has the ordinary private message');
  check('alice reacts 👎 to the ordinary client\'s private message', await alice.page.evaluate(reactionButton(pmText, '👎')));
  check('alice shows 👎', await chipsAre(alice, plain.nick, pmText, '👎 1', 'alice pm chip'));
  await settles(() => said(plain, alice.nick, plain.nick, pmAt).length, 10000);
  check('the ordinary client reads it in words', q(said(plain, alice.nick, plain.nick, pmAt)) === q([act(`disliked ${plain.nick}'s "${pmText}"`)]));
  await reload(alice, bob.nick);
  check('after a reload the private chips are back', await chipsAre(alice, bob.nick, dmText, '👍 1 😂 1', 'alice dm reload') &&
    await chipsAre(alice, plain.nick, pmText, '👎 1', 'alice pm reload'));
  check('no reaction line in the private chats', !(await reactionLinesIn(alice, bob.nick)).length && !(await reactionLinesIn(bob, alice.nick)).length &&
    !(await reactionLinesIn(alice, plain.nick)).length);

  // (5a) Shared-key channel: sealed reactions as PRIVMSG lines, never shown.
  // A 50-character channel where the server allows it; some servers allow only 32 (the
  // UnrealIRCd hub/leaf testnet answers "Channel name is too long"), then the longest allowed.
  let secret = ('#rke' + stamp).padEnd(50, 'x');
  plain.send('JOIN ' + secret);
  const joined50 = await waitFor(() => plain.lines.some(l => l.includes(' 366 ') && l.includes(secret)) ? 'ok' :
    plain.lines.some(l => / 479 /.test(l) || (l.includes(secret) && /too long/i.test(l))) ? 'long' : false, 'ordinary client joins the 50-character channel', 15000);
  if (joined50 === 'long') {
    secret = ('#rke' + stamp).padEnd(32, 'x');
    console.log('  this server refuses 50-character channel names; using ' + secret.length);
    plain.send('JOIN ' + secret);
    await waitFor(() => plain.lines.some(l => l.includes(' 366 ') && l.includes(secret)), 'ordinary client joined the encrypted channel');
  }
  await join(alice, secret); await join(bob, secret);
  const share = await alice.page.evaluate(`(async()=>{const cid=${q(alice.id)};
    const {keyWords,keyB64,key}=await generateChannelKey();
    if(!_e2ePskNetworkName(cid)) _e2ePskScopes.set(key,crypto.randomUUID().replace(/-/g,''));
    await storeChannelKey(_e2eScopedPskSlot(${q(secret)},cid),key,keyB64);updateE2EIndicator(${q(secret)});
    const scope=_e2ePskNetworkName(cid)?null:_e2ePskScopes.get(key);
    return keyWords+(scope?' scope:'+scope:'');})()`);
  await compose(bob.page, bob.id, secret, '/encrypt add ' + share);
  await waitFor(async () => await bob.page.evaluate(`reactionMode(${q(bob.id)},${q(secret)})==='psk'`) &&
    await alice.page.evaluate(`reactionMode(${q(alice.id)},${q(secret)})==='psk'`), 'both use the shared key', 30000);
  const sealedText = 'encrypted pizza ' + stamp;
  await compose(bob.page, bob.id, secret, sealedText);
  await waitFor(() => alice.page.evaluate(`getBuf(${q(alice.id)},${q(secret)}).some(m=>m.text===${q(sealedText)}&&m.encrypted)`), 'alice decrypts bob\'s channel message');
  await waitFor(() => alice.page.evaluate(`(()=>{_sidebarActivate(${q(alice.id)},${q(secret)});const r=${reactionRow(sealedText)};return !!r&&!!messageReactionFor(r);})()`), 'encrypted message reactable');
  await bob.page.evaluate(`_sidebarActivate(${q(bob.id)},${q(channel)})`);   // bob looks elsewhere: no unread may appear
  const unreadBefore = await bob.page.evaluate(`unread.get(bk(${q(bob.id)},${q(secret)}))||0`);
  const sealedAt = plain.lines.length, bobAt = bob.obs.events.length;
  check('alice reacts ❤️ in the encrypted channel', await alice.page.evaluate(reactionButton(sealedText, '❤️')));
  check('both show the encrypted ❤️', await chipsAre(alice, secret, sealedText, '❤️ 1', 'alice sealed chip') &&
    await bob.page.evaluate(`(async()=>{for(let i=0;i<200;i++){const b=getBuf(${q(bob.id)},${q(secret)});
      const key=b.find(m=>m.text===${q(sealedText)});const st=key&&chatReactions.get(reactionKey(${q(bob.id)},${q(secret)},key.reactionRef,true));
      if(st&&st.entries.has('❤️'))return true;await new Promise(r=>setTimeout(r,150));}return false;})()`));
  const wire = said(plain, alice.nick, secret, sealedAt);
  check('the ordinary client gets one PRIVMSG carrying the compact e2r1p: wire (no tag)', wire.length === 1 &&
    /^e2r1p:[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+\.\d+\.[01]$/.test(wire[0]));
  check('bob was never shown it as a message, nor counted it unread', !bob.obs.events.slice(bobAt).some(e => e.type === 'irc_message' && /e2r1/.test(e.text)) &&
    !(await reactionLinesIn(bob, secret)).length && (await bob.page.evaluate(`unread.get(bk(${q(bob.id)},${q(secret)}))||0`)) === unreadBefore);
  check('it is not in the encrypted channel\'s history', !(await logs(bob, secret))?.some(l => /e2r1/.test(l.text)));
  // (7, R2-B M2) The longest picker emoji (a 28-byte flag tag sequence) and a ZWJ family.
  const sealedChip = (acct, target, msgText, emoji) => acct.page.evaluate(`(async()=>{for(let i=0;i<200;i++){
      const m=getBuf(${q(acct.id)},${q(target)}).find(m=>m.text===${q(msgText)});
      const st=m?.reactionRef&&chatReactions.get(reactionKey(${q(acct.id)},${q(target)},m.reactionRef,true));
      if(st&&st.entries.has(${q(emoji)}))return true;await new Promise(r=>setTimeout(r,150));}return false;})()`);
  const hookToasts = acct => acct.page.evaluate(`(()=>{if(window.__toastHook)return;window.__toastHook=1;window.__toasts=[];const shown=showToast;
    showToast=(t,...a)=>{__toasts.push(String(t));return shown(t,...a);};})()`);
  const why = async (acct, target, msgText, mark) => console.log(`  ${acct.nick}: ` + q(await acct.page.evaluate(`(()=>{
    const m=getBuf(${q(acct.id)},${q(target)}).find(m=>m.text===${q(msgText)});
    const st=m?.reactionRef&&chatReactions.get(reactionKey(${q(acct.id)},${q(target)},m.reactionRef,true));
    return {ref:m?.reactionRef,entries:st?[...st.entries.keys()]:null,pending:[...pendingChatReactions.values()].map(p=>p.emoji),toasts:window.__toasts||null};})()`)) +
    ' events ' + q(acct.obs.events.slice(mark).filter(e => /reaction/.test(e.type)).map(e => e.type + (e.own ? '(own)' : '') + (e.error ? ':' + e.error : ''))));
  // The reacting side shows its own sealed reaction from its saved history (the chip row).
  const ownChip = (acct, target, msgText, emoji) => settles(async () => (await chips(acct, target, msgText))?.includes(emoji), 30000);
  await hookToasts(alice); await hookToasts(bob);
  for (const emoji of [LONGEST_EMOJI, FAMILY]) {
    const before = plain.lines.length, marks = [alice.obs.events.length, bob.obs.events.length];
    check(`alice reacts ${emoji} in the encrypted channel`, await alice.page.evaluate(reactionButton(sealedText, emoji)));
    if (!check(`both show the encrypted ${emoji} (it fit one IRC line)`, await ownChip(alice, secret, sealedText, emoji) && await sealedChip(bob, secret, sealedText, emoji))) {
      await why(alice, secret, sealedText, marks[0]); await why(bob, secret, sealedText, marks[1]);
    }
    await settles(() => said(plain, alice.nick, secret, before).length, 10000);
    const sent = said(plain, alice.nick, secret, before);
    check(`its line arrived whole (${sent[0]?.length} bytes)`, sent.length === 1 && /^e2r1p:[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+\.\d+\.[01]$/.test(sent[0]));
  }

  // (5b) Signal private chat: both turn private-message encryption on; alice starts it.
  const policyMark = [alice.obs.events.length, bob.obs.events.length];
  for (const acct of [alice, bob]) await acct.page.evaluate('e2eSetDmPolicy({enabled:true,asked:true})');
  await waitFor(async () => await alice.page.evaluate('E2E.dmPolicy.enabled') && await bob.page.evaluate('E2E.dmPolicy.enabled'), 'encryption on for both');
  // The browsers show the setting at once; wait until the server has saved it too (its
  // e2e_dm_policy broadcast), so the Signal step starts from a settled account state.
  // K_NO_POLICY_WAIT=1 skips it. (FINAL-LIVE-R2-REPORT P2: the first line of alice's key
  // exchange was sometimes lost on InspIRCd/Ergo, with and without this wait: the server
  // dropped commands over 40 a second on one socket; fixed in R2FX-E.)
  if (!process.env.K_NO_POLICY_WAIT) await waitFor(() => [alice, bob].every((a, i) => a.obs.events.slice(policyMark[i]).some(e => e.type === 'e2e_dm_policy' && e.enabled === true)),
    'the server saved encryption on for both', 15000);
  const signalMark = [alice.obs.events.length, bob.obs.events.length];
  await compose(alice.page, alice.id, bob.nick, '/encrypt on ' + bob.nick);
  const aliceKey = `_e2eDmKey(${q(bob.nick)},${q(alice.id)})`;
  await waitFor(() => alice.page.evaluate(`!!E2E.dmSessions[${aliceKey}] && !E2E._pendingOn?.[${aliceKey}]`), 'alice has a Signal session with bob', 130000);
  const s1 = 'signal one ' + stamp, s2 = 'signal two ' + stamp;
  await compose(alice.page, alice.id, bob.nick, s1);
  await waitFor(() => bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).some(m=>m.text===${q(s1)}&&m.encrypted)`), 'bob decrypts alice', 45000)
    .catch(error => {
      console.log('  bob got from alice: ' + q(bob.obs.events.filter(e => e.from === alice.nick && /message|e2e|bundle|signal/i.test(e.type))
        .slice(-8).map(e => e.type + ':' + String(e.text || e.reason || '').slice(0, 40) + '(' + String(e.text || '').length + ')')));
      console.log('  alice sent: ' + q(alice.page.frames.filter(f => f.includes(bob.nick) && /"type":"send"/.test(f)).slice(-6).map(f => f.slice(0, 120) + '…(' + f.length + ')')));
      console.log('  alice header frames: ' + q(alice.page.frames.filter(f => f.includes('[e2ex3dh]~')).map(f => {
        try { const m = JSON.parse(f); const idx = /\[e2ex3dh\]~[a-z0-9]+~(\d+)~(\d+)~/.exec(m.raw || '') || []; delete m.raw; return idx[1] + '/' + idx[2] + ' ' + JSON.stringify(m); } catch (_) { return f.slice(0, 80); }
      })));
      for (const c of children) if (!c.spawnfile.includes('chrom') && c.logs) console.log('  ' + path.basename(c.spawnfile) + ' log tail: ' + q(c.logs.slice(-1500)));
      console.log('  bob events since the Signal setup: ' + q(bob.obs.events.slice(signalMark[1]).filter(e => JSON.stringify(e).includes(alice.nick) || /e2e|x3dh|error/.test(e.type))
        .map(e => e.type + '{' + Object.keys(e).join(',') + '}' + (e.text ? ':' + String(e.text).slice(0, 26) : ''))));
      console.log('  alice events since the Signal setup: ' + q(alice.obs.events.slice(signalMark[0]).filter(e => /error|warning|e2e|refus/.test(e.type))
        .map(e => e.type + (e.message || e.text || e.reason ? ':' + String(e.message || e.text || e.reason).slice(0, 80) : ''))));
      console.log('  alice got: ' + q(alice.obs.events.filter(e => /peer_plain|delivery_warning|bundle_missing/.test(e.type)).map(e => e.type + ':' + (e.nick || e.target || '') + ':' + String(e.unsent_wire || e.text || e.reason || '').slice(0, 30))));
      console.log('  header fragments bob got: ' + q(bob.obs.events.filter(e => e.from === alice.nick && /^\[e2ex3dh\]~/.test(e.text || '')).map(e => e.text.split('~').slice(1, 4).join('~'))));
      return bob.page.evaluate(`(()=>{const k=_e2eDmKey(${q(alice.nick)},${q(bob.id)});const f=E2E._hdrFrags[k]||{};
        return {frags:Object.fromEntries(Object.entries(f).map(([id,e])=>[id,{n:e.n,have:e.parts.filter(Boolean).length,bad:e.bad,ageMs:Date.now()-e.t}])),
          session:!!E2E.dmSessions[k],trust:E2E.trustStore[k]?{pending:!!E2E.trustStore[k].pendingFingerprint,changed:!!E2E.trustStore[k].keyChanged}:null,
          policy:E2E.dmPolicy,ready:E2E.keyReady&&E2E.identityReady,phase:E2E._bootPhase,
          prompt:document.getElementById('custom-prompt-overlay').classList.contains('open')?document.getElementById('custom-prompt-msg').textContent.slice(0,160):null,
          idPrompt:!!document.querySelector('#e2e-id-accept'),rows:getBuf(${q(bob.id)},${q(alice.nick)}).slice(-5).map(m=>String(m.text).slice(0,140))};})()`)
        .then(st => console.log('  bob state: ' + q(st)), e => console.log('  bob state: ' + e)).then(() => { throw error; });
    });
  await compose(bob.page, bob.id, alice.nick, s2);
  await waitFor(() => alice.page.evaluate(`getBuf(${q(alice.id)},${q(bob.nick)}).some(m=>m.text===${q(s2)}&&m.encrypted)`), 'alice decrypts bob', 45000);
  await waitFor(() => alice.page.evaluate(`(()=>{_sidebarActivate(${q(alice.id)},${q(bob.nick)});const r=${reactionRow(s2)};return !!r&&!!messageReactionFor(r)&&reactionMode(${q(alice.id)},${q(bob.nick)})==='dm';})()`), 'Signal message reactable', 30000);
  const dmAt = bob.obs.events.length;
  check('alice reacts 🔥 to bob\'s Signal message', await alice.page.evaluate(reactionButton(s2, '🔥')));
  check('alice shows 🔥', await chipsAre(alice, bob.nick, s2, '🔥 1', 'alice signal chip'));
  check('bob shows alice\'s 🔥 on his own Signal message', await bob.page.evaluate(`(async()=>{for(let i=0;i<200;i++){
      const m=getBuf(${q(bob.id)},${q(alice.nick)}).find(m=>m.text===${q(s2)});
      const st=m?.reactionRef&&chatReactions.get(reactionKey(${q(bob.id)},${q(alice.nick)},m.reactionRef,true));
      if(st&&st.entries.has('🔥'))return true;await new Promise(r=>setTimeout(r,150));}return false;})()`));
  await hookToasts(alice); await hookToasts(bob);
  for (const emoji of [LONGEST_EMOJI, FAMILY]) {
    const marks = [alice.obs.events.length, bob.obs.events.length];
    check(`alice reacts ${emoji} to bob's Signal message`, await alice.page.evaluate(reactionButton(s2, emoji)));
    if (!check(`both show the Signal ${emoji} (it fit one IRC line)`, await ownChip(alice, bob.nick, s2, emoji) && await sealedChip(bob, alice.nick, s2, emoji))) {
      await why(alice, bob.nick, s2, marks[0]); await why(bob, alice.nick, s2, marks[1]);
    }
  }
  check('the Signal reaction reached bob as a sealed reaction, never as a message',
    bob.obs.events.slice(dmAt).some(e => e.type === 'sealed_reaction' && e.from === alice.nick) &&
    !bob.obs.events.slice(dmAt).some(e => e.type === 'irc_message' && /e2r1/.test(e.text)) && !(await reactionLinesIn(bob, alice.nick)).length);
  check('no page errors', alice.page.errors.length + bob.page.errors.length === 0 || (console.log(alice.page.errors, bob.page.errors), false));
}

try {
  await run();
} catch (error) {
  failures++;
  console.log('NOT OK ' + error.message);
  await dump().catch(() => {});
  for (const c of children) if (!c.spawnfile.includes('chrom') && c.logs && /panic|error/i.test(c.logs)) console.log('--- process log ---\n' + c.logs.slice(-3000));
} finally {
  for (const s of tcp) { try { s.write('QUIT :done\r\n'); } catch (_) {} s.destroy(); }
  for (const s of sockets) try { s.close(); } catch (_) {}
  for (const c of children) try { process.kill(-c.pid, 'SIGTERM'); } catch (_) {}
  await pause(1500);
  for (const c of children) try { process.kill(-c.pid, 'SIGKILL'); } catch (_) {}
  if (!process.env.KEEP_LIVE_DATA) await fs.rm(root, {recursive: true, force: true}).catch(() => {});
}
console.log(failures ? `${failures} check(s) failed` : 'All live checks passed.');
process.exit(failures ? 1 : 0);
