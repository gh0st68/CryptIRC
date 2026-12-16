// Live check: encrypted reactions made while a browser was away show up when it comes back.
// One CryptIRC installation (web + irc_core, own data folder) with two accounts, alice and bob,
// each with TWO headless Chromium browsers, on a real IRC server; a shared-key channel and a
// Signal private chat between them.
//
// Run it inside the network namespace that reaches the test IRC server:
//   CRYPTIRC_BIN=…/release/cryptirc CRYPTIRC_CORE_BIN=…/release/irc_core \
//   IRC_HOST=11.22.33.44 IRC_PORT=17040 [CHROMIUM=/usr/bin/chromium] [LIVE_DATA=dir] \
//   bash scripts/matrix/netns.sh "17040" $PWD node scripts/test-rx-away-live.mjs
//
// Proves, in the shared-key channel and in the Signal private chat:
//   (A) ALL of bob's browsers are closed while alice adds two reactions and takes one back:
//       bob's first browser comes back and shows exactly what is left (it opens them itself,
//       in order with the history), and his second browser, back later, agrees (it uses what
//       the first one kept for it: the Signal keys are used up by then); alice's second
//       browser, open meanwhile, shows the same;
//   (B) bob's second browser stays open while his first one has lost its connection (a phone in
//       the background) and alice's second browser is closed: alice adds one more and takes
//       another back; bob's open browser shows it at once; his first browser, connected again,
//       and alice's second browser, opened again, both show exactly the same;
//   nothing of it is ever a chat line or unread on any of the four browsers.
// Uses 2 IRC connections; everything started here is stopped at the end.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {login, setUpRecovery, compose, rememberDevice} from './e2e-chat-checks.mjs';
import {reactionRow, reactionButton} from './reaction-checks.mjs';

const {CRYPTIRC_BIN, CRYPTIRC_CORE_BIN, CHROMIUM} = process.env;
const IRC_HOST = process.env.IRC_HOST || '11.22.33.44';
const IRC_PORT = Number(process.env.IRC_PORT || 17020);
const IRC_PORT_B = Number(process.env.IRC_PORT_B || IRC_PORT);
assert(CRYPTIRC_BIN && CRYPTIRC_CORE_BIN, 'Set CRYPTIRC_BIN and CRYPTIRC_CORE_BIN');
const q = JSON.stringify;
const stamp = randomBytes(3).toString('hex');
const password = 'TestOnly-Password-81!', vault = 'TestOnly-Vault-82!';
const root = await fs.mkdtemp(path.join(process.env.LIVE_DATA || os.tmpdir(), 'rx-away-live-'));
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
  send({type: 'auth', token, e2e: 2});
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
    tls_accept_invalid_certs: false, nick, username: nick, realname: 'rx-away live', auto_join: [], sasl_external: false, auto_reconnect: false}});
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

// ── A browser of an account ──
const promptOpen = "document.getElementById('custom-prompt-overlay').classList.contains('open')";
const promptText = "document.getElementById('custom-prompt-msg').textContent";
async function browser(acct, profile) {
  const page = await chromium(profile, acct.inst.base);
  await login(page, acct.nick, password, waitFor, {encryption: null});
  await waitFor(() => page.evaluate('E2E._vaultUp && E2E._krReceived && networks.some(n=>n.connected)'), profile + ' ready', 45000);
  await page.evaluate("document.getElementById('e2e-dm-question')?.remove()");
  await page.evaluate('void e2ePromptDeviceUnlock()');
  if (!acct.code) {
    acct.code = await setUpRecovery(page, waitFor, check);
  } else {
    // The account's second browser: unlocked with the recovery code, remembered.
    await waitFor(() => page.evaluate(`${promptOpen}&&${promptText}.includes('Enter your E2E recovery code')`), profile + ' asks for the code');
    await page.evaluate(`document.getElementById('custom-prompt-input').value=${q(acct.code)};document.getElementById('custom-prompt-ok').click()`);
    await waitFor(() => page.evaluate("E2E._bootPhase==='ready'&&E2E.identityReady"), profile + ' unlocked', 45000);
    check(profile + ' remembers encryption', await rememberDevice(page, waitFor, acct.code));
  }
  return {acct, page, name: profile, id: acct.id};
}
const ready = v => v.page.evaluate(`document.readyState==='complete'&&window._appShown&&_wsReady()&&reactionEnabled(${q(v.id)})&&E2E._bootPhase==='ready'`).catch(() => false);
// Closed (as a phone does with a page in the background) and opened again.
async function close(v) { await v.page.send('Page.navigate', {url: 'about:blank'}); await pause(500); }
async function reopen(v) {
  await v.page.send('Page.navigate', {url: v.acct.inst.base + '/'});
  await waitFor(() => ready(v), v.name + ' opened again', 60000);
}
// The page stays, its connection is gone (and does not come back by itself); then back.
async function disconnect(v) {
  await v.page.evaluate('window.__connect=connectWs;connectWs=()=>{};ws.close();1');
  await waitFor(() => v.page.evaluate('!_wsReady()'), v.name + ' offline');
}
async function reconnect(v) {
  await v.page.evaluate('connectWs=window.__connect;connectWs();1');
  await waitFor(() => ready(v), v.name + ' connected again', 60000);
  await v.page.evaluate('_onResume();1');   // the app comes back to the front: it catches up
}
const chips = (v, target, text) => v.page.evaluate(`(()=>{_sidebarActivate(${q(v.id)},${q(target)});
  const row=${reactionRow(text)};return row?[...row.querySelectorAll('.reaction-count')].map(c=>c.textContent).sort().join(' '):null;})()`);
// Exactly these chips (and this page's own reaction state agrees with them).
async function shows(v, target, text, want, what) {
  const state = () => v.page.evaluate(`(()=>{const m=getBuf(${q(v.id)},${q(target)}).find(m=>m.text===${q(text)});
    const st=m?.reactionRef&&chatReactions.get(reactionKey(${q(v.id)},${q(target)},m.reactionRef,true));
    const saved=m?.id&&storedReaction(${q(v.id)},${q(target)},m.id,true);
    const entries=st?.entries||(saved?reactionEntryMap(saved.entries):new Map());
    return [...entries].map(([e,n])=>e+' '+n.size).sort().join(' ');})()`);
  const ok = await settles(async () => (await chips(v, target, text)) === want && (await state()) === want, 45000);
  if (!ok) console.log(`  ${v.name} ${target}: chips ${q(await chips(v, target, text))}, state ${q(await state())}, want ${q(want)}`);
  return check(`${v.name} shows exactly ${q(want)} (${what})`, ok);
}
const noReactionRows = async v => {
  const rows = await v.page.evaluate(`Object.values(buffers).flat().filter(m=>/^(e2r1p?:|e2e3\\.)/.test(String(m.text))||/^[0-9]+:e2e3\\./.test(String(m.text))).length`);
  return rows === 0;
};
async function react(v, target, text, emoji, removing = false) {
  await v.page.evaluate(`_sidebarActivate(${q(v.id)},${q(target)})`);
  const did = await v.page.evaluate(reactionButton(text, emoji));
  const settled = await settles(async () => {
    const now = await chips(v, target, text);
    return removing ? !now?.includes(emoji) : now?.includes(emoji);
  }, 30000);
  return check(`alice ${removing ? 'takes back' : 'reacts'} ${emoji} in ${target.startsWith('#') ? 'the encrypted channel' : 'the Signal private chat'}`, did && settled);
}

async function run() {
  const inst = await installation('server');
  const long = prefix => (prefix + stamp).padEnd(30, 'x');
  const alice = await account(inst, long('rxa'));
  const bob = await account(inst, long('rxb'));
  const secret = ('#rxe' + stamp).padEnd(32, 'x');
  await join(alice, secret); await join(bob, secret);
  const a1 = await browser(alice, 'alice'), b1 = await browser(bob, 'bob');
  const a2 = await browser(alice, 'alice2'), b2 = await browser(bob, 'bob2');
  const pages = [a1, a2, b1, b2];

  // The shared-key channel (alice makes the key, bob adds it; their second browsers get it
  // from their account) and bob's message in it.
  const share = await a1.page.evaluate(`(async()=>{const cid=${q(alice.id)};
    const {keyWords,keyB64,key}=await generateChannelKey();
    if(!_e2ePskNetworkName(cid)) _e2ePskScopes.set(key,crypto.randomUUID().replace(/-/g,''));
    await storeChannelKey(_e2eScopedPskSlot(${q(secret)},cid),key,keyB64);updateE2EIndicator(${q(secret)});
    const scope=_e2ePskNetworkName(cid)?null:_e2ePskScopes.get(key);
    return keyWords+(scope?' scope:'+scope:'');})()`);
  await compose(b1.page, bob.id, secret, '/encrypt add ' + share);
  for (const v of pages) await waitFor(() => v.page.evaluate(`reactionMode(${q(v.id)},${q(secret)},true)==='psk'`), v.name + ' has the shared key', 45000);
  const chanText = 'encrypted plans ' + stamp;
  await compose(b1.page, bob.id, secret, chanText);
  for (const v of pages) await waitFor(() => v.page.evaluate(`(()=>{_sidebarActivate(${q(v.id)},${q(secret)});
    const r=${reactionRow(chanText)};return !!r&&!!messageReactionFor(r);})()`), v.name + ' shows bob\'s channel message', 45000);

  // The Signal private chat: alice starts it, bob answers; both of each one's browsers have it.
  for (const v of [a1, b1]) await v.page.evaluate('e2eSetDmPolicy({enabled:true,asked:true})');
  await waitFor(async () => await a1.page.evaluate('E2E.dmPolicy.enabled') && await b1.page.evaluate('E2E.dmPolicy.enabled'), 'encryption on for both');
  await pause(1500);
  await compose(a1.page, alice.id, bob.nick, '/encrypt on ' + bob.nick);
  await waitFor(() => a1.page.evaluate(`!!E2E.dmSessions[_e2eDmKey(${q(bob.nick)},${q(alice.id)})] && !E2E._pendingOn?.[_e2eDmKey(${q(bob.nick)},${q(alice.id)})]`),
    'alice has a Signal session with bob', 130000);
  const s1 = 'signal hello ' + stamp, dmText = 'signal answer ' + stamp;
  await compose(a1.page, alice.id, bob.nick, s1);
  await waitFor(() => b1.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).some(m=>m.text===${q(s1)}&&m.encrypted)`), 'bob decrypts alice', 60000);
  await compose(b1.page, bob.id, alice.nick, dmText);
  await waitFor(() => a1.page.evaluate(`(()=>{_sidebarActivate(${q(alice.id)},${q(bob.nick)});const r=${reactionRow(dmText)};
    return !!r&&!!messageReactionFor(r)&&reactionMode(${q(alice.id)},${q(bob.nick)})==='dm';})()`), 'alice can react to bob\'s Signal message', 60000);
  for (const v of [a2, b2]) {
    await waitFor(() => v.page.evaluate(`(()=>{_sidebarActivate(${q(v.id)},${q(v === a2 ? bob.nick : alice.nick)});
      const r=${reactionRow(dmText)};return !!r&&!!messageReactionFor(r);})()`), v.name + ' shows the Signal message', 60000);
  }
  for (const v of [b1, b2]) await v.page.evaluate(`_sidebarActivate(${q(v.id)},${q(secret)})`);

  // ── (A) Every browser of bob's is closed ──
  await close(b1); await close(b2);
  await react(a1, secret, chanText, '❤️');
  await react(a1, secret, chanText, '🔥');
  await react(a1, secret, chanText, '❤️', true);
  await react(a1, bob.nick, dmText, '👍');
  await react(a1, bob.nick, dmText, '😂');
  await react(a1, bob.nick, dmText, '👍', true);
  await shows(a1, secret, chanText, '🔥 1', 'alice, who reacted');
  await shows(a2, secret, chanText, '🔥 1', 'alice\'s second browser, open meanwhile');
  await shows(a2, bob.nick, dmText, '😂 1', 'alice\'s second browser, open meanwhile');
  await reopen(b1);
  await shows(b1, secret, chanText, '🔥 1', 'bob\'s browser back after all of his were closed');
  await shows(b1, alice.nick, dmText, '😂 1', 'bob\'s browser back after all of his were closed');
  check('bob\'s first browser opened them itself (it put what they said in the chats\' shared records)',
    await settles(() => b1.page.frames.filter(f => f.includes('"type":"e2e_store_session"') && f.includes('"partner":"__rx_')).length >= 2, 20000));
  await reopen(b2);
  await shows(b2, secret, chanText, '🔥 1', 'bob\'s second browser back later');
  await shows(b2, alice.nick, dmText, '😂 1', 'bob\'s second browser back later');

  // ── (B) bob's second browser stays open; his first one lost its connection; alice's
  // second browser is closed ──
  await disconnect(b1); await close(a2);
  await react(a1, secret, chanText, '🎉');
  await react(a1, secret, chanText, '🔥', true);
  await react(a1, bob.nick, dmText, '🎉');
  await react(a1, bob.nick, dmText, '😂', true);
  await shows(b2, secret, chanText, '🎉 1', 'bob\'s open browser, at once');
  await shows(b2, alice.nick, dmText, '🎉 1', 'bob\'s open browser, at once');
  await reconnect(b1);
  await shows(b1, secret, chanText, '🎉 1', 'bob\'s browser connected again');
  await shows(b1, alice.nick, dmText, '🎉 1', 'bob\'s browser connected again');
  await reopen(a2);
  await shows(a2, secret, chanText, '🎉 1', 'alice\'s second browser, opened again (her own reactions)');
  await shows(a2, bob.nick, dmText, '🎉 1', 'alice\'s second browser, opened again (her own reactions)');
  await shows(a1, secret, chanText, '🎉 1', 'alice, who reacted');
  await shows(a1, bob.nick, dmText, '🎉 1', 'alice, who reacted');

  // Every browser's own reactions reached the chats' shared records (nothing waits to be
  // written for the account's other browsers), and each chat has its record on the server.
  for (const v of [a1, b1, b2]) check(`${v.name}: nothing it confirmed waits to be written for the other browsers`,
    await settles(() => v.page.evaluate(`(()=>{const c=loadReactionHistory(true);return !!c&&c.user===currentUser&&
      !(c.records.get(JSON.stringify(['sealed-share']))||[]).length;})()`), 30000));
  for (const [v, chat] of [[b1, secret], [b1, alice.nick], [a1, secret]]) check(`${v.name}: the chat's shared record is on the server (${chat.startsWith('#') ? 'channel' : 'private chat'})`,
    await settles(() => v.page.evaluate(`(async()=>{const rec=await sealedRecordLoad(${q(v.id)},${q(chat)},true);return !!rec&&Object.keys(rec.e||{}).length>0;})()`), 30000));
  for (const v of pages) check(`${v.name}: no reaction or kept row ever became a chat line`, await noReactionRows(v));
  check('bob has no unread from any of it', await b1.page.evaluate(`(unread.get(bk(${q(bob.id)},${q(secret)}))||0)===0`) &&
    await b2.page.evaluate(`(unread.get(bk(${q(bob.id)},${q(secret)}))||0)===0`));
  check('no page errors', pages.every(v => !v.page.errors.length) || (console.log(pages.map(v => [v.name, v.page.errors])), false));
}

try {
  await run();
} catch (error) {
  failures++;
  console.log('NOT OK ' + error.message);
  for (const c of children) if (!c.spawnfile.includes('chrom') && c.logs && /panic|error/i.test(c.logs)) console.log('--- process log ---\n' + c.logs.slice(-3000));
} finally {
  for (const s of tcp) { try { s.destroy(); } catch (_) {} }
  for (const s of sockets) try { s.close(); } catch (_) {}
  for (const c of children) try { process.kill(-c.pid, 'SIGTERM'); } catch (_) {}
  await pause(1500);
  for (const c of children) try { process.kill(-c.pid, 'SIGKILL'); } catch (_) {}
  if (!process.env.KEEP_LIVE_DATA) await fs.rm(root, {recursive: true, force: true}).catch(() => {});
}
console.log(failures ? `${failures} check(s) failed` : 'All live checks passed.');
process.exit(failures ? 1 : 0);
