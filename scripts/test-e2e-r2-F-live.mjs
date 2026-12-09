// Round 2, fixer F: live check of Signal key exchange over CTCP on an IRC network WITHOUT
// the cryptirc-e2e module. Two separate CryptIRC installations (web + irc_core each, own
// data folders) and two raw IRC clients on one stock UnrealIRCd, plus headless Chromium.
//
// Run it inside the network namespace that reaches the test IRC server:
//   CRYPTIRC_BIN=…/release/cryptirc CRYPTIRC_CORE_BIN=…/release/irc_core \
//   IRC_HOST=11.22.33.44 IRC_PORT=17020 [CHROMIUM=/usr/bin/chromium] [LIVE_DATA=dir] \
//   testnet-ns.sh <workdir> node scripts/test-e2e-r2-F-live.mjs
//
// Proves: (1) account setting on + no explicit enable: no CTCP is sent at all (the plain
// client receives only the plain message) and one hint line shows; (2) explicit enable on
// both sides: an encrypted chat both ways with a post-quantum session; (3) a contact with
// encryption off gets one prompt, accepts, and the chat becomes encrypted; (4) a plain IRC
// client that answers the CTCP with ERRMSG and (5) one that never answers: the sender's
// message is not sent in clear, a clear line is shown; (6) no CTCP line ever appears in any
// chat, status window or log. Everything started here is stopped at the end.
// R2FX-A: (7) a contact who turned the chat off earlier accepts the prompt: their chat is
// turned on again (like /encrypt on), so replies are encrypted both ways, never in clear.
// IRC_PORT_B (optional): the second installation's accounts use another server of a linked
// network (for example InspIRCd 17050 / 17051), so the CTCPs cross a server link.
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
const root = await fs.mkdtemp(path.join(process.env.LIVE_DATA || os.tmpdir(), 'r2f-live-'));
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
    CRYPTIRC_PORT: String(port), CRYPTIRC_HSTS: 'off', RUST_LOG: 'warn'};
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
async function device(acct, profile, {setup}) {
  const page = await chromium(profile, acct.inst.base);
  await login(page, acct.nick, password, waitFor, {encryption: null});
  await waitFor(() => page.evaluate('E2E._vaultUp && E2E._krReceived && networks.some(n=>n.connected)'), acct.nick + ' browser ready', 45000);
  await page.evaluate("document.getElementById('e2e-dm-question')?.remove()");
  if (setup) {
    await page.evaluate('void e2ePromptDeviceUnlock()');
    acct.code = await setUpRecovery(page, waitFor, check);
  }
  acct.page = page;
  return page;
}
const buf = (acct, target) => acct.page.evaluate(`getBuf(${q(acct.id)},${q(target)}).map(m=>({text:String(m.text),encrypted:!!m.encrypted,from:m.from,action:m.e2eSetupAction||null}))`);
const hasLine = async (acct, target, re) => (await buf(acct, target)).some(m => re.test(m.text));

// ── Raw IRC clients (not CryptIRC) ──
async function rawClient(nick, {errmsg}) {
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
      const m = /^:([^! ]+)![^ ]+ PRIVMSG [^ ]+ :\u0001([A-Za-z]+)(.*?)\u0001?$/.exec(line);
      // Like many IRC clients: an unknown CTCP gets an ERRMSG answer.
      if (m && errmsg && m[2] !== 'ACTION') send(`NOTICE ${m[1]} :\u0001ERRMSG ${m[2]}${m[3]} :Unknown CTCP query\u0001`);
    }
  });
  await new Promise((resolve, reject) => { socket.once('connect', resolve); socket.once('error', reject); });
  send('NICK ' + nick);
  send(`USER ${nick} 0 * :plain IRC client`);
  await waitFor(() => lines.some(l => l.includes(` 001 ${nick} `)), nick + ' registered');
  return {nick, lines, send};
}
const ctcpTo = client => client.lines.filter(l => / PRIVMSG [^ ]+ :\u0001CRYPTIRC /i.test(l));
const plainTo = (client, text) => client.lines.some(l => l.includes(' PRIVMSG ') && l.endsWith(' :' + text));

async function logs(acct, target) {
  const at = acct.obs.events.length;
  acct.obs.send({type: 'get_logs', conn_id: acct.id, target, limit: 500});
  const ev = await acct.obs.wait(e => acct.obs.events.indexOf(e) >= at && e.type === 'log_lines' && e.target === target, 'logs ' + target, 15000).catch(() => null);
  return ev ? ev.lines : null;
}
const ctcpText = t => /\u0001|CRYPTIRC [0-9]|ERRMSG/.test(String(t));
// R4: the FIRST message of a new Signal session carries the PQXDH offer: to a contact not yet
// known to read f1 that is the legacy form every version reads, about 7 full IRC lines, and
// typed lines are now paced by the server's flood model (UnrealIRCd unknown-users: 1 + bytes / 90
// seconds a line; Bahamut more). So the offer and the message take some 35 s on UnrealIRCd and
// longer on Bahamut, against about 8 s on a line-counting server (Ergo). Wait for that.
const FIRST_MESSAGE_WAIT = 120000;

const accounts = [];
async function dump() {
  for (const acct of accounts) {
    if (!acct.page) continue;
    const info = await acct.page.evaluate(`({block:E2E.lastBlockReason||null,draft:document.getElementById('msg-input').value,
      rows:Object.entries(buffers).map(([k,v])=>[k,v.slice(-12).map(m=>(m.encrypted?'[enc] ':'')+String(m.text).slice(0,160))])})`).catch(e => String(e));
    console.log('--- ' + acct.nick + ' ' + JSON.stringify(info, null, 1));
  }
}

async function run() {
  const A = await installation('server-a'), B = await installation('server-b');
  const alice = await account(A, 'ra' + stamp, true);    // encryption on (accepts)
  const bob = await account(B, 'rb' + stamp, false, IRC_PORT_B);     // off, but encrypts the chat on purpose
  const carol = await account(B, 'rc' + stamp, false, IRC_PORT_B);   // off: gets the prompt
  const dave = await account(B, 'rd' + stamp, false, IRC_PORT_B);    // off, and turned this chat off earlier
  accounts.push(alice, bob, carol, dave);
  const errClient = await rawClient('re' + stamp, {errmsg: true});
  const silent = await rawClient('rs' + stamp, {errmsg: false});
  check(`two CryptIRC installations with their own data folders (IRC ports ${IRC_PORT} and ${IRC_PORT_B}, no module)`,
    A.base !== B.base && A.data !== B.data);
  await device(alice, 'alice', {setup: true});
  await device(bob, 'bob', {setup: true});
  await device(carol, 'carol', {setup: false});
  await device(dave, 'dave', {setup: true});

  // (1) Account setting on, nothing encrypted on purpose: no CTCP at all.
  const hello = 'hello plain ' + stamp;
  await compose(alice.page, alice.id, silent.nick, hello);
  await waitFor(() => plainTo(silent, hello), 'the plain message reaches the ordinary client', 20000);
  await pause(1500);
  check('account setting on, no explicit enable: no CTCP is sent, the message goes out normally', ctcpTo(silent).length === 0 && plainTo(silent, hello));
  if (!check('one quiet line says CryptIRC does not look by itself',
    (await buf(alice, silent.nick)).filter(m => /doesn't look for other CryptIRC users by itself/.test(m.text)).length === 1)) {
    console.log('DEBUG', JSON.stringify(await alice.page.evaluate(`({optedIn:e2eDmOptedIn(),policy:E2E.dmPolicy,may:e2eMayAutoEncrypt(${q(silent.nick)},${q(alice.id)})})`)),
      alice.page.frames.filter(f => /e2e_fetch_bundle|e2e_bundle/.test(f)), alice.obs.events.filter(e => /e2e_bundle/.test(e.type)));
  }
  const plainToBob = 'plain to a CryptIRC user ' + stamp;
  await compose(alice.page, alice.id, bob.nick, plainToBob);
  await waitFor(() => hasLine(bob, alice.nick, new RegExp('^' + plainToBob + '$')), 'bob receives the ordinary message');
  check('a CryptIRC user elsewhere is not probed either (ordinary message, not encrypted)',
    !(await buf(bob, alice.nick)).find(m => m.text === plainToBob).encrypted);

  // (2) Explicit enable on both sides: bob turns encryption on for the chat (alice accepts),
  // then alice turns it on too; encrypted both ways, post-quantum.
  await compose(bob.page, bob.id, alice.nick, '/encrypt on ' + alice.nick);
  const bobKey = `_e2eDmKey(${q(alice.nick)},${q(bob.id)})`;
  await waitFor(() => bob.page.evaluate(`!!E2E.dmSessions[${bobKey}] && !E2E._pendingOn?.[${bobKey}]`), 'bob gets alice\'s keys over CTCP', 130000);
  check('the key exchange over CTCP gave a post-quantum (PQXDH) session', await bob.page.evaluate(`E2E.dmSessions[${bobKey}].pqxdh===1`));
  const m1 = 'secret from bob ' + stamp, m2 = 'secret from alice ' + stamp;
  await compose(bob.page, bob.id, alice.nick, m1);
  await waitFor(() => alice.page.evaluate(`getBuf(${q(alice.id)},${q(bob.nick)}).some(m=>m.text===${q(m1)}&&m.encrypted)`), 'alice decrypts bob\'s message', FIRST_MESSAGE_WAIT);
  await compose(alice.page, alice.id, bob.nick, '/encrypt on ' + bob.nick);
  await waitFor(() => hasLine(alice, bob.nick, /Session with .* already active/), 'alice\'s /encrypt on finds the session');
  await compose(alice.page, alice.id, bob.nick, m2);
  await waitFor(() => bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).some(m=>m.text===${q(m2)}&&m.encrypted)`), 'bob decrypts alice\'s reply', 30000);
  const wire = alice.obs.events.concat(bob.obs.events).filter(e => e.type === 'irc_message' && (e.text === m1 || e.text === m2));
  check('explicit enable on both sides: encrypted both ways, nothing in clear over IRC', wire.length === 0);

  // (3) A contact who keeps encryption off: asked once, accepts, the chat becomes encrypted.
  await compose(alice.page, alice.id, carol.nick, '/encrypt on ' + carol.nick);
  await waitFor(() => hasLine(alice, carol.nick, /uses CryptIRC but hasn't turned on encryption\. They've been asked\./), 'alice is told carol was asked', 60000);
  const heldForCarol = 'held for carol ' + stamp;
  await compose(alice.page, alice.id, carol.nick, heldForCarol);
  await waitFor(() => alice.page.evaluate(`document.getElementById('msg-input').value===${q(heldForCarol)} && /They've been asked/.test(E2E.lastBlockReason||'')`), 'the message is held, the draft kept', 60000);
  await waitFor(() => carol.page.evaluate(`getBuf(${q(carol.id)},${q(alice.nick)}).some(m=>m.e2eSetupAction==='encrypt-request')`), 'carol sees the prompt', 30000);
  check('carol gets exactly one prompt', (await buf(carol, alice.nick)).filter(m => m.text === `🔐 ${alice.nick} wants to encrypt this chat.`).length === 1);
  check('nothing reached carol in clear', !(await buf(carol, alice.nick)).some(m => m.text === heldForCarol));
  await carol.page.evaluate(`setActive(${q(carol.id)},${q(alice.nick)})`);
  await waitFor(() => carol.page.evaluate("[...document.querySelectorAll('#chat-area [data-e2e-encrypt-request]')].find(b=>b.textContent==='Turn on'&&!b.disabled)"), 'Turn on button');
  await carol.page.evaluate("[...document.querySelectorAll('#chat-area [data-e2e-encrypt-request]')].find(b=>b.textContent==='Turn on').click()");
  carol.code = await setUpRecovery(carol.page, waitFor, check);   // Turn on sets encryption up on this device
  const aliceCarol = `_e2eDmKey(${q(carol.nick)},${q(alice.id)})`;
  await waitFor(() => alice.page.evaluate(`!!E2E.dmSessions[${aliceCarol}]`), 'alice\'s CryptIRC sets the chat up once carol turned it on', 150000);
  check('the requester sees the chat become encrypted (PQ)', await alice.page.evaluate(`E2E.dmSessions[${aliceCarol}].pqxdh===1`) &&
    await hasLine(alice, carol.nick, /turned on encryption for this chat/));
  const m3 = 'secret for carol ' + stamp;
  await compose(alice.page, alice.id, carol.nick, m3);
  await waitFor(() => carol.page.evaluate(`getBuf(${q(carol.id)},${q(alice.nick)}).some(m=>m.text===${q(m3)}&&m.encrypted)`), 'carol decrypts alice\'s message', FIRST_MESSAGE_WAIT);
  check('contact with encryption off: prompt, accept, encrypted', true);

  // (4) A plain IRC client that answers the CTCP with ERRMSG.
  await compose(alice.page, alice.id, errClient.nick, '/encrypt on ' + errClient.nick);
  await waitFor(() => hasLine(alice, errClient.nick, new RegExp(`^🔐 ${errClient.nick} doesn't seem to use CryptIRC, so this chat can't be encrypted\\.`)), 'alice is told (ERRMSG)', 30000);
  const notForErr = 'must stay private A ' + stamp;
  await compose(alice.page, alice.id, errClient.nick, notForErr);
  await waitFor(() => alice.page.evaluate(`document.getElementById('msg-input').value===${q(notForErr)} && /doesn't seem to use CryptIRC/.test(E2E.lastBlockReason||'')`), 'held with a clear line', 30000);
  await pause(2000);
  check('ERRMSG client: the message is not sent in clear behind the sender\'s back', !plainTo(errClient, notForErr) && ctcpTo(errClient).length >= 1);

  // (5) A plain IRC client that never answers.
  await compose(alice.page, alice.id, silent.nick, '/encrypt on ' + silent.nick);
  await waitFor(() => hasLine(alice, silent.nick, /didn't answer the encryption request: they may not use CryptIRC, or their CryptIRC is busy/), 'alice is told (no answer)', 60000);
  const notForSilent = 'must stay private B ' + stamp;
  await compose(alice.page, alice.id, silent.nick, notForSilent);
  await waitFor(() => alice.page.evaluate(`document.getElementById('msg-input').value===${q(notForSilent)} && /didn't answer the encryption request/.test(E2E.lastBlockReason||'')`), 'held (silent)', 30000);
  await pause(2000);
  check('silent client: the message is not sent in clear behind the sender\'s back', !plainTo(silent, notForSilent) && ctcpTo(silent).length === 1);

  // (7) H-1: dave turned this chat off earlier (an "off" in his encrypted settings). He gets
  // the prompt, accepts, and the chat is on again: encrypted both ways, nothing in clear.
  const daveKey = `_e2eDmKey(${q(alice.nick)},${q(dave.id)})`;
  await dave.page.evaluate(`(async()=>{_e2eStateSetDm(${daveKey},false,true); await e2eSaveState();})()`);
  check('dave\'s chat with alice is off', await dave.page.evaluate(`E2E.state.dm[${daveKey}]?.on===0`));
  await compose(alice.page, alice.id, dave.nick, '/encrypt on ' + dave.nick);
  await waitFor(() => hasLine(alice, dave.nick, /They've been asked\./), 'alice is told dave was asked', 60000);
  await waitFor(() => dave.page.evaluate(`getBuf(${q(dave.id)},${q(alice.nick)}).some(m=>m.e2eSetupAction==='encrypt-request')`), 'dave sees the prompt', 30000);
  await dave.page.evaluate(`setActive(${q(dave.id)},${q(alice.nick)})`);
  await waitFor(() => dave.page.evaluate("[...document.querySelectorAll('#chat-area [data-e2e-encrypt-request]')].find(b=>b.textContent==='Turn on'&&!b.disabled)"), 'dave\'s Turn on button');
  await dave.page.evaluate("[...document.querySelectorAll('#chat-area [data-e2e-encrypt-request]')].find(b=>b.textContent==='Turn on').click()");
  await waitFor(() => hasLine(dave, alice.nick, /Encryption is on for this chat\. .* CryptIRC is setting it up\./), 'dave is told it is on and alice was told', 30000);
  check('Turn on turned dave\'s chat on again (H-1)', await dave.page.evaluate(`E2E.state.dm[${daveKey}].on===1 && E2E.state.dm[${daveKey}].x===1`));
  const aliceDave = `_e2eDmKey(${q(dave.nick)},${q(alice.id)})`;
  await waitFor(() => alice.page.evaluate(`!!E2E.dmSessions[${aliceDave}]`), 'alice sets the chat with dave up', 150000);
  const m4 = 'secret for dave ' + stamp, m5 = 'reply from dave ' + stamp;
  await compose(alice.page, alice.id, dave.nick, m4);
  await waitFor(() => dave.page.evaluate(`getBuf(${q(dave.id)},${q(alice.nick)}).some(m=>m.text===${q(m4)}&&m.encrypted)`), 'dave decrypts alice\'s message', FIRST_MESSAGE_WAIT);
  await compose(dave.page, dave.id, alice.nick, m5);
  await waitFor(() => alice.page.evaluate(`getBuf(${q(alice.id)},${q(dave.nick)}).some(m=>m.text===${q(m5)}&&m.encrypted)`), 'alice decrypts dave\'s reply', 30000);
  check('a chat turned off earlier: accepted, then encrypted both ways and nothing in clear (H-1)',
    !alice.obs.events.concat(dave.obs.events).some(e => e.type === 'irc_message' && (e.text === m4 || e.text === m5)) &&
    !(await hasLine(dave, alice.nick, /Signal is off for this chat/)));

  // (6) No CTCP line anywhere: chats, status windows, logs.
  for (const acct of [alice, bob, carol, dave]) {
    const all = await acct.page.evaluate("Object.values(buffers).flat().map(m=>String(m.text))");
    check(acct.nick + ': no CTCP line in any chat or status window', !all.some(ctcpText));
    const targets = [alice, bob, carol, dave, errClient, silent].map(x => x.nick).filter(n => n !== acct.nick);
    let clean = true, read = 0;
    for (const t of [...targets, 'status']) {
      const lines = await logs(acct, t);
      if (lines?.length) read++;
      if (lines && lines.some(l => ctcpText(l.text))) clean = false;
    }
    check(acct.nick + ': no CTCP line in the logs (' + read + ' logs read)', clean && read >= 2);
    // (A CTCP VERSION from the IRC server itself, as UnrealIRCd's version ban check sends on
    // connect, is an ordinary CTCP request; only a CryptIRC one must never reach the browser.)
    check(acct.nick + ': no CryptIRC CTCP request event reached the browser', !acct.obs.events.some(e => e.type === 'ctcp_request' && !/^(VERSION)$/i.test(e.command || '')));
    check(acct.nick + ': no page errors', acct.page.errors.length === 0 || (console.log(acct.page.errors), false));
  }
  check('no ERRMSG or other answer from CryptIRC to the CTCPs', !errClient.lines.concat(silent.lines).some(l => / NOTICE [^ ]+ :\u0001ERRMSG/.test(l)));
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
