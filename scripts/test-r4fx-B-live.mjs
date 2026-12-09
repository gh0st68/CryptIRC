// R4FX-B live: one CryptIRC account on two IRC networks at once. A long message is paced out
// on the slow one (byte-based flood model, e.g. Bahamut/DALnet) while quick lines are typed
// on the other (e.g. Ergo): the quick lines go at once (the send queue holds per connection,
// not globally), a line typed after the long message on the slow network waits for it,
// shows "⏳ queued" meanwhile, and arrives after it, in order.
// Plain channel lines (no encryption needed), read by two ordinary IRC clients.
// Run inside the network namespace that reaches the test IRC servers:
//   CRYPTIRC_BIN=…/release/cryptirc CRYPTIRC_CORE_BIN=…/release/irc_core IRC_HOST=11.22.33.44 \
//   SLOW_PORT=17080 FAST_PORT=17040 [CHROMIUM=/usr/bin/chromium] [LIVE_DATA=dir] \
//   testnet-ns-all.sh <workdir> node scripts/test-r4fx-B-live.mjs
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
const SLOW = Number(process.env.SLOW_PORT || 17080), FAST = Number(process.env.FAST_PORT || 17040);
assert(CRYPTIRC_BIN && CRYPTIRC_CORE_BIN, 'Set CRYPTIRC_BIN and CRYPTIRC_CORE_BIN');
const q = JSON.stringify;
const stamp = randomBytes(3).toString('hex');
const password = 'TestOnly-Password-91!', vault = 'TestOnly-Vault-92!';
const root = await fs.mkdtemp(path.join(process.env.LIVE_DATA || os.tmpdir(), 'r4fxb-'));
const children = [], sockets = [], tcp = [];
const pause = ms => new Promise(r => setTimeout(r, ms));
let failures = 0;
const check = (message, value) => { if (value) console.log('ok ' + message); else { failures++; console.log('NOT OK ' + message); } return !!value; };
async function waitFor(fn, name, timeout = 30000) {
  const stop = Date.now() + timeout;
  while (Date.now() < stop) { const r = await fn(); if (r) return r; await pause(150); }
  throw new Error('Timed out: ' + name);
}
function start(file, args, env) {
  const child = spawn(file, args, {env, stdio: ['ignore', 'ignore', 'pipe'], detached: true});
  child.logs = ''; child.stderr.on('data', c => { child.logs = (child.logs + c).slice(-20000); });
  children.push(child); return child;
}
const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer(); s.once('error', reject);
  s.listen(0, '127.0.0.1', () => { const {port} = s.address(); s.close(e => e ? reject(e) : resolve(port)); });
});
async function request(base, route, body, token) {
  const res = await fetch(base + route, {method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined,
    headers: {...(body ? {'Content-Type': 'application/json'} : {}), ...(token ? {Authorization: 'Bearer ' + token} : {})}});
  return {status: res.status, data: await res.json().catch(() => null)};
}
async function observer(base, token) {
  const socket = new WebSocket(base.replace('http', 'ws') + '/ws'); sockets.push(socket);
  const events = []; socket.onmessage = e => events.push(JSON.parse(e.data));
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  const send = m => socket.send(JSON.stringify(m));
  send({type: 'auth', token, e2e: 2});
  const wait = (pred, name, timeout) => waitFor(() => events.find(pred), name, timeout);
  await wait(e => e.type === 'auth_ok', 'websocket auth');
  return {events, send, wait};
}
async function rawClient(port, nick, channel) {
  const socket = net.createConnection(port, IRC_HOST); tcp.push(socket);
  const lines = []; const send = line => socket.write(line + '\r\n');
  let input = ''; socket.setEncoding('utf8');
  socket.on('data', chunk => {
    input += chunk; const got = input.split('\r\n'); input = got.pop();
    for (const line of got) { lines.push({t: Date.now(), line}); if (line.startsWith('PING ')) send('PONG ' + line.slice(5)); }
  });
  await new Promise((resolve, reject) => { socket.once('connect', resolve); socket.once('error', reject); });
  send('NICK ' + nick); send(`USER ${nick} 0 * :plain IRC client`);
  await waitFor(() => lines.some(l => l.line.includes(` 001 ${nick} `)), nick + ' registered', 45000);
  send('JOIN ' + channel);
  await waitFor(() => lines.some(l => / 366 /.test(l.line)), nick + ' joined', 20000);
  return {nick, lines, got: re => lines.filter(l => / PRIVMSG /.test(l.line) && re.test(l.line))};
}
async function chromium(base) {
  const dir = path.join(root, 'chrome');
  const chrome = start(CHROMIUM || '/usr/bin/chromium', ['--headless=new', '--no-sandbox', '--disable-gpu',
    '--remote-debugging-port=0', '--user-data-dir=' + dir, '--no-first-run', 'about:blank'], process.env);
  const cdpPort = await waitFor(async () => Number((await fs.readFile(path.join(dir, 'DevToolsActivePort'), 'utf8').catch(() => '')).split('\n')[0]), 'Chromium DevTools');
  const targets = await (await fetch(`http://127.0.0.1:${cdpPort}/json`)).json();
  const socket = new WebSocket(targets.find(x => x.type === 'page').webSocketDebuggerUrl); sockets.push(socket);
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
  let id = 0; const pending = new Map(), errors = [];
  socket.onmessage = e => {
    const m = JSON.parse(e.data);
    if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
    if (!pending.has(m.id)) return;
    const {resolve, reject} = pending.get(m.id); pending.delete(m.id);
    if (m.error) reject(new Error(m.error.message)); else resolve(m.result);
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => { const n = ++id; pending.set(n, {resolve, reject}); socket.send(JSON.stringify({id: n, method, params})); });
  const evaluate = async expression => {
    const r = await send('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true, userGesture: true});
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  await send('Runtime.enable'); await send('Page.enable');
  await send('Page.navigate', {url: base + '/'});
  await waitFor(() => evaluate("document.readyState==='complete' && typeof doLogin==='function'"), 'login page');
  return {send, evaluate, errors};
}
try {
  const data = path.join(root, 'web'); await fs.mkdir(data, {recursive: true});
  await fs.writeFile(path.join(data, 'admin_settings.json'), JSON.stringify({registration_open: true, captcha_enabled: false}));
  const port = await freePort(); const base = `http://localhost:${port}/cryptirc`;
  const env = {...process.env, CRYPTIRC_DATA: data, CRYPTIRC_BASE_PATH: '/cryptirc', CRYPTIRC_BASE_URL: base, CRYPTIRC_PORT: String(port), CRYPTIRC_HSTS: 'off', RUST_LOG: 'warn'};
  start(CRYPTIRC_CORE_BIN, [], env);
  await waitFor(() => fs.stat(path.join(data, 'irc-core.sock')).catch(() => null), 'irc core');
  start(CRYPTIRC_BIN, [], env);
  await waitFor(() => fetch(base + '/auth/status').then(r => r.ok).catch(() => false), 'web');
  const nick = 'fxb' + stamp, channel = '#r4fxb' + stamp;
  assert.equal((await request(base, '/auth/register', {username: nick, password})).status, 200);
  const {data: auth} = await request(base, '/auth/login', {username: nick, password});
  const obs = await observer(base, auth.token);
  obs.send({type: 'unlock_vault', passphrase: vault});
  await obs.wait(e => e.type === 'vault_unlocked', 'vault');
  const ids = {};
  for (const [name, p] of [['slow', SLOW], ['fast', FAST]]) {
    const label = 'R4FX-B ' + name;
    obs.send({type: 'add_network', network: {id: crypto.randomUUID(), label, server: IRC_HOST, port: p, tls: false,
      tls_accept_invalid_certs: false, nick, username: nick, realname: 'r4fx-B live', auto_join: [channel], sasl_external: false, auto_reconnect: false}});
    const state = await obs.wait(e => e.type === 'state' && e.networks.some(n => n.config.label === label), name + ' network');
    ids[name] = state.networks.find(n => n.config.label === label).config.id;
  }
  const slowPeer = await rawClient(SLOW, 'sp' + stamp, channel), fastPeer = await rawClient(FAST, 'fp' + stamp, channel);
  for (const name of ['slow', 'fast']) {
    obs.send({type: 'connect', id: ids[name]});
    await obs.wait(e => e.type === 'connected' && e.conn_id === ids[name], name + ' registered', 60000);
  }
  const page = await chromium(base);
  await login(page, nick, password, waitFor, {encryption: null});
  await waitFor(() => page.evaluate(`networks.filter(n=>n.connected).length===2&&networks.every(n=>(n.channels||[]).some(c=>c.name.toLowerCase()===${q(channel)}))`), 'both networks joined', 60000);
  await pause(3000);   // the registration burst (WHO, JOIN) settles in the pacer
  // Twelve 330-byte plain lines (as long as one IRC line takes): about a minute on Bahamut's
  // byte-based flood model.
  const longs = Array.from({length: 12}, (_, i) => `long-${String(i).padStart(3, '0')} ` + 'x'.repeat(320));
  const t0 = Date.now();
  for (const long of longs) await page.evaluate(`void _sendChat(${q(ids.slow)},${q(channel)},${q(long)})`);
  await pause(1500);
  await page.evaluate(`void _sendChat(${q(ids.slow)},${q(channel)},'after-the-long-one')`);
  await pause(500);
  for (let i = 1; i <= 3; i++) { await page.evaluate(`void _sendChat(${q(ids.fast)},${q(channel)},'quick-${i}')`); await pause(300); }
  // The held line on the slow network says so.
  await pause(1500);
  const heldRow = await page.evaluate(`(()=>{const m=getBuf(${q(ids.slow)},${q(channel)}).find(m=>m.text==='after-the-long-one');return m?{s:m.sendState||null,lane:!!m.waitLane}:null;})()`);
  check('the line typed after the long message on the slow network shows ⏳ queued while it waits', heldRow?.s === 'pending' && heldRow.lane);
  await waitFor(() => fastPeer.got(/quick-3/).length, 'quick lines on the fast network', 90000);
  const quickAt = fastPeer.got(/quick-3/)[0].t - t0;
  await waitFor(() => slowPeer.got(/after-the-long-one/).length, 'the line after the long message', 240000);
  const slowLines = slowPeer.got(/long-\d\d\d|after-the-long-one/);
  const longDoneAt = slowPeer.got(/long-011/)[0]?.t - t0, afterAt = slowPeer.got(/after-the-long-one/)[0].t - t0;
  console.log(`long messages: ${slowPeer.got(/long-\d\d\d/).length} IRC lines, last at ${(longDoneAt / 1000).toFixed(1)} s; ` +
    `line after it at ${(afterAt / 1000).toFixed(1)} s; quick lines on the other network done at ${(quickAt / 1000).toFixed(1)} s`);
  check('the quick lines on the other network went out at once (not held behind the long message)', quickAt < 8000 && quickAt < longDoneAt - 5000);
  check('the long message was really paced (it took longer than the quick lines)', longDoneAt > 10000);
  check('the line after the long message arrived after all of it, in order', afterAt >= longDoneAt &&
    slowLines[slowLines.length - 1].line.includes('after-the-long-one'));
  check('the fast network got the quick lines in order', ['quick-1', 'quick-2', 'quick-3'].every((w, i) => fastPeer.got(/quick-\d/)[i]?.line.includes(w)));
  const after = await page.evaluate(`getBuf(${q(ids.slow)},${q(channel)}).find(m=>m.text==='after-the-long-one')?.sendState||null`);
  check('once sent, the held line looks sent', after === null);
  check('no disconnect / flood warning', !obs.events.some(e => e.type === 'disconnected' || e.type === 'reconnecting'));
  check('no page errors', page.errors.length === 0) || console.log(page.errors.slice(0, 5));
  if (failures) console.log('slow buffer:', JSON.stringify(await page.evaluate(`getBuf(${q(ids.slow)},${q(channel)}).slice(-12).map(m=>[m.kind,m.sendState||'',String(m.text).slice(0,90)])`)),
    '\nslow peer:', slowPeer.lines.slice(-8).map(l => l.line.slice(0, 120)).join('\n'));
} catch (error) {
  failures++; console.log('NOT OK ' + (error.stack || error));
} finally {
  for (const s of sockets) try { s.close(); } catch (_) {}
  for (const s of tcp) try { s.destroy(); } catch (_) {}
  for (const c of children) try { process.kill(-c.pid, 'SIGTERM'); } catch (_) {}
  await pause(500);
  await fs.rm(root, {recursive: true, force: true}).catch(() => {});
  console.log(failures ? `${failures} check(s) failed` : 'all checks passed');
  process.exit(failures ? 1 : 0);
}
