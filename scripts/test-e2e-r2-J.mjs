// R2-J: SETNAME and AWAY text toward encrypted chats (DSE-7-1 leftovers). No servers and no
// browser: static/e2e.js runs in a node vm, and the real /away, /setname and /back arms of
// static/app.js (with their helpers) are cut out of the file and run against it.
// Usage: node scripts/test-e2e-r2-J.mjs [path/to/e2e.js] [path/to/app.js]
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const app = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const NET2 = '0f7e3c1a-1111-4222-8333-944455556667';

// A brace-matched slice of app.js starting at `head` (a case arm or a function).
function cut(head) {
  const at = app.indexOf(head);
  assert.ok(at >= 0, `${head} is in app.js`);
  const open = app.indexOf('{', at + head.length - 1);
  let depth = 0;
  for (let p = open; p < app.length; p++) {
    if (app[p] === '{') depth++;
    else if (app[p] === '}' && --depth === 0) return { head: app.slice(at, open), body: app.slice(open + 1, p), whole: app.slice(at, p + 1) };
  }
  throw new Error(`could not brace-match ${head}`);
}
const arm = name => {
  assert.equal((app.match(new RegExp(`case\\s*'${name}'\\s*:`, 'g')) || []).length, 1, `exactly one case '${name}'`);
  return cut(`case '${name}': {`).body;
};
const helpers = ['function _clearTextProtected(', 'function _joinedChannelNames(',
  'async function _clearTextConfirm(', 'async function _awayDmConfirm(', 'async function _awayConfirm('].map(h => cut(h).whole).join('\n');

function page({ dm = {}, peers = null, sharedKey = null } = {}) {
  const store = new Map();
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  const sent = [], notices = [], asked = [];
  let answer = true;
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: webcrypto,
    currentUser: 'alice', setTimeout, clearTimeout,
    document: { querySelectorAll: () => [], getElementById: () => null },
    active: { conn_id: NET, target: '#lobby' },
    networks: [{ config: { id: NET }, channels: [{ name: '#lobby' }, { name: '#ops' }] },
               { config: { id: NET2 }, channels: [] }],
    _isServiceNick: () => false, _dmTarget: n => n, getNick: () => 'alice',
    wsend: m => { sent.push(JSON.parse(JSON.stringify(m))); return true; },
    sysMsg: (...a) => notices.push(a.join(' | ')),
    customConfirm: async (...a) => { asked.push(a); return answer; },
  });
  context.window = context;
  vm.runInContext(engine, context);
  vm.runInContext(helpers, context);
  context.__state = { v:1, seq:1, idfp:'', trust:{}, dm, ch:{} };
  vm.runInContext('E2E.keyReady = true; E2E.state = __state; E2E._bootPhase = "ready";', context);
  if (peers) { context.__peers = peers; vm.runInContext('E2E._serverHints = { peers: __peers, channels: [], disabledPsk: [] };', context); }
  // A shared-key channel: the DSE-7-1 check (e2eChannelProtected) is covered by test-e2e-dse-B.
  if (sharedKey) context.e2eChannelProtected = name => name.toLowerCase() === sharedKey;
  const run = async (name, args, conn_id = NET) => {
    Object.assign(context, { __args: args, __conn: conn_id });
    await vm.runInContext(`(async () => { const args = __args, conn_id = __conn, target = '#lobby'; do {${arm(name)}} while (false); })()`, context);
  };
  return { context, sent, notices, asked, run, answer: a => { answer = a; },
    partners: cid => vm.runInContext(`e2eDmPartnersEncrypted(${JSON.stringify(cid)})`, context) };
}

test('e2eDmPartnersEncrypted: only encrypted private chats of this connection count', () => {
  assert.equal(page().partners(NET), false, 'no E2E state at all');
  assert.equal(page({ dm: { bob: { on: 0 } } }).partners(NET), false, 'a chat with encryption off');
  assert.equal(page({ dm: { '#ops': { on: 1 } } }).partners(NET), false, 'a channel is not a private chat');
  assert.equal(page({ dm: { carol: { on: 1 } } }).partners(NET), true, 'encryption on (not on any one network)');
  assert.equal(page({ dm: { carol: { on: 1 } } }).partners(NET2), true);
  const scoped = page({ dm: { [`@${NET2}:dave`]: { on: 1 } } });
  assert.equal(scoped.partners(NET2), true, 'a chat on this network');
  assert.equal(scoped.partners(NET), false, 'a chat on another network');
  assert.equal(page({ peers: ['erin'] }).partners(NET), true, 'the server lists an encrypted chat');
  // Off here while the server still lists the chat as encrypted: unsure, so it counts (the
  // server would replace the away text for that chat anyway).
  assert.equal(page({ dm: { erin: { on: 0 } }, peers: ['erin'] }).partners(NET), true, 'off here, encrypted on the server');
});

test('/away asks once before the partners of an encrypted private chat see the text', async () => {
  // Confirmed: sent as typed, with the confirmation for the server.
  let p = page({ dm: { carol: { on: 1 } } });
  await p.run('AWAY', ['at', 'the', 'clinic']);
  assert.equal(p.asked.length, 1);
  assert.equal(p.asked[0][0], '🔒 People in your encrypted private chats will see this away message unencrypted. Set it anyway?');
  // (FBL-6-7: asked with explicit approval, the 4th argument: no Enter or key repeat confirms it.)
  assert.deepEqual(p.asked[0].slice(1), ['Set it anyway', 'Use “Away”', true]);
  assert.deepEqual(p.sent, [{ type: 'send', conn_id: NET, raw: 'AWAY :at the clinic', e2e_clear_ok: true }]);
  // Declined: still away, with the neutral message.
  p = page({ dm: { carol: { on: 1 } } });
  p.answer(false);
  await p.run('AWAY', ['at', 'the', 'clinic']);
  assert.deepEqual(p.sent, [{ type: 'send', conn_id: NET, raw: 'AWAY :Away' }]);
  assert.ok(p.notices.some(n => /Away: Away/.test(n)));
  // A shared-key channel and encrypted private chats: one question naming both (R2-B note).
  p = page({ dm: { carol: { on: 1 } }, sharedKey: '#ops' });
  await p.run('AWAY', ['brb']);
  assert.equal(p.asked.length, 1);
  assert.match(p.asked[0][0], /#ops is end-to-end encrypted, and so are some of your private chats/);
  assert.match(p.asked[0][0], /everyone in #ops and the people in your encrypted private chats can read it/);
  assert.deepEqual(p.asked[0].slice(1), ['Set it anyway', 'Use “Away”', true]);
  assert.deepEqual(p.sent, [{ type: 'send', conn_id: NET, raw: 'AWAY :brb', e2e_clear_ok: true }]);
  // Only the shared-key channel: its own question, as before.
  p = page({ sharedKey: '#ops' });
  await p.run('AWAY', ['brb']);
  assert.equal(p.asked.length, 1);
  assert.match(p.asked[0][0], /^🔒 #ops is end-to-end encrypted, but IRC sends the away message in clear/);
  assert.deepEqual(p.sent, [{ type: 'send', conn_id: NET, raw: 'AWAY :brb', e2e_clear_ok: true }]);
  // Nothing encrypted on this connection, or the bare forms: unchanged, nobody asked.
  for (const [opts, cid] of [[{}, NET], [{ dm: { [`@${NET2}:dave`]: { on: 1 } } }, NET], [{ dm: { bob: { on: 0 } } }, NET]]) {
    p = page(opts);
    await p.run('AWAY', ['brb'], cid);
    assert.equal(p.asked.length, 0);
    assert.deepEqual(p.sent, [{ type: 'send', conn_id: cid, raw: 'AWAY :brb' }]);
  }
  p = page({ dm: { carol: { on: 1 } } });
  await p.run('AWAY', []);
  assert.equal(p.asked.length, 0);
  assert.deepEqual(p.sent, [{ type: 'send', conn_id: NET, raw: 'AWAY :Away' }]);
  assert.match(app, /case 'BACK': case 'UNAWAY':\n\s+wsend\(\{type:'send',conn_id,raw:'AWAY'\}\);/, '/back unchanged');
});

test('/setname asks first in a shared-key channel and sends nothing when declined', async () => {
  let p = page({ sharedKey: '#ops' });
  await p.run('SETNAME', ['Jane', 'Doe']);
  assert.equal(p.asked.length, 1);
  assert.match(p.asked[0][0], /#ops is end-to-end encrypted, but IRC sends the real name in clear/);
  assert.deepEqual(p.sent, [{ type: 'send', conn_id: NET, raw: 'SETNAME :Jane Doe', e2e_clear_ok: true }]);
  p = page({ sharedKey: '#ops' });
  p.answer(false);
  await p.run('SETNAME', ['Jane', 'Doe']);
  assert.deepEqual(p.sent, []);
  assert.ok(p.notices.some(n => /Real name not changed/.test(n)));
  // No shared-key channel (an encrypted private chat does not see a SETNAME): as typed.
  p = page({ dm: { carol: { on: 1 } } });
  await p.run('SETNAME', ['Jane']);
  assert.equal(p.asked.length, 0);
  assert.deepEqual(p.sent, [{ type: 'send', conn_id: NET, raw: 'SETNAME :Jane' }]);
  // Without a name: usage only.
  p = page({ sharedKey: '#ops' });
  await p.run('SETNAME', []);
  assert.deepEqual(p.sent, []);
  assert.ok(p.notices.some(n => /Usage: \/setname/.test(n)));
});
