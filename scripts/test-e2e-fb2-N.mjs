// Second Fable E2E audit, area 6 (client clear text), fixer N:
//   FB2-6-1  "/ <text>" typed in an encrypted chat went to IRC as a raw line with no question
//   FB2-6-2  a line the user declined to send in clear was still uploaded in the synced input
//            history and kept in clear in localStorage (free-text forms of "no text" commands;
//            a chat encrypted on purpose without a session, a held nick)
//   FB2-6-3  lookups, translation, search and the live GIF picker did not treat such a chat as encrypted
//   FB2-6-4  "/mode <any text>" and "/quote <query word> <up to 15 words>" left an encrypted chat
//            without a question
//   FB2-6-5  the update-reload draft of "/msg <encrypted nick> <text>" typed in an ordinary
//            window was stored in clear
//   FB2-6-6  a lying CryptIRC server could print text with the look of CryptIRC's own status lines
//   FB2-6-7  a private NOTICE shown in the open encrypted window was not marked "NOT ENCRYPTED"
//   FB2-6-8  a clear row whose sender is not exactly the contact's nick was never marked in an
//            encrypted private chat
// No servers and no browser: static/e2e.js runs in node vm contexts, and the real functions of
// static/app.js are cut out of the file and run against it.
// Usage: node scripts/test-e2e-fb2-N.mjs [path/to/e2e.js] [path/to/app.js]
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const app = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const K = JSON.stringify;
const MARK = '⚠️ [NOT ENCRYPTED] ';
const SECRET = 'the door code is 4711';
const DAY = 86400;
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
async function settle(n = 60) { for (let i = 0; i < n; i++) await tick(); }
const nowSec = () => Math.floor(Date.now() / 1000);

// ── Cutting real code out of app.js ──────────────────────────────────────────────────
function fn(name, optional = false) {
  const m = new RegExp('^(?:async )?function ' + name.replace(/\$/g, '\\$') + '\\(', 'm').exec(app);
  if (!m) { assert.ok(optional, `function ${name} is in app.js`); return ''; }
  const eol = app.indexOf('\n', m.index), line = app.slice(m.index, eol);
  let depth = 0;
  for (const c of line) depth += c === '{' ? 1 : c === '}' ? -1 : 0;
  if (depth === 0 && line.trimEnd().endsWith('}')) return line;
  return app.slice(m.index, app.indexOf('\n}\n', m.index) + 2);
}
function decl(name, optional = false) {
  const m = new RegExp('^(?:const|let|var) ' + name.replace(/\$/g, '\\$') + '\\s*=.*$', 'm').exec(app);
  if (!m) { assert.ok(optional, `${name} is in app.js`); return ''; }
  return m[0];
}
function block(from, to, optional = false) {
  const a = app.indexOf('\n' + from), b = a < 0 ? -1 : app.indexOf('\n' + to, a + 1);
  if (a < 0 || b < 0) { assert.ok(optional, `${from} … ${to} is in app.js`); return ''; }
  return app.slice(a + 1, b + 1);
}
const storage = (store = new Map()) => ({
  store, getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => { store.set(k, String(v)); },
  removeItem: k => { store.delete(k); },
});
// /encrypt on erin was run, her keys have not arrived: the chat is encrypted on purpose, without a session.
const ON_PURPOSE = { policy: { user: 'alice', enabled: true, explicit: [], plain: [] },
  dm: { [`@${NET}:bob`]: { on: 1, n: 1 }, [`@${NET}:erin`]: { x: 1, n: 1 } } };

// ═════════════════════════════════════════════════════════════════════════════════════
// Typed lines: the real handleInput, its command switch, the gate and the input history,
// in a page where the private chat with bob and the channel #sec are end-to-end encrypted.
// ═════════════════════════════════════════════════════════════════════════════════════
const TYPED_CODE = [
  decl('_STATUS_WIN_SEND_CMDS'), decl('_HIST_NO_TEXT_CMDS'), decl('_HIST_TARGET_CMDS'),
  ...['_statusWinSendsText', '_lineSendsText', '_histTargetsOf', '_histNoTextCmd', '_histSyncable', '_persistClearHistory',
    'redactSensitive', '_sendRawVerb', '_isE2eConvName', '_isE2eConvResolved', '_isE2eConversation', '_e2eKnown', 'translationProtected',
    '_lookupProtected', '_lookupConfirmed', '_clearTextProtected', '_joinedChannelNames', '_clearTextConfirm', '_awayDmConfirm',
    '_awayConfirm', '_kickRaw', '_kickReasonNote', '_statusWinRefuse', '_typedTextProtected', '_e2eChatHeld', 'handleInput',
    '_searchLocalOnly', '_e2eEngineOk'].map(n => fn(n)),
  fn('_histNoTextForm', true),
  block('// ── FBL-6-1 / FBL-4-5 / FBL-6-3: typed commands whose text would leave in clear', 'function translationPlainText('),
  'function saveInputHistory(){ _persistClearHistory(); }',
].join('\n');

function typedPage({ window: win = 'bob', policy = null, dm = { [`@${NET}:bob`]: { on: 1, n: 1 } } } = {}) {
  const sent = [], notices = [], asked = [], chats = [];
  const self = { sent, notices, asked, chats, answer: false, local: storage() };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: webcrypto, structuredClone, setTimeout, clearTimeout,
    localStorage: self.local, sessionStorage: storage(),
    currentUser: 'alice', sessionToken: 't', location: { pathname: '/cryptirc/' },
    document: { querySelectorAll: () => [], getElementById: () => null, body: {} },
    active: { conn_id: NET, target: win },
    networks: [{ config: { id: NET, server: 'irc.example.net', port: 6697 }, network_name: 'ExampleNet', nick: 'alice', connected: true,
      channels: [{ name: '#sec', names: ['@alice', 'bob'] }, { name: '#open', names: ['alice', 'erin'] }] }],
    _isServiceNick: () => false, _dmTarget: n => n, _e2eRealTarget: t => t, getNick: () => 'alice',
    CHAN_LIST_CONN: '__chanlist', isUploadsConn: () => false, OVERFLOW_Q: '*overflow*',
    _isMaskedHistoryLine: () => false, encryptionDeviceLocked: () => false, isChanListActive: () => false,
    _heldSignalDraft: null, _historyCopy: r => r, _histE2eSeen: () => {}, _histLocal: new Set(), _histSyncOk: new Set(),
    inputHistory: [], _composerChatApproval: () => ({}),
    _e2eEngineFailNotice: () => notices.push('engine failed'), showToast: t => notices.push(t), toMircChars: s => s,
    _finishHeldSignalDraft: () => {}, _topicAskArm: () => {}, _setComposerText: () => {},
    clearQueryClosed: () => {}, queryBufs: {}, saveQueryBufs: () => {}, setActive: () => {}, _splitTargets: to => String(to).split(','),
    wsend: m => { sent.push(JSON.parse(JSON.stringify(m))); return true; },
    _sendChat: async (cid, to, text) => { chats.push([to, text]); return true; },
    _e2eSendToTargets: async (cid, verb, to, text) => { chats.push([to, text]); return true; },
    fetch: async () => { sent.push({ type: 'fetch' }); return { json: async () => ({}) }; },
    sysMsg: (c, t, text) => notices.push(text),
    customConfirm: Object.assign(async (...a) => { asked.push(a); return self.answer; }, { supportsExplicitApproval: true }),
    _gifProviderLabel: () => 'Giphy', _giphyKey: () => '', giphyFetchTop: async () => { sent.push({ type: 'giphy' }); return []; },
    _searchLocal: () => {}, _modeQueryArm: () => {}, _sameChan: (x, y) => String(x).toLowerCase() === String(y).toLowerCase(), _sendJoinCommand: (c, a) => sent.push({ type: 'join', args: a }),
    batchMode: (c, t, m, n) => sent.push({ type: 'send', raw: `MODE ${t} ${m} ${n.join(' ')}` }),
  });
  context.window = context;
  vm.runInContext(engine, context);
  vm.runInContext(TYPED_CODE, context);
  context.__state = { v: 1, seq: 1, idfp: '', trust: {}, dm, ch: { '#sec': { on: 1, g: 1, n: 1 } } };
  context.__policy = policy;
  vm.runInContext('E2E.keyReady = true; E2E._krReceived = true; E2E._bootPhase = "ready"; E2E.state = __state; if (__policy) E2E.dmPolicy = __policy;', context);
  self.context = context;
  self.run = code => vm.runInContext(code, context);
  self.type = line => { context.__line = line; return vm.runInContext('handleInput(__line)', context); };
  self.raw = () => sent.filter(m => m.type === 'send').map(m => m.raw);
  // What the next settings upload would carry, and what the clear copy in localStorage holds.
  self.synced = () => self.run('inputHistory.filter(l => !_histLocal.has(l) && _histSyncable(l))');
  self.clearCopy = () => self.local.getItem('cryptirc_input_history') || '';
  return self;
}

test('the fixture: bob and #sec are encrypted, carol and #open are not; erin is encrypted on purpose without a session', () => {
  const p = typedPage(ON_PURPOSE);
  assert.equal(p.run(`_isE2eConversation('bob', ${K(NET)}, true)`), true);
  assert.equal(p.run(`_isE2eConversation('#sec', ${K(NET)}, true)`), true);
  assert.equal(p.run(`_isE2eConversation('#open', ${K(NET)}, true)`), false);
  assert.equal(p.run(`_isE2eConversation('erin', ${K(NET)}, true)`), false, 'the audit\'s premise: erin\'s chat reads as not encrypted');
  assert.equal(p.run(`e2eExplicitPending('erin', ${K(NET)})`), true, 'but it is encrypted on purpose');
});

// ── FB2-6-1 ──────────────────────────────────────────────────────────────────────────
test('FB2-6-1: "/ <text>" typed in an encrypted chat is not sent as a raw line; it asks first and keeps the text', async () => {
  for (const [win, line] of [['bob', `/ me ${SECRET}`], ['#sec', `/ ${SECRET}`], ['bob', '/  me waves']]) {
    const p = typedPage({ window: win });
    const result = await p.type(line);
    assert.deepEqual(p.sent, [], `${line} in ${win}: nothing left the browser`);
    assert.equal(result, 'keep', 'the typed line stays in the message box');
    assert.equal(p.asked.length, 1, 'one question');
    assert.match(p.asked[0][0], /^\/ \S+ is not a CryptIRC command\. This chat is end-to-end encrypted, but an unknown command is sent to the IRC server as typed/);
    assert.equal(p.asked[0][3], true, 'with explicit approval');
  }
  // A raw chat line behind "/ " aimed at an encrypted chat never leaves the browser, from any window.
  for (const win of ['#open', 'status', 'bob']) {
    const p = typedPage({ window: win });
    p.answer = true;
    assert.equal(await p.type(`/ PRIVMSG bob :${SECRET}`), 'keep', `typed in ${win}`);
    assert.deepEqual(p.sent, []);
    assert.ok(p.notices.some(n => /🔒 Not sent: bob is end-to-end encrypted, and a raw IRC line is sent as typed/.test(n)));
  }
  // The deliberate yes sends it as typed; a lone "/" and "/ x" in an ordinary chat are as before.
  const p = typedPage();
  p.answer = true;
  assert.notEqual(await p.type('/ me waves'), 'keep');
  assert.deepEqual(p.raw(), [' me waves']);
  const o = typedPage({ window: '#open' });
  await o.type('/');
  await o.type('/ stats u');
  assert.equal(o.asked.length, 0);
  assert.deepEqual(o.raw(), ['', ' stats u']);
});

// ── FB2-6-4 ──────────────────────────────────────────────────────────────────────────
test('FB2-6-4: "/mode <free text>" and "/quote <query word> <a sentence>" typed in an encrypted chat ask first', async () => {
  for (const line of ['/mode is this the right command to tell you the door code 4711', '/mode #sec +m but tell bob the code is 4711',
    '/mode is this the code', '/quote stats my password for the box is hunter2 ok', '/quote MODE #sec +m the code is 4711', '/raw WHOIS a b c d e f']) {
    const p = typedPage({ window: 'bob' });
    assert.equal(await p.type(line), 'keep', line);
    assert.deepEqual(p.sent, [], `${line}: nothing left the browser`);
    assert.equal(p.asked.length, 1);
    assert.match(p.asked[0][0], /This chat is end-to-end encrypted, but \/(?:mode|quote|raw) is not: what you typed goes unencrypted to the IRC network/);
  }
  // Named from an ordinary window.
  const o = typedPage({ window: '#open' });
  assert.equal(await o.type('/mode #sec +m but tell bob the code is 4711'), 'keep');
  assert.match(o.asked[0][0], /^Your chat with #sec is end-to-end encrypted, but \/mode is not/);
});

test('FB2-6-4: channel management stays as it was: a mode change or question with flags, names, masks and numbers does not ask', async () => {
  const lines = ['/mode', '/mode #sec', '/mode #sec b', '/mode #sec +m', '/mode +i', '/mode #sec +o erin', '/mode #sec -o+v erin bob',
    '/mode #sec +bbb a!*@* b!*@* c!*@*', '/mode #sec +k s3cret', '/mode #sec +l 50', '/mode alice +iw', '/quote MODE #sec +ooo a b c',
    '/quote WHOIS carol carol', '/stats u', '/lusers', '/op erin bob', '/invite erin #sec'];
  for (const win of ['bob', '#sec']) {
    const p = typedPage({ window: win });
    for (const line of lines) assert.notEqual(await p.type(line), 'keep', `${line} in ${win}`);
    assert.equal(p.asked.length, 0, `no question in ${win}`);
  }
  const p = typedPage({ window: '#sec' });
  for (const line of ['/mode #sec +o erin', '/quote MODE #sec +ooo a b c']) await p.type(line);
  assert.deepEqual(p.raw(), ['MODE #sec +o erin', 'MODE #sec +ooo a b c']);
  // And everything in an ordinary chat, as before.
  const o = typedPage({ window: '#open' });
  assert.notEqual(await o.type('/mode is this the right command'), 'keep');
  assert.equal(o.asked.length, 0);
});

// ── FB2-6-2 ──────────────────────────────────────────────────────────────────────────
test('FB2-6-2: a free-text form of a "no text" command typed in an encrypted chat is not uploaded nor kept in clear', async () => {
  const lines = ['/away meeting bob at the safe house', '/seen erin and tell her the code is 1234', '/mode is this the code',
    '/part #sec we meet at the old mill', '/away'];
  const p = typedPage({ window: 'bob' });
  for (const line of lines) await p.type(line);
  // (Each one asked; the user said Cancel or went on. Either way the line is in the history.)
  for (const line of lines.slice(0, 4)) {
    assert.ok(!p.synced().includes(line), `${line}: not in the settings upload`);
    assert.ok(!p.clearCopy().includes(line.split(' ').slice(1).join(' ')), `${line}: not in the clear copy in localStorage`);
    assert.equal(p.run(`_histLocal.has(${K(line)})`), true, `${line}: kept on this device (sealed), so ↑ still recalls it`);
  }
  assert.ok(p.run(`inputHistory.includes(${K(lines[0])})`), 'the local history still has it');
  assert.equal(p.run(`_histNoTextCmd(${K(lines[0])})`), false, 'an away message is text of the user\'s own');
  // Lines without words of the user's own still sync as before, from any window.
  for (const line of ['/join #new', '/whois carol', '/mode #sec +o erin', '/away']) {
    const q = typedPage({ window: 'bob' });
    await q.type(line);
    assert.ok(q.synced().includes(line), `${line}: still synced`);
  }
  // In an ordinary chat a typed away message is synced as before.
  const o = typedPage({ window: '#open' });
  await o.type('/away lunch');
  assert.ok(o.synced().includes('/away lunch'));
});

test('FB2-6-2: a line typed in an ordinary window that the gate refuses or asks about for an encrypted chat stays local too', async () => {
  const lines = [`/seen bob and tell him ${SECRET}`, `/mode #sec +m but tell bob ${SECRET}`, `/note bob ${SECRET}`, `/foo bob ${SECRET}`,
    `/ PRIVMSG bob :${SECRET}`, `/cprivmsg bob #sec :${SECRET}`, `/quote CPRIVMSG bob #sec :${SECRET}`, `/raw KNOCK #sec :${SECRET}`, `/squery bob :${SECRET}`];
  const p = typedPage({ window: '#open' });
  for (const line of lines) {
    assert.equal(await p.type(line), 'keep', `${line}: refused or asked`);
    assert.ok(!p.synced().includes(line), `${line}: not in the settings upload`);
    assert.ok(!p.clearCopy().includes('4711'), `${line}: not in the clear copy`);
  }
  assert.deepEqual(p.sent, []);
  // Names-only forms that name an encrypted chat still sync.
  const q = typedPage({ window: '#open' });
  for (const line of ['/seen bob', '/mode #sec +o erin', '/quote WHOIS bob']) {
    await q.type(line);
    assert.ok(q.synced().includes(line), `${line}: still synced`);
  }
});

test('FB2-6-2: in a chat encrypted on purpose without a session, a declined command is not uploaded nor kept in clear', async () => {
  const p = typedPage({ ...ON_PURPOSE, window: 'erin' });
  for (const line of [`/mee ${SECRET}`, `/topic ${SECRET}`, `/note ${SECRET}`]) {
    assert.equal(await p.type(line), 'keep', `${line}: asked first`);
    assert.ok(!p.synced().includes(line), `${line}: not in the settings upload`);
    assert.ok(!p.clearCopy().includes('4711'), `${line}: not in the clear copy`);
  }
  assert.deepEqual(p.sent, []);
  // Named from another window too.
  const o = typedPage({ ...ON_PURPOSE, window: '#open' });
  await o.type(`/describe erin ${SECRET}`);
  assert.ok(!o.synced().some(l => l.includes('4711')));
});

// ── FB2-6-3 ──────────────────────────────────────────────────────────────────────────
test('FB2-6-3: in a chat encrypted on purpose without a session, lookups ask, the GIF picker stays off, search stays on this device', async () => {
  const p = typedPage({ ...ON_PURPOSE, window: 'erin' });
  for (const line of ['/ai what does "the door code is 4711" mean', '/ud the door code 4711', '/wiki the door code 4711']) {
    assert.equal(await p.type(line), undefined, line);
  }
  assert.deepEqual(p.sent, [], 'no lookup left the browser');
  assert.equal(p.asked.length, 3);
  assert.match(p.asked[0][0], /^This chat is end-to-end encrypted, but a lookup is not/);
  assert.equal(p.run(`_lookupProtected(${K(NET)}, 'erin')`), true, 'the live GIF picker is off there');
  assert.equal(p.run(`translationProtected({ connId: ${K(NET)}, target: 'erin', outgoing: true })`), true, 'typed text is not sent for translation');
  assert.equal(p.run(`_searchLocalOnly('erin', ${K(NET)})`), 'e2e', 'search words are not sent to the server');
  // Ordinary chats as before.
  assert.equal(p.run(`_lookupProtected(${K(NET)}, '#open')`), false);
  assert.equal(p.run(`_searchLocalOnly('#open', ${K(NET)})`), '');
});

test('FB2-6-3: the same for a held nick (a renamed contact that has not proven itself yet)', async () => {
  const p = typedPage({ window: '#open' });
  p.run(`e2eOnPeerNick(${K(NET)}, 'bob', 'bob_away', 'u@host.example.net')`);
  assert.equal(p.run(`_isE2eConversation('bob_away', ${K(NET)}, true)`), false, 'the send path alone reads it as not encrypted');
  assert.equal(p.run(`_e2eChatHeld(${K(NET)}, 'bob_away')`), true, 'but it is held');
  assert.equal(p.run(`_lookupProtected(${K(NET)}, 'bob_away')`), true);
  assert.equal(p.run(`_searchLocalOnly('bob_away', ${K(NET)})`), 'e2e');
});

// ═════════════════════════════════════════════════════════════════════════════════════
// FB2-6-5: the update-reload draft.
// ═════════════════════════════════════════════════════════════════════════════════════
const DRAFT_CODE = [fn('_sealKey'), fn('_sealAAD'), fn('_sealText'), fn('_unsealText'), fn('_typedTextProtected'), fn('_e2eChatHeld'),
  decl('_HIST_NO_TEXT_CMDS'), decl('_HIST_TARGET_CMDS'), fn('_histTargetsOf'), fn('_histNoTextForm', true),
  block('// ── FBL-6-1 / FBL-4-5 / FBL-6-3: typed commands whose text would leave in clear', 'function translationPlainText('),
  block('var _reloadDraft=null;', '// Newest release first; each item tagged new|fix|sec.')].join('\n');

async function draftPage({ session = new Map(), locked = false, window: win = '#open', draft = '' } = {}) {
  const input = { value: draft };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: webcrypto, structuredClone, setTimeout, clearTimeout,
    localStorage: storage(), sessionStorage: storage(session), currentUser: 'alice',
    document: { querySelectorAll: () => [], getElementById: id => id === 'msg-input' ? input : null },
    active: { conn_id: NET, target: win }, networks: [{ config: { id: NET }, nick: 'alice', channels: [] }],
    _isServiceNick: () => false, _dmTarget: n => n, _e2eRealTarget: t => t, getNick: () => 'alice', sysMsg: () => {},
    CHAN_LIST_CONN: '__chanlist', isUploadsConn: () => false, _heldSignalDraft: null,
    _e2eKnown: () => true, _isE2eConversation: t => t === 'bob' || t === '#sec',
    _sameConvAt: (c1, t1, c2, t2) => c1 === c2 && t1 === t2, _sameSignalDraftAt: (c1, t1, c2, t2) => c1 === c2 && t1 === t2,
  });
  context.window = context;
  vm.runInContext(engine, context);
  vm.runInContext('e2eMayAutoEncrypt = () => false;', context);
  context.__key = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  vm.runInContext(`E2E.e2eEncKey = __key; ${locked ? '' : 'E2E.keyReady = true;'}`, context);
  vm.runInContext(DRAFT_CODE, context);
  return { context, input, session, run: code => vm.runInContext(code, context) };
}

test('FB2-6-5: the reload draft of "/msg <encrypted chat> <text>" typed in an ordinary window is stored sealed', async () => {
  for (const draft of [`/msg bob ${SECRET}`, `/notice #sec ${SECRET}`, `/query bob ${SECRET}`, `/msg carol,bob ${SECRET}`, `  /msg bob ${SECRET}`]) {
    const p = await draftPage({ draft });
    await p.run(`_saveReloadDraft(active, ${K(draft)})`);
    const stored = p.session.get('cryptirc_reload_draft') || '';
    assert.ok(stored, `${draft}: kept for the reload`);
    assert.ok(!stored.includes('4711'), `${draft}: but not in clear: ${stored.slice(0, 80)}`);
    // And it comes back after the reload.
    const after = await draftPage({ session: p.session });
    after.context.E2E.e2eEncKey = p.context.__key;
    after.run(`_restoreReloadDraft(${K(NET)}, '#open')`);
    await settle();
    assert.equal(after.input.value, draft);
  }
  // Also the raw chat lines the gate refuses (behind "/ ", CPRIVMSG, KNOCK).
  for (const draft of [`/ PRIVMSG bob :${SECRET}`, `/cprivmsg bob #sec :${SECRET}`, `/quote KNOCK #sec :${SECRET}`]) {
    const p = await draftPage({ draft });
    await p.run(`_saveReloadDraft(active, ${K(draft)})`);
    assert.ok(!(p.session.get('cryptirc_reload_draft') || '').includes('4711'), `${draft}: sealed`);
  }
  // With encryption locked it cannot be kept, and the Reload question says so before.
  const locked = await draftPage({ locked: true, draft: `/msg bob ${SECRET}` });
  assert.equal(locked.run('_reloadDraftLocked()'), true);
  await assert.rejects(locked.run(`_saveReloadDraft(active, ${K('/msg bob ' + SECRET)})`));
  assert.ok(!locked.session.has('cryptirc_reload_draft'));
  // A draft for ordinary chats: as before.
  const plain = await draftPage({ locked: true, draft: '/msg carol see you at nine' });
  assert.equal(plain.run('_reloadDraftLocked()'), false);
  await plain.run(`_saveReloadDraft(active, '/msg carol see you at nine')`);
  assert.equal(JSON.parse(plain.session.get('cryptirc_reload_draft')).v, '/msg carol see you at nine');
});

// ═════════════════════════════════════════════════════════════════════════════════════
// History rows and live lines: the real _decryptLogLines, the mark and the live handler.
// ═════════════════════════════════════════════════════════════════════════════════════
const LOG_CODE = [
  block('// ── FBL-6-2 / FBL-6-4: clear text in an encrypted chat is marked wherever it is read', 'async function _decryptLogLines('),
  fn('_decryptLogLines'), fn('_serverSourcedRow'),
].join('\n');

function logPage({ dm = { [`@${NET}:bob`]: { on: 1, n: 1 } }, ch = { '#sec': { on: 1, g: 1, n: 1 } } } = {}) {
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: webcrypto, structuredClone, setTimeout, clearTimeout,
    localStorage: storage(), currentUser: 'alice',
    document: { querySelectorAll: () => [], getElementById: () => null },
    active: { conn_id: NET, target: 'bob' },
    networks: [{ config: { id: NET, server: 'irc.example.net', port: 6697 }, network_name: 'ExampleNet', nick: 'alice', connected: true, channels: [] }],
    _isServiceNick: () => false, _dmTarget: n => n, _e2eRealTarget: t => t, getNick: () => 'alice', sysMsg: () => {},
    CHAN_LIST_CONN: '__chanlist', isUploadsConn: () => false, OVERFLOW_Q: '*overflow*',
    bk: (c, t) => `${c}/${t.toLowerCase()}`, _splitParse: v => { const i = v.indexOf('/'); return i > 0 ? [v.slice(0, i), v.slice(i + 1)] : [null, null]; },
    _lastMsgId: {}, buffers: {}, conversationHistory: new Map(), renderChat: () => {}, _splitActive: false, _splitTarget: null,
    _isDMTarget: t => typeof t === 'string' && t !== 'status' && !/^[#&+!]/.test(t),
    _isPskHistoryWire: t => typeof t === 'string' && t.startsWith('sd8~'),
    dmHistoryRow: l => ({ ...l, text: '🔒', encrypted: true, _dmHistoryWire: l.text, _dmHistoryState: 'locked' }),
    restoreSignalReactionReference: async () => {},
    _pskNetworkRow: async (t, l) => ({ ...l, text: '🔒', encrypted: true, _pskHistoryWire: l.text, _pskHistoryState: 'locked' }),
    _pskStripServerFields: r => r, _pskLockRow: () => {}, _pskCheckPublication: () => {},
  });
  context.window = context;
  vm.runInContext(engine, context);
  vm.runInContext('e2eReadDmHistory = async () => new Map();', context);
  vm.runInContext(LOG_CODE, context);
  context.__state = { v: 1, seq: 1, idfp: '', trust: {}, dm, ch };
  vm.runInContext('E2E._krReceived = true; E2E.state = __state; E2E.keyReady = true; E2E._bootPhase = "ready";', context);
  // This browser has known every chat it encrypts as encrypted for a day.
  vm.runInContext(`(() => { const real = Date.now; Date.now = () => real() - ${DAY * 1000}; try { e2ePlainSinceSeed(); } finally { Date.now = real; } })()`, context);
  const run = code => vm.runInContext(code, context);
  return { context, run,
    read: async (target, lines) => { context.__lines = lines; return run(`_decryptLogLines(${K(target)}, __lines, ${K(NET)})`); },
    sourced: (msg, target) => { Object.assign(context, { __m: msg, __rc: { conn_id: NET, target } }); return run('_serverSourcedRow(__m, __rc)'); },
  };
}
// The lines of handleEvent between its decrypt call and the row it builds, as they stand in
// app.js: what the page shows for a live line. `real` is the chat the line came from (the
// sender's own chat for a private notice that the page shows in the open window, ev.target).
const LIVE_FROM = app.indexOf('        // FBL-6-4: a chat line whose sender is a server name'),
  LIVE_TO = app.indexOf('        // An encrypted private message to someone who keeps encryption off', LIVE_FROM);
async function liveShown(p, ev, real = ev.target) {
  assert.ok(LIVE_FROM > 0 && LIVE_TO > LIVE_FROM, 'the live handler has its checks');
  Object.assign(p.context, { __ev: { conn_id: NET, ts: nowSec(), msg_id: 0, ...ev }, __real: real });
  // e2e.js first, with the chat the line came from (as handleEvent calls it).
  const dr = await p.run('e2eDecryptIncoming(__ev.from, __real, String(__ev.text || ""), { conn_id: __ev.conn_id, live: true, kind: __ev.kind })');
  p.context.__dr = dr;
  return p.run(`(() => { const ev = __ev, _realTarget = __real, _txt = String(ev.text || ''); let { plaintext, encrypted } = __dr;\n${app.slice(LIVE_FROM, LIVE_TO)}\n return plaintext; })()`);
}

// ── FB2-6-8 ──────────────────────────────────────────────────────────────────────────
test('FB2-6-8: in an encrypted private chat a clear row under a nick that is not exactly the contact\'s is marked, from the log and live', async () => {
  const p = logPage();
  const t = nowSec();
  const rows = await p.read('bob', [
    { id: 801, ts: t - 300, from: 'bob\u200b', text: 'use the other account from now on', kind: 'privmsg' },
    { id: 802, ts: t - 290, from: 'b\u043eb', text: 'homoglyph', kind: 'privmsg' },
    { id: 803, ts: t - 280, from: 'mallory', text: 'another nick', kind: 'action' },
    { id: 804, ts: t - 270, from: 'bob', text: 'the contact in clear', kind: 'privmsg' },
    { id: 805, ts: t - 260, from: 'alice', text: 'my own line', kind: 'privmsg' },
    { id: 806, ts: t - 250, from: 'Bob', text: 'case only', kind: 'notice' },
  ]);
  assert.deepEqual([...rows].map(r => r.text), [MARK + 'use the other account from now on', MARK + 'homoglyph', MARK + 'another nick',
    MARK + 'the contact in clear', 'my own line', MARK + 'case only']);
  // Live: the server sends such a line for bob's window.
  assert.equal(await liveShown(p, { target: 'bob', from: 'bob\u200b', text: 'live, under a look-alike nick', kind: 'Privmsg', msg_id: 810 }),
    MARK + 'live, under a look-alike nick');
  assert.equal(await liveShown(p, { target: 'bob', from: 'bob', text: 'from bob in clear', kind: 'Privmsg', msg_id: 811 }), MARK + 'from bob in clear');
  // Not: this account's own line, a chat that is not encrypted, the status window.
  assert.equal(await liveShown(p, { target: 'bob', from: 'alice', text: 'mine', kind: 'Privmsg', msg_id: 812 }), null);
  assert.equal(await liveShown(p, { target: 'carol', from: 'carol\u200b', text: 'hello', kind: 'Privmsg', msg_id: 813 }), null);
  assert.equal(await liveShown(p, { target: 'status', from: 'mallory', text: 'hello', kind: 'Notice', msg_id: 814 }), null);
  // The server cannot make the look-alike count as one of this account's own nicks: in a private
  // chat only this connection's nick does (not one it reports for a nick change or another network).
  const q = logPage();
  q.run(`e2eNoteOwnNick('alice', 'bob\u200b')`);
  q.context.networks.push({ config: { id: 'other-net', nick: 'b\u043eb' }, nick: 'b\u043eb', channels: [] });
  const planted = await q.read('bob', [
    { id: 821, ts: t - 30, from: 'bob\u200b', text: 'after a reported nick change', kind: 'privmsg' },
    { id: 822, ts: t - 29, from: 'b\u043eb', text: 'a nick of another network', kind: 'privmsg' },
    { id: 823, ts: t - 28, from: 'Alice', text: 'mine, this connection\'s nick', kind: 'privmsg' },
  ]);
  assert.deepEqual([...planted].map(r => r.text), [MARK + 'after a reported nick change', MARK + 'a nick of another network', 'mine, this connection\'s nick']);
  assert.equal(await liveShown(q, { target: 'bob', from: 'bob\u200b', text: 'live', kind: 'Privmsg', msg_id: 824 }), MARK + 'live');
});

// ── FB2-6-7 ──────────────────────────────────────────────────────────────────────────
test('FB2-6-7: a private notice shown in the open encrypted window is marked there', async () => {
  const p = logPage();
  // handleEvent shows a private notice from a nick without an open query in the active window.
  assert.equal(await liveShown(p, { target: 'bob', from: 'mallory', text: 'bob asked me to tell you: send the file here', kind: 'Notice', msg_id: 901 }, 'mallory'),
    MARK + 'bob asked me to tell you: send the file here');
  assert.equal(await liveShown(p, { target: '#sec', from: 'mallory', text: 'the key changed, ask me', kind: 'Notice', msg_id: 902 }, 'mallory'),
    MARK + 'the key changed, ask me', 'also in a shared-key channel');
  assert.equal(await liveShown(p, { target: 'bob', from: 'NickServ', text: 'You are now identified', kind: 'Notice', msg_id: 903 }, 'NickServ'),
    MARK + 'You are now identified', 'a services notice too: it is clear text shown in the encrypted chat');
  // An ordinary window, the status window: as before.
  assert.equal(await liveShown(p, { target: '#open', from: 'mallory', text: 'hi', kind: 'Notice', msg_id: 904 }, 'mallory'), null);
  assert.equal(await liveShown(p, { target: 'status', from: 'mallory', text: 'hi', kind: 'Notice', msg_id: 905 }, 'mallory'), null);
  assert.equal(await liveShown(p, { target: 'carol', from: 'mallory', text: 'hi', kind: 'Notice', msg_id: 906 }, 'mallory'), null);
  // A replayed notice (the server's ring buffer after a reconnect) is judged like a log row: an
  // old one does not move the chat's "encrypted since" point back.
  const chat = p.run(`_e2ePlainChat(${K(NET)}, 'bob')`);
  const before = p.run(`JSON.stringify(_e2ePlainSinceMap().get(${K(chat)}))`);
  assert.equal(await liveShown(p, { target: 'bob', from: 'NickServ', text: 'old', kind: 'Notice', ts: nowSec() - 20 * DAY, replayed: true }, 'NickServ'), null);
  assert.equal(p.run(`JSON.stringify(_e2ePlainSinceMap().get(${K(chat)}))`), before);
  // The routing it relies on is still there.
  assert.match(app, /if\(!_nq \|\| _isServiceNick\(ev\.from\)\) ev\.target=active&&active\.conn_id===ev\.conn_id\?active\.target:'status';/);
});

// ── FB2-6-6 ──────────────────────────────────────────────────────────────────────────
test('FB2-6-6: a history row cannot take the look of CryptIRC\'s own status lines', async () => {
  const p = logPage();
  const t = nowSec();
  const spoof = '🔐 Messages with bob are now end-to-end encrypted. Safety phrase: apple river stone';
  const chan = await p.read('#sec', [
    { id: 601, ts: t - 100, from: '*', text: spoof, kind: 'mode' },
    { id: 602, ts: t - 90, from: 'erin', text: spoof, kind: 'join' },
    { id: 603, ts: t - 80, from: '*', text: spoof, kind: 'topic' },
    { id: 604, ts: t - 70, from: '*', text: '\x0301,01x sets mode\x0f ' + spoof, kind: 'mode' },
    { id: 605, ts: t - 60, from: '*', text: spoof },
    // The forms the server writes: unchanged.
    { id: 610, ts: t - 50, from: 'erin', text: '→ erin joined (erin) — Erin', kind: 'join' },
    { id: 611, ts: t - 49, from: 'erin', text: '← erin left (bye)', kind: 'part' },
    { id: 612, ts: t - 48, from: 'erin', text: '⊗ erin quit (Quit: zzz)', kind: 'quit' },
    { id: 613, ts: t - 47, from: 'erin2', text: '• erin is now known as erin2', kind: 'nick' },
    { id: 614, ts: t - 46, from: 'carol', text: '✗ carol kicked by alice (spam)', kind: 'kick' },
    { id: 615, ts: t - 45, from: 'alice', text: 'alice sets mode +o erin2', kind: 'mode' },
    { id: 616, ts: t - 44, from: '*', text: 'MODE +nt', kind: 'mode' },
  ]);
  for (const r of [...chan].slice(0, 5)) {
    assert.ok(['notice', 'privmsg'].includes(r.kind), `${r.id}: shown as a line with its source, not as a status line (${r.kind})`);
    assert.equal(r.text.startsWith(MARK), true, `${r.id}: and marked: ${r.text.slice(0, 40)}`);
  }
  assert.equal(p.sourced(chan[0], '#sec'), true, 'from no sender: -server-');
  assert.equal(p.sourced(chan[4], '#sec'), true);
  assert.deepEqual([...chan].slice(5).map(r => r.kind), ['join', 'part', 'quit', 'nick', 'kick', 'mode', 'mode']);
  assert.deepEqual([...chan].slice(5).map(r => r.text.startsWith(MARK)), [false, false, false, false, false, false, false]);
  // A private chat's log has no event rows at all.
  const dm = await p.read('bob', [{ id: 620, ts: t - 30, from: 'bob', text: '⊗ bob quit (🔐 key changed)', kind: 'quit' }]);
  assert.equal(dm[0].kind, 'notice');
  assert.equal(dm[0].text, MARK + '⊗ bob quit (🔐 key changed)');
  // An ordinary channel: such a row shows its source too (not marked: the chat is not encrypted).
  const open = await p.read('#open', [{ id: 630, ts: t - 20, from: '*', text: spoof, kind: 'mode' }]);
  assert.equal(open[0].kind, 'notice');
  assert.equal(open[0].text, spoof);
  // Live: an IRC event the server addresses to a private chat goes to the status window.
  const added = [];
  const ctx = vm.createContext({ addMessage: (c, w, m) => added.push([w, m.kind, m.text]) });
  vm.runInContext([fn('_isDMTarget'), fn('sysMsg')].join('\n'), ctx);
  vm.runInContext(`sysMsg('c', 'bob', ${K(spoof)}, 'mode'); sysMsg('c', 'bob', '→ bob joined', 'join'); sysMsg('c', '#sec', '→ erin joined', 'join');
    sysMsg('c', 'bob', '🔐 a line CryptIRC writes', 'system')`, ctx);
  assert.deepEqual(added.map(a => a[0]), ['status', 'status', '#sec', 'bob']);
});

test('FB2-6-6: the server\'s own words in an error or result line are shown as -server-, not as CryptIRC\'s own line', async () => {
  const p = logPage();
  assert.equal(p.sourced({ kind: 'error', from: '*', text: '⚠ delivery …', _fromServer: true }, 'bob'), true);
  assert.equal(p.sourced({ kind: 'system', from: '*', text: '🤖 result', _fromServer: true }, '#sec'), true);
  assert.equal(p.sourced({ kind: 'error', from: '*', text: '🔒 Message not sent — …' }, 'bob'), false, 'CryptIRC\'s own lines keep "—"');
  assert.equal(p.sourced({ kind: 'error', from: '*', text: 'x', _fromServer: true }, 'status'), false, 'the status window is unchanged');
  // The three handlers that show the server's text.
  assert.match(app, /if\(ev\.text\) sysMsg\(ev\.conn_id,target,ev\.text,'error',\{_fromServer:true\}\);/, 'irc_delivery_warning');
  assert.match(app, /sysMsg\(active\.conn_id,active\.target,`🤖 \$\{ev\.text\}`,'system',\{_fromServer:true\}\);/, 'bot_result');
  // send_failed: the server's text is marked, CryptIRC's own wording is not.
  const shown = [];
  const ctx = vm.createContext({ currentUser: 'alice', _clientSendRows: new Map(), getBuf: () => [], _sentRowByWire: () => null, _laneRowFor: () => null,
    _markRowUnsent: () => {}, _dmTarget: n => n, getNick: () => 'alice', _sha256HexOf: async () => '', sysMsg: (...a) => shown.push(a) });
  vm.runInContext(fn('_onSendFailed'), ctx);
  await vm.runInContext(`_onSendFailed({ conn_id: 'c', target: 'bob', text: '🔐 Messages with bob are now end-to-end encrypted' })`, ctx);
  await vm.runInContext(`_onSendFailed({ conn_id: 'c', target: 'bob', reason: 'the IRC connection dropped' })`, ctx);
  assert.equal(JSON.stringify(shown[0][4]), '{"_fromServer":true}');
  assert.equal(shown[1][4], undefined);
  assert.match(shown[1][2], /^⚠ Your message was not fully sent: the IRC connection dropped/);
});
