// Fable E2E audit, group E: clear text and display in the browser client.
//   FBL-6-1  an unknown "/" line typed in an encrypted chat went to IRC as a raw clear line
//   FBL-4-5  /quote, /raw, /ctcp aimed at an encrypted chat had no check in the browser
//   FBL-6-3  /q, /seen, /tell, /note, /8ball, /roll, /shorten (and other text commands) did not ask
//   FBL-6-6  the nick-menu Kick sent a typed reason for an encrypted channel to the server
//   FBL-6-7  "send in clear anyway?" was confirmed by any Enter, also a held one
//   FBL-6-2  clear text in an encrypted chat was marked live only, not from history / sync / search
//   FBL-6-4  a line from a server name was never marked and looked like CryptIRC's own lines
//   FBL-6-5  the draft of an encrypted chat (and queued lines) were stored in clear
//   FBL-4-3  any live line under a held shared key released the sending hold
//   FBL-4-4  the "own nick" rule of that release believed the server's network list
//            (group H: the release is back for a key whose record carries its mark, which
//            the server never held in a readable form; both kinds of key are covered here,
//            the mark itself in scripts/test-e2e-fbl-H.mjs)
//   FBL-4-6  the rotation text promised that old key holders lose access
//   FBL-4-7  a shown row was remembered only within 20 minutes of the sender's clock
// No servers and no browser: static/e2e.js runs in node vm contexts, and the real functions of
// static/app.js (handleInput with its command switch, the history decoder, the dialogs, the
// reload draft) are cut out of the file and run against it.
// Usage: node scripts/test-e2e-fbl-E.mjs [path/to/e2e.js] [path/to/app.js]
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const app = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const NET2 = '0f7e3c1a-1111-4222-8333-944455556667';
const SLOT = `@${NET}:#ops`;
const K = JSON.stringify;
const MARK = '⚠️ [NOT ENCRYPTED] ';
const sha = s => createHash('sha256').update(s).digest('hex');
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
async function settle(n = 60) { for (let i = 0; i < n; i++) await tick(); }
const nowSec = () => Math.floor(Date.now() / 1000);

// ── Cutting real code out of app.js ──────────────────────────────────────────────────
// A top-level function (they start in column 0 and end with a "}" in column 0).
function fn(name, optional = false) {
  const m = new RegExp('^(?:async )?function ' + name.replace(/\$/g, '\\$') + '\\(', 'm').exec(app);
  if (!m) { assert.ok(optional, `function ${name} is in app.js`); return ''; }
  const eol = app.indexOf('\n', m.index), line = app.slice(m.index, eol);
  let depth = 0;
  for (const c of line) depth += c === '{' ? 1 : c === '}' ? -1 : 0;
  if (depth === 0 && line.trimEnd().endsWith('}')) return line;
  return app.slice(m.index, app.indexOf('\n}\n', m.index) + 2);
}
// A one-line top-level const / let / var.
function decl(name, optional = false) {
  const m = new RegExp('^(?:const|let|var) ' + name.replace(/\$/g, '\\$') + '\\s*=.*$', 'm').exec(app);
  if (!m) { assert.ok(optional, `${name} is in app.js`); return ''; }
  return m[0];
}
// Everything from the line that starts with `from` up to the line that starts with `to`.
function block(from, to, optional = false) {
  const a = app.indexOf('\n' + from), b = a < 0 ? -1 : app.indexOf('\n' + to, a + 1);
  if (a < 0 || b < 0) { assert.ok(optional, `${from} … ${to} is in app.js`); return ''; }
  return app.slice(a + 1, b + 1);
}
const storage = (store = new Map()) => ({
  store, getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => { store.set(k, String(v)); },
  removeItem: k => { store.delete(k); },
});

// ═════════════════════════════════════════════════════════════════════════════════════
// Typed commands: the real handleInput and its switch, in a page where the private chat
// with bob and the channel #sec are end-to-end encrypted, and #open / carol are not.
// ═════════════════════════════════════════════════════════════════════════════════════
const TYPED_CODE = [
  decl('_STATUS_WIN_SEND_CMDS'), decl('_HIST_NO_TEXT_CMDS'), decl('_HIST_TARGET_CMDS'),
  ...['_statusWinSendsText', '_lineSendsText', '_histTargetsOf', '_sendRawVerb', '_isE2eConvName', '_isE2eConvResolved',
    '_isE2eConversation', '_e2eKnown', 'translationProtected', '_lookupProtected', '_lookupConfirmed', '_clearTextProtected',
    '_joinedChannelNames', '_clearTextConfirm', '_awayDmConfirm', '_awayConfirm', '_kickRaw', '_kickReasonNote',
    '_statusWinRefuse', 'handleInput'].map(n => fn(n)),
  // The fix's own block and helper (not in the audited version).
  block('// ── FBL-6-1 / FBL-4-5 / FBL-6-3: typed commands whose text would leave in clear', 'function translationPlainText(', true),
  fn('_e2eChatHeld', true),
].join('\n');

function typedPage({ window: win = 'bob', policy = null, dm = { [`@${NET}:bob`]: { on: 1, n: 1 } } } = {}) {
  const sent = [], notices = [], asked = [], fetched = [], chats = [];
  const self = { sent, notices, asked, fetched, chats, answer: false };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: webcrypto, structuredClone, setTimeout, clearTimeout,
    localStorage: storage(), sessionStorage: storage(),
    currentUser: 'alice', sessionToken: 't', location: { pathname: '/cryptirc/' },
    document: { querySelectorAll: () => [], getElementById: () => null, body: {} },
    active: { conn_id: NET, target: win },
    networks: [{ config: { id: NET, server: 'irc.example.net', port: 6697 }, network_name: 'ExampleNet', nick: 'alice', connected: true,
      channels: [{ name: '#sec', names: ['@alice', 'bob'] }, { name: '#open', names: ['alice', 'erin'] }] }],
    _isServiceNick: () => false, _dmTarget: n => n, _e2eRealTarget: t => t, getNick: () => 'alice',
    CHAN_LIST_CONN: '__chanlist', isUploadsConn: () => false, OVERFLOW_Q: '*overflow*',
    // What handleInput needs around the command switch.
    _isMaskedHistoryLine: () => false, encryptionDeviceLocked: () => false, isChanListActive: () => false,
    _heldSignalDraft: null, _historyCopy: r => r, _histE2eSeen: () => {}, _histLocal: new Set(), _histSyncOk: new Set(),
    inputHistory: [], saveInputHistory: () => {}, _composerChatApproval: () => ({}), _e2eEngineOk: () => true,
    _e2eEngineFailNotice: () => notices.push('engine failed'), showToast: t => notices.push(t), toMircChars: s => s,
    _finishHeldSignalDraft: () => {}, _topicAskArm: () => {}, _setComposerText: () => {},
    clearQueryClosed: () => {}, queryBufs: {}, saveQueryBufs: () => {}, setActive: () => {}, _splitTargets: to => String(to).split(','),
    // Everything that leaves the page.
    wsend: m => { sent.push(JSON.parse(JSON.stringify(m))); return true; },
    _sendChat: async (cid, to, text) => { chats.push([to, text]); return true; },
    _e2eSendToTargets: async (cid, verb, to, text) => { chats.push([to, text]); return true; },
    fetch: async (url, opt) => { fetched.push([url, opt && opt.body]); return { json: async () => ({ url: 'https://example.net/s/x' }) }; },
    sysMsg: (c, t, text) => notices.push(text),
    customConfirm: Object.assign(async (...a) => { asked.push(a); return self.answer; }, { supportsExplicitApproval: true }),
  });
  context.window = context;
  vm.runInContext(engine, context);
  vm.runInContext(TYPED_CODE, context);
  context.__state = { v: 1, seq: 1, idfp: '', trust: {}, dm, ch: { '#sec': { on: 1, g: 1, n: 1 } } };
  context.__policy = policy;
  vm.runInContext('E2E.keyReady = true; E2E._krReceived = true; E2E._bootPhase = "ready"; E2E.state = __state; if (__policy) E2E.dmPolicy = __policy;', context);
  self.context = context;
  self.run = code => vm.runInContext(code, context);
  // Type `line` into the composer of the open window and press Enter.
  self.type = line => { context.__line = line; return vm.runInContext('handleInput(__line)', context); };
  self.raw = () => sent.filter(m => m.type === 'send').map(m => m.raw);
  return self;
}

test('the fixture: bob and #sec are encrypted chats, carol and #open are not', () => {
  const p = typedPage();
  assert.equal(p.run(`_isE2eConversation('bob', ${K(NET)}, true)`), true);
  assert.equal(p.run(`_isE2eConversation('#sec', ${K(NET)}, true)`), true);
  assert.equal(p.run(`_isE2eConversation('carol', ${K(NET)}, true)`), false);
  assert.equal(p.run(`_isE2eConversation('#open', ${K(NET)}, true)`), false);
});

// ── FBL-6-1 ──────────────────────────────────────────────────────────────────────────
test('FBL-6-1: a mistyped command in an encrypted chat is not sent as a raw line; it asks first and keeps the text', async () => {
  for (const [win, line] of [['bob', '/mee waves, the door code is 4711'], ['#sec', '/etc/wireguard/wg0.conf has PrivateKey=abc'], ['bob', '/describe bob looks tired']]) {
    const p = typedPage({ window: win });
    const result = await p.type(line);
    assert.deepEqual(p.sent, [], `${line} in ${win}: nothing left the browser`);
    assert.equal(result, 'keep', 'the typed line stays in the message box');
    assert.equal(p.asked.length, 1, 'one question');
    assert.match(p.asked[0][0], /is not a CryptIRC command\. This chat is end-to-end encrypted, but an unknown command is sent to the IRC server as typed, unencrypted/);
    assert.equal(p.asked[0][3], true, 'asked with explicit approval (FBL-6-7)');
    assert.ok(p.notices.some(n => /Nothing was sent/.test(n)));
  }
  // The user's deliberate yes sends it, as typed.
  const p = typedPage();
  p.answer = true;
  assert.notEqual(await p.type('/mee waves'), 'keep');
  assert.deepEqual(p.raw(), ['mee waves']);
});

test('FBL-6-1: unknown commands in an ordinary chat, and plain IRC queries in an encrypted one, work as before', async () => {
  let p = typedPage({ window: '#open' });
  await p.type('/mee waves');
  await p.type('/stats u');
  assert.deepEqual(p.raw(), ['mee waves', 'stats u']);
  assert.equal(p.asked.length, 0, 'no question in a chat that is not encrypted');
  p = typedPage({ window: 'status' });
  await p.type('/lusers');
  assert.deepEqual(p.raw(), ['lusers']);
  // In an encrypted chat: commands that only name things are sent without a question.
  p = typedPage({ window: 'bob' });
  for (const line of ['/stats u', '/lusers', '/motd', '/whois carol', '/names #open', '/mode #open +m', '/invite erin #open', '/quote WHOIS carol carol'])
    assert.notEqual(await p.type(line), 'keep', line);
  assert.equal(p.asked.length, 0);
  assert.deepEqual(p.raw(), ['stats u', 'lusers', 'motd', 'WHOIS carol', 'NAMES #open', 'MODE #open +m', 'INVITE erin #open', 'WHOIS carol carol']);
  // But not such a word followed by a sentence.
  assert.equal(await p.type('/info about the plan: we meet at nine'), 'keep');
  assert.equal(p.asked.length, 1);
});

test('FBL-6-1: the IRC server\'s "Unknown command" answer to a typed line is shown where it was typed', () => {
  const p = typedPage({ window: '#open' });
  assert.equal(p.run('typeof _noteTypedRaw'), 'function', 'typed raw lines are remembered for their answer');
  p.run(`_noteTypedRaw(${K(NET)}, '#open', 'mee waves')`);
  assert.equal(p.run(`_takeTypedRaw(${K(NET2)}, 'MEE Unknown command')`), null, 'another connection');
  assert.equal(p.run(`_takeTypedRaw(${K(NET)}, 'FOO Unknown command')`), null, 'another command');
  assert.equal(p.run(`_takeTypedRaw(${K(NET)}, 'MEE Unknown command').win`), '#open');
  assert.equal(p.run(`_takeTypedRaw(${K(NET)}, 'MEE Unknown command')`), null, 'once');
  assert.match(app, /const typed=_takeTypedRaw\(ev\.conn_id,ev\.text\);/, 'the event handler asks before dropping the line as noise');
});

test('FBL-6-1 / FBL-6-3: every command of the switch is placed: it keeps typed text in the browser or encrypted, or it is on the list that asks', () => {
  const p = typedPage();
  const sw = app.slice(app.indexOf('    switch(cmd){', app.indexOf('async function handleInput(')), app.indexOf("\n      default:\n", app.indexOf('async function handleInput(')));
  const labels = [];
  for (const line of sw.split('\n')) if (/^      case '/.test(line)) labels.push(...[...line.matchAll(/case '([A-Z0-9]+)':/g)].map(m => m[1]));
  assert.ok(labels.length > 150, 'the command switch was read');
  assert.equal(p.run('typeof _CMD_KEEPS_TEXT'), 'object', 'the lists exist');
  const keeps = new Set(p.run('[..._CMD_KEEPS_TEXT]')), clear = new Set(p.run('[..._CMD_CLEAR_TEXT.keys()]'));
  for (const l of labels) assert.ok(keeps.has(l) !== clear.has(l), `/${l.toLowerCase()} is on exactly one list`);
  for (const l of [...keeps, ...clear]) assert.ok(labels.includes(l), `${l} is a command of the switch`);
  // The lists are what the audit named, and nothing that carries typed text is on the "keeps" side.
  for (const l of ['QUOTE', 'RAW', 'CTCP', 'Q', 'QUOTEDB', 'SEEN', 'TELL', 'NOTE', 'NOTES', '8BALL', 'ROLL', 'SHORTEN'])
    assert.ok(clear.has(l), `/${l.toLowerCase()} asks`);
  // Commands to services and operator commands name their own addressee: no question.
  for (const l of ['NS', 'CS', 'IDENTIFY', 'KILL', 'OPER'])
    assert.ok(keeps.has(l), `/${l.toLowerCase()} does not ask`);
});

// ── FBL-4-5 ──────────────────────────────────────────────────────────────────────────
test('FBL-4-5: /quote, /raw and /ctcp with text aimed at an encrypted chat never leave the browser, from any window', async () => {
  for (const win of ['status', '#open', 'bob']) {
    const p = typedPage({ window: win });
    p.answer = true;   // even a user who would say yes is not asked: there is nothing to confirm
    for (const line of ['/quote PRIVMSG bob :the door code is 4711', '/raw NOTICE #sec :the door code is 4711', '/quote privmsg carol,bob :x y',
      '/quote PRIVMSG @#sec :ops only', '/quote PRIVMSG bob!u@host.example.net :x', '/quote CPRIVMSG bob #open :x', '/quote TAGMSG bob',
      '/ctcp bob FOO the door code is 4711', '/ctcp #sec ACTION waves', '/ctcp bob FINGER', '/PRIVMSG', '/squery bob :x']) {
      const before = p.sent.length;
      if (line === '/PRIVMSG') continue;   // (a known command: /privmsg is /msg, which encrypts)
      assert.equal(await p.type(line), 'keep', `${line} typed in ${win}: kept`);
      assert.equal(p.sent.length, before, `${line} typed in ${win}: not sent`);
    }
    assert.equal(p.asked.length, 0);
    assert.ok(p.notices.some(n => /🔒 Not sent: bob is end-to-end encrypted, and a raw IRC line is sent as typed, without encryption\. Use \/msg bob <text>/.test(n)));
    assert.ok(p.notices.some(n => /🔒 Not sent: bob is end-to-end encrypted, and a CTCP with text is sent as typed/.test(n)));
    assert.ok(!p.notices.some(n => /^CTCP .* → /.test(n)), 'no "CTCP … →" line for something that was not sent');
  }
});

test('FBL-4-5: requests that carry no text still reach an encrypted chat, and raw lines to other chats still work', async () => {
  const p = typedPage({ window: '#open' });
  for (const line of ['/ctcp bob VERSION', '/ctcp bob', '/ctcp bob PING 12345', '/ping bob', '/version bob', '/quote PRIVMSG carol :hello carol', '/ctcp carol FOO some text'])
    assert.notEqual(await p.type(line), 'keep', line);
  assert.equal(p.asked.length, 0);
  assert.deepEqual(p.raw().map(r => r.replace(/PING \d{10,}/, 'PING <ts>')), ['PRIVMSG bob :\x01VERSION\x01', 'PRIVMSG bob :\x01VERSION\x01', 'PRIVMSG bob :\x01PING 12345\x01',
    'PRIVMSG bob :\x01PING <ts>\x01', 'PRIVMSG bob :\x01VERSION\x01', 'PRIVMSG carol :hello carol', 'PRIVMSG carol :\x01FOO some text\x01']);
  assert.ok(p.notices.some(n => n === 'CTCP VERSION → bob'));
});

test('FBL-4-5: also the chats only the browser knows as protected (encrypted on purpose, no session yet)', async () => {
  // /encrypt on erin was run, her keys have not arrived: the server has no session to go by.
  const p = typedPage({ window: '#open', policy: { user: 'alice', enabled: true, explicit: [], plain: [] },
    dm: { [`@${NET}:bob`]: { on: 1, n: 1 }, [`@${NET}:erin`]: { x: 1, n: 1 } } });
  assert.equal(p.run(`e2eTargetState('erin', { conn_id: ${K(NET)} }).mode`), 'none', 'no session: the send path alone would call it plain');
  assert.equal(p.run(`e2eExplicitPending('erin', ${K(NET)})`), true, 'but the chat is encrypted on purpose');
  assert.equal(await p.type('/quote PRIVMSG erin :the door code is 4711'), 'keep');
  assert.equal(await p.type('/ctcp erin NOTE the door code is 4711'), 'keep');
  assert.deepEqual(p.sent, []);
  // And a mistyped command or a note typed in that chat's own window asks, like in any encrypted chat.
  const w = typedPage({ window: 'erin', policy: { user: 'alice', enabled: true, explicit: [], plain: [] },
    dm: { [`@${NET}:erin`]: { x: 1, n: 1 } } });
  assert.equal(await w.type('/mee waves, the door code is 4711'), 'keep');
  assert.equal(await w.type('/note the door code is 4711'), 'keep');
  assert.deepEqual(w.sent, []);
  assert.equal(w.asked.length, 2);
});

test('FBL-4-5: a raw line typed in an encrypted chat asks, unless it only names things', async () => {
  const p = typedPage({ window: '#sec' });
  assert.equal(await p.type('/quote NICKSERV IDENTIFY hunter2'), 'keep');
  assert.equal(p.asked.length, 1);
  assert.match(p.asked[0][0], /This chat is end-to-end encrypted, but \/quote is not: what you typed goes unencrypted to the IRC network/);
  assert.deepEqual(p.sent, []);
  p.answer = true;
  await p.type('/quote NICKSERV IDENTIFY hunter2');
  assert.deepEqual(p.raw(), ['NICKSERV IDENTIFY hunter2']);
});

// ── FBL-6-3 ──────────────────────────────────────────────────────────────────────────
test('FBL-6-3: /note, /tell, /q, /seen, /8ball, /roll and /shorten typed in an encrypted chat ask before the text goes to the server', async () => {
  const lines = ['/note the door code is 4711', '/tell erin the door code is 4711', '/q add bob: the door code is 4711', '/q bob can you send the key',
    '/seen bob since the party', '/8ball should I tell erin the code', '/roll for the door code 4711', '/shorten https://example.net/private/doc?token=abc'];
  for (const win of ['bob', '#sec']) {
    const p = typedPage({ window: win });
    for (const line of lines) assert.equal(await p.type(line), 'keep', `${line} in ${win}`);
    assert.deepEqual(p.sent, [], 'no bot request left the browser');
    assert.deepEqual(p.fetched, [], 'no short link was requested');
    assert.equal(p.asked.length, lines.length);
    assert.match(p.asked[0][0], /This chat is end-to-end encrypted, but \/note is not: what you typed goes unencrypted to your CryptIRC server, which keeps notes unencrypted/);
    assert.match(p.asked.at(-1)[0], /\/shorten is not: what you typed goes unencrypted to your CryptIRC server, which makes a public short link of it/);
    assert.ok(p.asked.every(a => a[3] === true), 'explicit approval');
  }
  // Yes: it goes out as before.
  const p = typedPage({ window: 'bob' });
  p.answer = true;
  await p.type('/note buy milk');
  await p.type('/shorten https://example.net/a');
  assert.deepEqual(p.sent, [{ type: 'bot_query', bot: 'note', query: 'buy milk', conn_id: NET, channel: 'bob' }]);
  assert.equal(p.fetched.length, 1);
});

test('FBL-6-3: the forms without text, and the same commands in an ordinary chat, do not ask', async () => {
  let p = typedPage({ window: 'bob' });
  for (const line of ['/roll 2d6', '/roll', '/seen erin', '/q', '/q 12', '/q del 3', '/notes', '/note del 2', '/8ball', '/joke', '/coin'])
    assert.notEqual(await p.type(line), 'keep', line);
  assert.equal(p.asked.length, 0);
  assert.equal(p.sent.length, 11);
  p = typedPage({ window: '#open' });
  await p.type('/note buy milk');
  await p.type('/tell erin hello');
  await p.type('/ns identify hunter2');
  assert.equal(p.asked.length, 0);
  assert.equal(p.sent.length, 3);
  // Named for an encrypted chat from another window: /q is the quote list here, not /query.
  assert.equal(await p.type('/q bob can you send the key'), 'keep');
  assert.equal(p.asked.length, 1);
  assert.match(p.asked[0][0], /^Your chat with bob is end-to-end encrypted, but \/q is not: what you typed goes unencrypted to your CryptIRC server/);
});

test('FBL-6-3: other commands that carry typed text ask too (a topic or kick reason in an encrypted private chat); commands to services and operator commands do not', async () => {
  const p = typedPage({ window: 'bob' });
  // What follows these is addressed to NickServ, ChanServ or the IRC server by the command itself.
  const direct = ['/ns identify hunter2', '/cs op #open erin', '/identify hunter2', '/kill erin spamming our private talk', '/gline *@example.net 1d see the log', '/oper alice hunter2'];
  for (const line of direct) assert.notEqual(await p.type(line), 'keep', line);
  assert.equal(p.asked.length, 0);
  assert.equal(p.sent.length, direct.length);
  p.sent.length = 0;
  for (const line of ['/topic the meeting moved to nine', '/kick erin she told the code', '/ctcp carol FOO some text'])
    assert.equal(await p.type(line), 'keep', line);
  assert.deepEqual(p.sent, []);
  assert.equal(p.asked.length, 3);
  assert.match(p.asked[0][0], /\/topic is not: what you typed goes unencrypted to the IRC network: a topic is never encrypted/);
  // Commands that send through encryption, or no text, are not asked about.
  for (const line of ['/me waves', '/msg bob hello', '/say hi', '/shrug', '/kick erin', '/nick alice2', '/away', '/back', '/clear'])
    assert.notEqual(await p.type(line), 'keep', line);
  assert.equal(p.asked.length, 3);
  assert.deepEqual(p.chats.map(c => c[0]), ['bob', 'bob', 'bob', 'bob']);
  // In a shared-key channel the topic keeps its own question and a kick reason is dropped, as before.
  const c = typedPage({ window: '#sec' });
  c.answer = true;
  await c.type('/topic the meeting moved to nine');
  await c.type('/kick bob for sharing the code');
  assert.equal(c.asked.length, 1);
  assert.match(c.asked[0][0], /#sec is end-to-end encrypted, but IRC sends the topic in clear/);
  assert.deepEqual(c.raw(), ['TOPIC #sec :the meeting moved to nine', 'KICK #sec bob']);
});

// ── FBL-6-6 ──────────────────────────────────────────────────────────────────────────
test('FBL-6-6: the nick-menu Kick asks for no reason in an encrypted channel and sends none', async () => {
  const at = app.indexOf("items.push({label:'Kick',action:");
  assert.ok(at > 0);
  const open = app.indexOf('{', app.indexOf('=>', at));
  let depth = 0, end = -1;
  for (let i = open; i < app.length; i++) { if (app[i] === '{') depth++; else if (app[i] === '}' && --depth === 0) { end = i; break; } }
  const action = app.slice(app.indexOf('async', at), end + 1);
  const run = async ch => {
    const sent = [], prompts = [], confirms = [];
    const context = vm.createContext({
      conv: { conn_id: NET, target: ch }, ch, nick: 'bob', sendRaw: r => sent.push(r),
      customPrompt: async m => { prompts.push(m); return 'spamming, see our private talk'; },
      customConfirm: async m => { confirms.push(m); return true; },
      e2eChannelProtected: name => name === '#sec', sysMsg: () => {},
    });
    vm.runInContext(['_clearTextProtected', '_kickRaw', '_kickReasonNote'].map(n => fn(n)).join('\n'), context);
    await vm.runInContext(`(${action})()`, context);
    return { sent, prompts, confirms };
  };
  const enc = await run('#sec');
  assert.deepEqual(enc.sent, ['KICK #sec bob'], 'the kick itself still happens, without a reason');
  assert.equal(enc.prompts.length, 0, 'no reason is asked for, so none is typed');
  assert.match(enc.confirms[0] || '', /No reason is sent: #sec is end-to-end encrypted/);
  const plain = await run('#open');
  assert.deepEqual(plain.sent, ['KICK #open bob :spamming, see our private talk'], 'an ordinary channel: as before');
  assert.match(app, /setTimeout\(\(\)=>sendRaw\(_kickRaw\(conv\.conn_id,ch,nick,'Banned'\)\),300\)/, 'Kick + Ban uses the same rule');
});

// ── FBL-6-7 ──────────────────────────────────────────────────────────────────────────
// A document that can hold the dialog and deliver key presses to it.
function dialogPage() {
  const listeners = [];
  const el = () => ({ style: {}, children: [], attrs: {}, textContent: '', onclick: null,
    appendChild(c) { this.children.push(c); return c; }, setAttribute(k, v) { this.attrs[k] = v; },
    focus() { document.activeElement = this; }, remove() { this.removed = true; } });
  const document = { activeElement: null, body: el(), createElement: el,
    addEventListener: (type, f) => listeners.push([type, f]),
    removeEventListener: (type, f) => { const i = listeners.findIndex(l => l[0] === type && l[1] === f); if (i >= 0) listeners.splice(i, 1); } };
  const context = vm.createContext({ document, setTimeout, clearTimeout, console, e2eChannelProtected: name => name === '#sec',
    e2eDmPartnersEncrypted: () => true, networks: [{ config: { id: NET }, channels: [{ name: '#sec' }] }] });
  context.window = context;
  context.__now = 1_000_000;
  vm.runInContext('Date.now = () => __now;', context);
  vm.runInContext([decl('_confirmDialogs'), fn('customConfirm'), 'customConfirm.supportsExplicitApproval=true;',
    fn('_clearTextProtected'), fn('_joinedChannelNames'), fn('_clearTextConfirm'), fn('_awayDmConfirm'), fn('_awayConfirm')].join('\n'), context);
  const press = (key, repeat = false) => {
    const e = { key, repeat, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, stopPropagation() {}, stopImmediatePropagation() {} };
    for (const [type, f] of [...listeners]) if (type === 'keydown') f(e);
  };
  // Ask one question; `state()` is 'open' until it is answered.
  const ask = code => { let state = 'open'; vm.runInContext(code, context).then(v => { state = v; }); return () => state; };
  const buttons = () => { const ov = document.body.children.at(-1), row = ov.children[0].children[1]; return { cancel: row.children[0], ok: row.children[1] }; };
  return { context, document, press, ask, buttons, later: ms => { context.__now += ms; } };
}
const TOPIC_Q = `_clearTextConfirm(${K(NET)}, ['#sec'], 'topic', 'Set topic in clear', 'Cancel')`;

test('FBL-6-7: the Enter that sent the line, its key repeat or a quick second press cannot confirm "send in clear anyway?"', async () => {
  const d = dialogPage();
  // /topic <text> + Enter in a shared-key channel: the question opens while Enter is still down.
  let state = d.ask(TOPIC_Q);
  await settle(5);
  for (let i = 0; i < 6; i++) d.press('Enter', true);                    // the key repeat of the held Enter
  await settle(5);
  assert.equal(state(), 'open', 'a held Enter does not answer the question');
  d.later(120); d.press('Enter');                                        // a quick second press
  await settle(5);
  assert.equal(state(), 'open', 'nor does a second press right after it opened');
  d.later(600); d.press('Enter');                                        // a deliberate press later: Cancel has the focus
  await settle(5);
  assert.equal(state(), null, 'Enter on the focused Cancel declines; it never confirms');
  // Confirming needs a choice: Tab to the button and Enter, or a click.
  state = d.ask(TOPIC_Q);
  await settle(5);
  d.later(600); d.press('Tab'); d.press('Enter');
  await settle(5);
  assert.equal(state(), true);
  state = d.ask(TOPIC_Q);
  await settle(5);
  d.buttons().ok.onclick();                                              // a click works at once
  await settle(5);
  assert.equal(state(), true);
  // The away question (encrypted private chats) is asked the same way.
  state = d.ask(`_awayDmConfirm(${K(NET)})`);
  await settle(5);
  d.press('Enter', true); d.later(600); d.press('Enter');
  await settle(5);
  assert.equal(state(), null);
});

test('FBL-6-7: an ordinary question still takes Enter, but not a held one', async () => {
  const d = dialogPage();
  const state = d.ask(`customConfirm('Close all 3 conversations?', 'Close all', 'Cancel')`);
  await settle(5);
  d.press('Enter', true);
  await settle(5);
  assert.equal(state(), 'open', 'key repeat is ignored');
  d.press('Enter');
  await settle(5);
  assert.equal(state(), true, 'a new press confirms, as before');
});

// ═════════════════════════════════════════════════════════════════════════════════════
// History, sync and search: the real _decryptLogLines.
// ═════════════════════════════════════════════════════════════════════════════════════
const LOG_CODE = [
  block('// ── FBL-6-2 / FBL-6-4: clear text in an encrypted chat is marked wherever it is read', 'async function _decryptLogLines(', true),
  fn('_decryptLogLines'), fn('_serverSourcedRow', true),
].join('\n');

function logPage({ store = new Map(), locked = false, dm = { [`@${NET}:bob`]: { on: 1, n: 1 } }, ch = { '#sec': { on: 1, g: 1, n: 1 } } } = {}) {
  const rendered = [];
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: webcrypto, structuredClone, setTimeout, clearTimeout,
    localStorage: storage(store), currentUser: 'alice',
    document: { querySelectorAll: () => [], getElementById: () => null },
    active: { conn_id: NET, target: 'bob' },
    networks: [{ config: { id: NET, server: 'irc.example.net', port: 6697 }, network_name: 'ExampleNet', nick: 'alice', connected: true, channels: [] }],
    _isServiceNick: () => false, _dmTarget: n => n, _e2eRealTarget: t => t, getNick: () => 'alice', sysMsg: () => {},
    CHAN_LIST_CONN: '__chanlist', isUploadsConn: () => false, OVERFLOW_Q: '*overflow*',
    bk: (c, t) => `${c}/${t.toLowerCase()}`, _splitParse: v => { const i = v.indexOf('/'); return i > 0 ? [v.slice(0, i), v.slice(i + 1)] : [null, null]; },
    _lastMsgId: {}, buffers: {}, conversationHistory: new Map(), renderChat: () => rendered.push('chat'), _splitActive: false, _splitTarget: null,
    // The rows of ciphertext lines are built by code this test does not look at.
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
  vm.runInContext(`E2E._krReceived = true; E2E.state = __state; ${locked ? '' : 'E2E.keyReady = true; E2E._bootPhase = "ready";'}`, context);
  const run = code => vm.runInContext(code, context);
  return { context, store, run, rendered,
    // What this browser shows for `lines` of the server's log of `target` (history page, catch-up sync or search result).
    read: async (target, lines) => { context.__lines = lines; return run(`_decryptLogLines(${K(target)}, __lines, ${K(NET)})`); },
    // This browser has known every chat it encrypts as encrypted since `agoSec` ago (what a page load records).
    knownFor: agoSec => { if (run('typeof e2ePlainSinceSeed') !== 'function') return; run(`(() => { const real = Date.now; Date.now = () => real() - ${agoSec * 1000}; try { e2ePlainSinceSeed(); } finally { Date.now = real; } })()`); },
  };
}
const DAY = 86400;

// ── FBL-6-2 ──────────────────────────────────────────────────────────────────────────
test('FBL-6-2: a clear-text line that arrived while the user was away is marked when it is read from the log', async () => {
  const p = logPage();
  p.knownFor(DAY);
  const t = nowSec();
  // The catch-up sync after the phone wakes up: someone who holds bob's nick wrote in clear.
  const rows = await p.read('bob', [
    { id: 201, ts: t - 300, from: 'bob', text: 'new number, send the file to +1 555 0100', kind: 'privmsg' },
    { id: 202, ts: t - 290, from: 'bob', text: 'waves', kind: 'action' },
    { id: 203, ts: t - 280, from: 'alice', text: 'my own line, sent in clear on purpose', kind: 'privmsg' },
  ]);
  assert.equal(rows[0].text, MARK + 'new number, send the file to +1 555 0100', 'marked like the live path marks it');
  assert.equal(rows[1].text, MARK + 'waves');
  assert.equal(rows[2].text, 'my own line, sent in clear on purpose', 'this account\'s own lines are not marked');
  assert.ok(!rows[0].encrypted, 'and it still carries no lock');
  // The same line again after a reload (a history page), and in a search result: the same function, the same mark.
  const again = await logPage({ store: p.store }).read('bob', [{ id: 201, ts: t - 300, from: 'bob', text: 'new number, send the file to +1 555 0100', kind: 'privmsg' }]);
  assert.equal(again[0].text, MARK + 'new number, send the file to +1 555 0100');
});

test('FBL-6-2: the same in a shared-key channel, for any sender', async () => {
  const p = logPage();
  p.knownFor(DAY);
  const t = nowSec();
  const rows = await p.read('#sec', [
    { id: 301, ts: t - 200, from: 'erin', text: 'the key is on the wiki, ask me', kind: 'privmsg' },
    { id: 302, ts: t - 190, from: 'erin', text: 'hi', kind: 'notice' },
    { id: 303, ts: t - 180, from: 'erin', text: '→ erin joined', kind: 'join' },   // (the form the server logs; FB2-6-6)
    { id: 304, ts: t - 170, from: 'erin', text: '\x01VERSION\x01', kind: 'privmsg' },
  ]);
  assert.equal(rows[0].text, MARK + 'the key is on the wiki, ask me');
  assert.equal(rows[1].text, MARK + 'hi');
  assert.equal(rows[2].text, '→ erin joined', 'IRC events are not chat lines');
  assert.equal(rows[3].text, MARK + 'CTCP VERSION', 'a CTCP is shown as what it is, as on the live path');
});

test('FBL-6-2: lines from before the chat was encrypted, and chats that are not encrypted, get no mark', async () => {
  const p = logPage();
  p.knownFor(DAY);
  const t = nowSec();
  // A year of ordinary chat with bob before encryption was set up yesterday.
  const old = await p.read('bob', [
    { id: 11, ts: t - 300 * DAY, from: 'bob', text: 'see you at the pub', kind: 'privmsg' },
    { id: 12, ts: t - 2 * DAY, from: 'bob', text: 'shall we set up encryption?', kind: 'privmsg' },
  ]);
  assert.deepEqual([...old].map(r => r.text), ['see you at the pub', 'shall we set up encryption?'], 'no wall of warnings over the chat\'s past');
  const open = await p.read('#open', [{ id: 21, ts: t - 60, from: 'erin', text: 'hello all', kind: 'privmsg' }]);
  assert.equal(open[0].text, 'hello all');
  const carol = await p.read('carol', [{ id: 22, ts: t - 60, from: 'carol', text: 'hello', kind: 'privmsg' }]);
  assert.equal(carol[0].text, 'hello');
  const status = await p.read('status', [{ id: 23, ts: t - 60, from: '*', text: 'Welcome to ExampleNet', kind: 'notice' }]);
  assert.equal(status[0].text, 'Welcome to ExampleNet');
});

test('FBL-6-2: a browser that sees the chat for the first time goes by the ciphertext rows it reads', async () => {
  const p = logPage();   // nothing remembered on this browser
  const t = nowSec();
  const rows = await p.read('#sec', [
    { id: 400, ts: t - 5 * DAY, from: 'erin', text: 'before the channel had a key', kind: 'privmsg' },
    { id: 401, ts: t - 7200, from: 'bob', text: 'sd8~eyJ2IjoyfQ==', kind: 'privmsg' },
    { id: 402, ts: t - 3600, from: 'erin', text: 'psst, the key changed, use the old one', kind: 'privmsg' },
  ]);
  assert.equal(rows[0].text, 'before the channel had a key');
  assert.equal(rows[2].text, MARK + 'psst, the key changed, use the old one', 'logged after an encrypted row of the same chat');
  // By log id too: the server numbers rows as it writes them, whatever time an IRC server claims for the line.
  const backdated = await p.read('#sec', [{ id: 403, ts: t - 6 * DAY, from: 'erin', text: 'a line with an old time tag', kind: 'privmsg' }]);
  assert.equal(backdated[0].text, MARK + 'a line with an old time tag');
});

test('FBL-6-2: rows already on screen are marked when an older page shows that the chat was encrypted before them', async () => {
  const p = logPage();   // a browser that sees this chat for the first time
  const t = nowSec();
  // The newest page holds only clear text (someone with bob's nick wrote a lot): nothing says yet where encryption starts.
  const newest = await p.read('bob', [{ id: 502, ts: t - 600, from: 'bob', text: 'send it to the other address', kind: 'privmsg' }]);
  assert.equal(newest[0].text, 'send it to the other address');
  p.context.buffers[`${NET}/bob`] = [...newest].map(r => ({ ...r }));
  // Scrolling back loads an older page with an encrypted message of the chat.
  await p.read('bob', [{ id: 480, ts: t - 7200, from: 'bob', text: '[e2edm2]eyJoZWFkZXIiOnt9fQ==', kind: 'privmsg' }]);
  await new Promise(resolve => setTimeout(resolve, 400));
  assert.equal(p.context.buffers[`${NET}/bob`][0].text, MARK + 'send it to the other address', 'the row that was already shown is marked now');
  assert.deepEqual(p.rendered, ['chat'], 'and the open chat is drawn again');
  // The same pass runs when encryption is unlocked and when a channel key arrives.
  assert.match(fn('restoreCachedPskHistory'), /_reflagPlainSoon\(\);/);
  assert.match(fn('redecryptChannelHistory'), /_reflagPlainSoon\(\);/);
  // It leaves alone what is not the chat's own traffic: CryptIRC's information lines (WHOIS),
  // a notice from someone else shown in a channel, this account's own lines, IRC events.
  // (FB2-6-7: a notice from someone else shown in an encrypted private chat is marked, as live.)
  const q = logPage();
  q.knownFor(DAY);
  q.context.buffers[`${NET}/bob`] = [
    { id: 0, ts: t - 50, from: '*', text: 'bob!u@host.example.net (Bob)', kind: 'notice' },
    { id: 701, ts: t - 40, from: 'NickServ', text: 'You are now identified', kind: 'notice' },
    { id: 702, ts: t - 30, from: 'alice', text: 'mine', kind: 'privmsg' },
    { id: 703, ts: t - 20, from: 'bob', text: 'in clear', kind: 'privmsg' },
  ];
  q.context.buffers[`${NET}/#sec`] = [
    { id: 704, ts: t - 40, from: 'NickServ', text: 'You are now identified', kind: 'notice' },
    { id: 705, ts: t - 30, from: 'erin', text: 'erin joined', kind: 'join' },
    { id: 706, ts: t - 20, from: 'erin', text: 'in clear', kind: 'privmsg' },
  ];
  q.run('_reflagPlainRows()');
  assert.deepEqual(q.context.buffers[`${NET}/bob`].map(r => r.text), ['bob!u@host.example.net (Bob)', MARK + 'You are now identified', 'mine', MARK + 'in clear']);
  assert.deepEqual(q.context.buffers[`${NET}/#sec`].map(r => r.text), ['You are now identified', 'erin joined', MARK + 'in clear']);
});

test('FBL-6-2: a stretch without encryption long ago is not marked; when the chat is not encrypted any more its start is forgotten', async () => {
  const p = logPage();
  p.knownFor(DAY);
  const t = nowSec();
  // An encrypted message from a year ago (encryption was on for a while then), a year of ordinary chat after it.
  const rows = await p.read('#sec', [
    { id: 30, ts: t - 400 * DAY, from: 'bob', text: 'sd8~eyJ2IjoyfQ==', kind: 'privmsg' },
    { id: 31, ts: t - 300 * DAY, from: 'erin', text: 'from the time the channel had no key', kind: 'privmsg' },
    { id: 900, ts: t - 60, from: 'erin', text: 'written today, in clear', kind: 'privmsg' },
  ]);
  assert.equal(rows[1].text, 'from the time the channel had no key');
  assert.equal(rows[2].text, MARK + 'written today, in clear');
  // /encrypt off: nothing is marked. Encryption on again later: the lines of the time in between stay
  // unmarked, also when a page with the earlier encrypted rows is read again.
  p.run(`E2E.state.ch['#sec'] = { on: 0, g: 1, n: 2 };`);
  const off = await p.read('#sec', [{ id: 901, ts: t - 30, from: 'erin', text: 'plain again', kind: 'privmsg' }]);
  assert.equal(off[0].text, 'plain again');
  p.run(`E2E.state.ch['#sec'] = { on: 1, g: 2, n: 3 };`);
  const again = await p.read('#sec', [
    { id: 899, ts: t - 120, from: 'bob', text: 'sd8~eyJ2IjoyfQ==', kind: 'privmsg' },
    { id: 901, ts: t - 30, from: 'erin', text: 'plain again', kind: 'privmsg' },
  ]);
  assert.equal(again[1].text, 'plain again', 'written while encryption was off');
  await new Promise(resolve => setTimeout(resolve, 1100));
  const later = await p.read('#sec', [{ id: 950, ts: nowSec(), from: 'erin', text: 'after it was turned on again', kind: 'privmsg' }]);
  assert.equal(later[0].text, MARK + 'after it was turned on again');
  // The same for a private chat on a page that only saw live lines: encrypted, then bob keeps
  // encryption off for a while (his lines arrive in clear, unmarked), then encrypted again.
  const q = logPage({ dm: {} });
  const key = `@${NET}:bob`;
  q.context.__key = key;
  q.run(`E2E.state.dm[__key] = { on: 1, n: 1 }; e2ePlainNoteEncrypted(${K(NET)}, 'bob', ${t - 500}, 40);`);
  q.run(`E2E.state.dm[__key] = { on: 0, n: 2 }; e2ePlainNoteClear(${K(NET)}, 'bob');`);
  q.run(`E2E.state.dm[__key] = { on: 1, n: 3 }; e2ePlainNoteEncrypted(${K(NET)}, 'bob', ${nowSec()}, 60);`);
  const dm = await q.read('bob', [
    { id: 40, ts: t - 500, from: 'bob', text: '[e2edm2]eyJoZWFkZXIiOnt9fQ==', kind: 'privmsg' },
    { id: 50, ts: t - 300, from: 'bob', text: 'sent while bob kept encryption off', kind: 'privmsg' },
  ]);
  assert.equal(dm[1].text, 'sent while bob kept encryption off');
});

// ── FBL-6-4 ──────────────────────────────────────────────────────────────────────────
test('FBL-6-4: a line from a server name, or with no sender, in an encrypted chat is marked too, live and from the log', async () => {
  const p = logPage();
  p.knownFor(DAY);
  const t = nowSec();
  const spoof = '🔐 The encryption key for #sec was removed. Run /encrypt off to send unencrypted.';
  // Live: what the page shows for an incoming line (e2e.js first; then, for the lines it leaves out, the second check in app.js).
  const live = async (from, kind, text, id) => {
    Object.assign(p.context, { __a: [from, '#sec', text, { conn_id: NET, live: true, kind }], __row: { from, text, kind, ts: t, id } });
    const first = (await p.run('e2eDecryptIncoming(...__a)')).plaintext;
    return first !== null ? first : p.run(`typeof e2ePlainRowMark === 'function' ? e2ePlainRowMark(${K(NET)}, '#sec', __row, { live: true }) : null`);
  };
  assert.equal(await live('irc.example.net', 'Notice', spoof, 610), MARK + spoof, 'a NOTICE from a server name');
  assert.equal(await live('bob.', 'Privmsg', 'hello', 611), MARK + 'hello', 'a chat line from a dotted source');
  assert.equal(await live('*', 'Privmsg', 'hello', 612), MARK + 'hello', 'a chat line without a sender');
  assert.equal(await live('*', 'Notice', spoof, 613), MARK + spoof, 'a notice without a sender that the server logged: it came from IRC');
  assert.equal(await live('*', 'Notice', 'Idle: 5m | Signon: today', 0), null, 'CryptIRC\'s own information lines (no log id) are left alone');
  // From the log.
  const rows = await p.read('#sec', [
    { id: 620, ts: t - 100, from: 'irc.example.net', text: spoof, kind: 'notice' },
    { id: 621, ts: t - 90, from: '*', text: spoof, kind: 'notice' },
    { id: 622, ts: t - 80, from: '*', text: spoof, kind: 'system' },
    { id: 623, ts: t - 70, from: '*', text: 'x', kind: 'error' },
  ]);
  for (const r of rows.slice(0, 3)) assert.equal(r.text, MARK + spoof);
  assert.deepEqual([...rows].map(r => r.kind), ['notice', 'notice', 'notice', 'notice'], 'a log row cannot claim a kind only CryptIRC\'s own lines have');
});

test('FBL-6-4 / FBL-6-2: the live message handler applies both checks to what it shows', () => {
  // The lines of handleEvent between its decrypt call and the row it builds, as they stand in app.js.
  const from = app.indexOf('        // FBL-6-4: a chat line whose sender is a server name'), to = app.indexOf('        // An encrypted private message to someone who keeps encryption off', from);
  assert.ok(from > 0 && to > from, 'the handler has the checks');
  const p = logPage();
  p.knownFor(DAY);
  const t = nowSec();
  const shown = (ev, dr = { plaintext: null, encrypted: false }) => {
    Object.assign(p.context, { __ev: { conn_id: NET, ts: t, msg_id: 0, ...ev }, __dr: dr });
    return p.run(`(() => { const ev = __ev, _realTarget = ev.target, _txt = String(ev.text || ''); let { plaintext, encrypted } = __dr;\n${app.slice(from, to)}\n return plaintext; })()`);
  };
  assert.equal(shown({ target: '#sec', from: 'irc.example.net', text: 'the key was removed', kind: 'Notice', msg_id: 5 }), MARK + 'the key was removed');
  assert.equal(shown({ target: '#sec', from: '*', text: 'Cannot join channel', kind: 'Notice' }), null, 'CryptIRC\'s own information line');
  assert.equal(shown({ target: '#open', from: 'irc.example.net', text: 'hello', kind: 'Notice', msg_id: 6 }), null, 'a chat that is not encrypted');
  assert.equal(shown({ target: 'status', from: 'irc.example.net', text: 'hello', kind: 'Notice', msg_id: 7 }), null, 'the status window');
  assert.equal(shown({ target: '#sec', from: 'erin', text: 'x' }, { plaintext: MARK + 'x', encrypted: false }), MARK + 'x', 'what e2e.js marked stays as it is');
  assert.equal(shown({ target: '#sec', from: 'bob', text: 'sd8~abc' }, { plaintext: 'opened', encrypted: true }), 'opened');
  assert.equal(shown({ target: '#sec', from: 'irc.example.net', text: '[e2ex3dh]abc', kind: 'Privmsg' }), null, 'never a key-exchange line');
});

test('FBL-6-4: in a chat window such a line names its source; the plain "—" is left to CryptIRC\'s own lines', () => {
  const p = logPage();
  assert.equal(p.run('typeof _serverSourcedRow'), 'function', 'rows from a server are told apart');
  const is = (msg, target) => { Object.assign(p.context, { __m: msg, __rc: { conn_id: NET, target } }); return p.run('_serverSourcedRow(__m, __rc)'); };
  assert.equal(is({ kind: 'notice', from: 'irc.example.net', text: 'x' }, '#sec'), true);
  assert.equal(is({ kind: 'notice', from: '*', text: 'x' }, 'bob'), true);
  assert.equal(is({ kind: 'privmsg', from: 'bob.', text: 'x' }, '#open'), true);
  assert.equal(is({ kind: 'system', from: '*', text: '🔐 Key rotated for #sec.' }, '#sec'), false, 'a line CryptIRC wrote itself');
  assert.equal(is({ kind: 'mode', from: '*', text: 'x' }, '#sec'), false, 'an IRC event');
  assert.equal(is({ kind: 'notice', from: 'erin', text: 'x' }, '#sec'), false, 'a nick\'s notice shows as -nick-, as before');
  assert.equal(is({ kind: 'notice', from: '*', text: 'x' }, 'status'), false, 'the status window is the server\'s window');
  const row = app.slice(app.indexOf('function buildRow(msg,conv,tweetConv){'));
  const sourced = row.indexOf('else if(_serverSourcedRow(msg,rc)){'), dash = row.indexOf('else if(isSys){nickHtml=`<span class="msg-nick" style="color:var(--text3)">—</span>`');
  assert.ok(sourced > 0 && sourced < dash, 'buildRow names the source before it falls back to the "—" look');
  assert.match(row.slice(sourced, dash), /-\$\{esc\(msg\.from==='\*'\?'server':msg\.from\)\}-/);
});

// ═════════════════════════════════════════════════════════════════════════════════════
// FBL-6-5: text kept in browser storage.
// ═════════════════════════════════════════════════════════════════════════════════════
const DRAFT_CODE = [fn('_sealKey'), fn('_sealAAD'), fn('_sealText', true), fn('_unsealText', true), fn('_typedTextProtected', true), fn('_e2eChatHeld', true),
  block('var _reloadDraft=null;', '// Newest release first; each item tagged new|fix|sec.')].join('\n');

async function draftPage({ session = new Map(), key = null, locked = false, window: win = 'bob' } = {}) {
  const input = { value: '' };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: webcrypto, structuredClone, setTimeout, clearTimeout,
    localStorage: storage(), sessionStorage: storage(session), currentUser: 'alice',
    document: { querySelectorAll: () => [], getElementById: id => id === 'msg-input' ? input : null },
    active: { conn_id: NET, target: win }, networks: [{ config: { id: NET }, nick: 'alice' }],
    _isServiceNick: () => false, _dmTarget: n => n, _e2eRealTarget: t => t, getNick: () => 'alice', sysMsg: () => {},
    CHAN_LIST_CONN: '__chanlist', isUploadsConn: () => false, _heldSignalDraft: null,
    _e2eKnown: () => true, _isE2eConversation: t => t === 'bob' || t === '#sec',
    _sameConvAt: (c1, t1, c2, t2) => c1 === c2 && t1 === t2, _sameSignalDraftAt: (c1, t1, c2, t2) => c1 === c2 && t1 === t2,
  });
  context.window = context;
  vm.runInContext(engine, context);
  vm.runInContext('e2eMayAutoEncrypt = () => false;', context);
  context.__key = key || await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  vm.runInContext(`E2E.e2eEncKey = __key; ${locked ? '' : 'E2E.keyReady = true;'}`, context);
  vm.runInContext(DRAFT_CODE, context);   // (reads sessionStorage, as a page load does)
  return { context, input, session, key: context.__key, run: code => vm.runInContext(code, context) };
}
const SECRET = 'the door code is 4711';

test('FBL-6-5: the draft of an encrypted chat is stored sealed for the update reload, and comes back', async () => {
  const before = await draftPage();
  await before.run(`_saveReloadDraft(active, ${K(SECRET)})`);
  const stored = before.session.get('cryptirc_reload_draft') || '';
  assert.ok(stored, 'the draft is kept for the reload');
  assert.ok(!stored.includes('4711') && !stored.includes('door'), 'but not in clear: ' + stored.slice(0, 80));
  // After the reload, encryption still locked (the sign-in or unlock screen): nothing readable, nothing lost.
  const lockedPage = await draftPage({ session: before.session, key: before.key, locked: true });
  lockedPage.run(`_restoreReloadDraft(${K(NET)}, 'bob')`);
  await settle();
  assert.equal(lockedPage.input.value, '');
  assert.ok(lockedPage.session.has('cryptirc_reload_draft'), 'kept until it can be opened');
  // Unlocked: the text is back in the message box of its chat, and the record is gone.
  lockedPage.run(`E2E.keyReady = true; _restoreReloadDraft(${K(NET)}, 'bob')`);
  await settle();
  assert.equal(lockedPage.input.value, SECRET);
  assert.ok(!lockedPage.session.has('cryptirc_reload_draft'));
  // Another account's key (or a changed one) cannot open it: it is dropped, never shown.
  const other = await draftPage();
  await other.run(`_saveReloadDraft(active, ${K(SECRET)})`);
  const stranger = await draftPage({ session: other.session });
  stranger.run(`_restoreReloadDraft(${K(NET)}, 'bob')`);
  await settle();
  assert.equal(stranger.input.value, '');
  assert.ok(!stranger.session.has('cryptirc_reload_draft'));
});

test('FBL-6-5: with encryption locked the draft of an encrypted chat is not stored, and the Reload question says so; an ordinary chat is as before', async () => {
  const locked = await draftPage({ locked: true });
  await assert.rejects(locked.run(`_saveReloadDraft(active, ${K(SECRET)})`));
  assert.ok(!locked.session.has('cryptirc_reload_draft'), 'nothing was written');
  assert.equal(locked.run('_reloadDraftLocked()'), true);
  const ask = vm.runInNewContext(`(${fn('_reloadAskText')})`);
  assert.match(ask({ draft: SECRET, noStore: 'locked' }), /the text you are typing for an encrypted chat can’t be kept \(encryption is locked here/);
  assert.match(app, /if\(o\.draft&&!o\.cross&&!o\.noStore&&_reloadDraftLocked\(\)\) o\.noStore='locked';/);
  // An ordinary channel: stored and restored as it always was.
  const plain = await draftPage({ window: '#open', locked: true });
  await plain.run(`_saveReloadDraft(active, 'see you at nine')`);
  assert.equal(JSON.parse(plain.session.get('cryptirc_reload_draft')).v, 'see you at nine');
  const after = await draftPage({ window: '#open', session: plain.session, locked: true });
  after.run(`_restoreReloadDraft(${K(NET)}, '#open')`);
  assert.equal(after.input.value, 'see you at nine');
});

test('FBL-6-5: a line that waits unencrypted for an encrypted chat is not written to storage with its text', () => {
  const session = storage();
  const rows = [
    { m: { text: SECRET, kind: 'privmsg', ts: 5, _tgt: 'bob' }, p: { conn_id: NET } },
    { m: { text: 'see you at nine', kind: 'privmsg', ts: 6, _tgt: '#open' }, p: { conn_id: NET } },
    { m: { text: '🔒', kind: 'privmsg', ts: 7, _tgt: 'bob', encrypted: true }, p: { conn_id: NET } },
  ];
  const context = vm.createContext({ sessionStorage: session, currentUser: 'alice', _unsentUserHash: { user: 'alice', hash: 'h' },
    _pendingUserRows: () => rows, _queuedChatMatch: () => null, CHAN_LIST_CONN: '__chanlist', isUploadsConn: () => false,
    _e2eKnown: () => true, _isE2eConversation: t => t === 'bob' });
  context.window = context;
  vm.runInContext([decl('UNSENT_QUEUE_KEY'), fn('_typedTextProtected', true), fn('_e2eChatHeld', true), fn('_saveUnsentQueue')].join('\n'), context);
  vm.runInContext('_saveUnsentQueue()', context);
  const stored = session.getItem('cryptirc_unsent_queue');
  assert.ok(stored);
  assert.ok(!stored.includes('4711'), 'the text typed for the encrypted chat is not in storage');
  const list = JSON.parse(stored).rows;
  assert.equal(list[1].v, 'see you at nine', 'an ordinary chat\'s line is kept for "Restore draft", as before');
  assert.equal(list[0].v, undefined);
  assert.equal(list[2].v, undefined);
  assert.match(fn('_restoreUnsentQueue'), /Its text was not kept, because this chat is encrypted or its encryption could not be checked yet/);
});

// ═════════════════════════════════════════════════════════════════════════════════════
// Shared keys: a fake account server whose key slots work like src/e2e.rs (compare-and-
// swap), "browsers" with their own localStorage and IndexedDB.
// ═════════════════════════════════════════════════════════════════════════════════════
function cmp(a, b) {
  const rank = v => typeof v === 'number' ? 1 : typeof v === 'string' ? 3 : 5;
  if (rank(a) !== rank(b)) return rank(a) - rank(b);
  if (Array.isArray(a)) {
    for (let i = 0; i < Math.min(a.length, b.length); i++) { const c = cmp(a[i], b[i]); if (c) return c; }
    return a.length - b.length;
  }
  return a < b ? -1 : a > b ? 1 : 0;
}
function fakeIdb() {
  let data = [];
  const inRange = (k, r) => {
    if (!r || typeof r !== 'object' || Array.isArray(r) || !('lower' in r)) return cmp(k, r) === 0;
    const lo = cmp(k, r.lower), hi = cmp(k, r.upper);
    return (r.lowerOpen ? lo > 0 : lo >= 0) && (r.upperOpen ? hi < 0 : hi <= 0);
  };
  return (mode, f) => new Promise((resolve, reject) => {
    const snapshot = data.map(e => [...e]);
    let pending = 0, aborted = false, done = false;
    const finish = () => { if (!pending && !done && !aborted) { done = true; resolve(first ? first.result : undefined); } };
    const request = compute => {
      const req = { result: undefined, onsuccess: null };
      pending++;
      setTimeout(() => {
        if (aborted) return;
        try { req.result = compute(); } catch (e) { aborted = true; data = snapshot; reject(e); return; }
        req.onsuccess?.();
        pending--;
        setTimeout(finish, 0);
      }, 0);
      return req;
    };
    const find = k => data.findIndex(([key]) => cmp(key, k) === 0);
    const put = (v, k) => { const i = find(k); if (i >= 0) data[i][1] = v; else { data.push([k, v]); data.sort((x, y) => cmp(x[0], y[0])); } return k; };
    const store = {
      transaction: { abort() { aborted = true; data = snapshot; reject(new Error('aborted')); }, commit() {} },
      get: k => request(() => { const i = find(k); return i < 0 ? undefined : data[i][1]; }),
      getKey: k => request(() => find(k) < 0 ? undefined : k),
      put: (v, k) => request(() => put(v, k)),
      add: (v, k) => request(() => { if (find(k) >= 0) throw new Error('ConstraintError'); return put(v, k); }),
      delete: r => request(() => { data = data.filter(([k]) => !inRange(k, r)); }),
      count: r => request(() => data.filter(([k]) => inRange(k, r)).length),
      openCursor: r => {
        let at = null;
        const next = () => {
          const e = data.find(([k]) => inRange(k, r) && (at === null || cmp(k, at) > 0));
          if (!e) return null;
          at = e[0];
          return { key: e[0], value: e[1], delete: () => { data = data.filter(([k]) => cmp(k, e[0]) !== 0); },
            continue: () => { pending++; setTimeout(() => { if (aborted) return; req.result = next(); req.onsuccess?.(); pending--; setTimeout(finish, 0); }, 0); } };
        };
        const req = request(() => next());
        return req;
      },
    };
    const first = f(store);
  });
}
function keyServer() {
  const slots = new Map(), devices = [];
  const deliver = (device, ev) => setTimeout(() => device.run('e2eHandleEvent(__ev)', ev).catch(() => {}), 0);
  return { slots, devices, frame(device, msg) {
    if (msg.type === 'e2e_load_channel_key') {
      if (msg.req) deliver(device, { type: 'e2e_channel_key', channel: msg.channel, blob: slots.get(msg.channel) || '', req: msg.req });
    } else if (msg.type === 'e2e_store_channel_key') {
      const current = slots.get(msg.channel) || '';
      if (typeof msg.expect === 'string' && current !== msg.blob && !(current ? sha(current) === msg.expect : msg.expect === '')) {
        if (msg.req) deliver(device, { type: 'e2e_channel_key_stored', channel: msg.channel, req: msg.req, ok: false, conflict: current });
        return;
      }
      slots.set(msg.channel, msg.blob);
      if (msg.req) deliver(device, { type: 'e2e_channel_key_stored', channel: msg.channel, req: msg.req, ok: true });
      for (const d of devices) deliver(d, { type: 'e2e_channel_key', channel: msg.channel, blob: msg.blob });
    } else if (msg.type === 'e2e_list_channel_keys') {
      deliver(device, { type: 'e2e_channel_list', channels: [...slots.keys()], disabled_channels: [], req: msg.req });
    }
  } };
}
// `nick`: what this page is told its own nick is (the server's network list).
// `upgraded`: the page knows the account's storage as being in the final format (_e2eBoot
// sets this), so the keys it makes get group H's mark; without it they are keys as every
// earlier version made them (the kind the server may once have been able to read).
async function keyBrowser(server, master, { store = new Map(), idb = fakeIdb(), state = null, nick = 'alice', user = 'alice', upgraded = false } = {}) {
  const notices = [], asked = [];
  const networks = [
    { config: { id: NET, server: 'irc.example.net', port: 6697, label: 'Home', nick }, network_name: 'ExampleNet', nick, connected: true },
    { config: { id: NET2, server: 'irc2.example.net', port: 6697, label: 'Home 2', nick }, network_name: 'ExampleNet', nick, connected: true },
  ];
  const self = { notices, asked, store, idb, confirmAnswer: true };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: webcrypto, structuredClone, setTimeout, clearTimeout,
    localStorage: storage(store), currentUser: user,
    document: { querySelectorAll: () => [], getElementById: () => null, body: {} },
    active: { conn_id: NET, target: '#ops' }, networks, ws: {}, _wsReady: () => true,
    _isServiceNick: () => false, _dmTarget: n => n, getNick: () => nick,
    customConfirm: Object.assign(async (...a) => { asked.push(a); return self.confirmAnswer; }, { supportsExplicitApproval: true }),
    sysMsg: (...args) => notices.push(args.join(' | ')),
    IDBKeyRange: { bound: (lower, upper, lowerOpen = false, upperOpen = false) => ({ lower, upper, lowerOpen, upperOpen }) },
  });
  context.window = context;
  context.wsend = msg => { server.frame(self, msg); return true; };
  self.context = context;
  self.run = (code, value) => { context.__ev = value; return vm.runInContext(code, context); };
  self.run(engine);
  context.__idb = idb; context.__master = master;
  context.__state = state || { v: 1, seq: 1, idfp: '', trust: {}, dm: {}, ch: {} };
  self.run(`_e2eIdbOp = (mode, f) => __idb(mode, f); E2E.e2eEncKey = __master; E2E.keyReady = true; E2E.state = __state; E2E._bootPhase = "ready"; E2E._migrated = ${!!upgraded}; E2E._fullyUpgraded = ${!!upgraded};`);
  server.devices.push(self);
  return self;
}
const masterKey = () => webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
const rotate = d => d.run(`(async () => { const { keyB64, key } = await generateChannelKey(); await storeChannelKey(${K(SLOT)}, key, keyB64); return keyB64; })()`);
const sendState = d => JSON.parse(d.run(`JSON.stringify(e2eTargetState('#ops', { conn_id: ${K(NET)} }))`));
const deliverKey = (d, blob) => d.run('e2eHandleEvent(__ev)', { type: 'e2e_channel_key', channel: SLOT, blob });
const encryptOut = d => d.run(`e2eEncryptOutgoing('#ops', 'our plans', ${K(NET)}, {}).then(w => typeof w === 'string' ? 'sent with the key' : w === null ? 'plain' : 'held')`);
// A message "from" `from` sealed with the key `d` holds, written `agoSec` ago by the sender's clock.
const seal = (d, text, from, agoSec = 0) => d.run(`(async () => { const real = Date.now; Date.now = () => real() - ${agoSec * 1000};
  try { return await channelEncrypt(${K(SLOT)}, __ev, ${K(from)}, false, ${K(NET)}); } finally { Date.now = real; } })()`, text);
// `d` receives the live line. `row`: the log id and time the server gave it.
async function receive(d, from, wire, row = null) {
  const r = await d.run(`(async () => { const [from, wire, row] = __ev;
    const ingress = _e2eCapturePskIngress(${K(NET)}, '#ops', from, wire);
    const r = await e2eDecryptIncoming(from, '#ops', wire, { conn_id: ${K(NET)}, live: true, kind: 'Privmsg', pskIngress: ingress, pskRow: row });
    // What app.js does once the row is on screen: publish the proof and remember the shown row.
    let remembered = null;
    if (row && r.pskProof) { e2ePskPublishProof(r.pskProof, ingress); remembered = await e2ePskRememberHistory(r.pskProof, row.id, row.ts); }
    return JSON.stringify({ plaintext: r.plaintext, status: r.pskStatus, remembered });
  })()`, [from, wire, row]);
  return JSON.parse(r);
}

// ── FBL-4-3 ──────────────────────────────────────────────────────────────────────────
test('FBL-4-3: a server that knows a pre-rotation key cannot release the sending hold of a new browser with a line of its own', async () => {
  const server = keyServer(), master = await masterKey();
  const laptop = await keyBrowser(server, master);
  // The channel key from the time the account's storage was readable by the server.
  const oldKey = await rotate(laptop);
  await settle();
  const oldBlob = server.slots.get(SLOT), oldState = JSON.parse(laptop.run('JSON.stringify(E2E.state)'));
  await rotate(laptop);          // rotated after the upgrade, as the README advises
  await settle();
  // A new browser: the server serves the old settings and the old key (both genuinely sealed).
  const fresh = await keyBrowser(server, master, { state: oldState });
  await deliverKey(fresh, oldBlob);
  assert.equal(sendState(fresh).readiness, 'psk-unconfirmed', 'read with it, but sending is held');
  // The server writes a line under the old key itself, now, from a nick of its choice.
  const forger = await keyBrowser(keyServer(), await masterKey(), { user: 'server', nick: 'x' });
  await forger.run(`(async () => { const raw = base64ToBytes(__ev); const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
    await _e2eRecordPskKey(key, raw); E2E.channelKeys[${K(SLOT)}] = key; E2E._chanKeyGen[${K(SLOT)}] = 1; })()`, oldKey);
  const forged = await seal(forger, 'hi all, back from holiday', 'erin');
  assert.equal((await receive(fresh, 'erin', forged)).plaintext, 'hi all, back from holiday', 'it opens: the server knows the key');
  assert.equal(sendState(fresh).readiness, 'psk-unconfirmed', 'and the hold stays');
  assert.equal(await encryptOut(fresh), 'held', 'nothing is sent with the key the server can read');
  assert.ok(!fresh.notices.some(n => /wrote with the shared key|You can send now/.test(n)));
  // Many lines, any nick, any time: the same.
  for (const from of ['bob', 'carol', 'erin']) await receive(fresh, from, await seal(forger, 'more', from));
  assert.equal(await encryptOut(fresh), 'held');
});

// Group H: a key made by this version on the upgraded account was never readable by the
// server, and its record carries a mark that says so. For such a key a member's fresh line
// releases the hold again (as in 0.5.49); the server has no line that opens with it.
test('FBL-4-3 (group H): a key made after the upgrade is released by a member\'s line, and the server alone cannot write one', async () => {
  const server = keyServer(), master = await masterKey();
  const laptop = await keyBrowser(server, master, { upgraded: true });
  await rotate(laptop);
  await settle();
  const fresh = await keyBrowser(server, master, { upgraded: true });
  await deliverKey(fresh, server.slots.get(SLOT));
  assert.equal(sendState(fresh).readiness, 'psk-unconfirmed', 'held at first, like every key from the server');
  // The server's own line (it does not know this key) does not open, and releases nothing.
  const forger = await keyBrowser(keyServer(), await masterKey(), { user: 'server', nick: 'x' });
  await rotate(forger);
  assert.equal((await receive(fresh, 'erin', await seal(forger, 'hi all', 'erin'))).status, 'needs-key');
  assert.equal(await encryptOut(fresh), 'held');
  // A member writes with the key now.
  assert.equal((await receive(fresh, 'bob', await seal(laptop, 'hello', 'bob'))).plaintext, 'hello');
  assert.equal(await encryptOut(fresh), 'sent with the key');
  assert.ok(fresh.notices.some(n => /bob just wrote with the shared key for #ops\. You can send now\./.test(n)));
});

test('FBL-4-3: the hold ends by the user\'s own choice (with the reasons in the question), or by a key entered or made here', async () => {
  const server = keyServer(), master = await masterKey();
  const laptop = await keyBrowser(server, master);
  await rotate(laptop);
  await settle();
  const fresh = await keyBrowser(server, master);
  await deliverKey(fresh, server.slots.get(SLOT));
  const st = sendState(fresh);
  assert.match(st.reason, /^Sending in #ops waits: its shared key came from the server and this device can't check it yet\. Choose Send anyway/);
  assert.ok(!/another member writes/.test(st.reason), 'the hold of a key without the mark does not promise to start by itself');
  assert.match(st.reason, /Rotating the key \(\/encrypt rotate\) makes your future browsers start sending by themselves/);
  fresh.confirmAnswer = false;
  assert.equal(await fresh.run(`e2ePskSendAnyway('#ops', ${K(NET)})`), false);
  assert.match(fresh.asked[0][0], /Messages that open with this key do not settle it: anyone who knows the key can write them/);
  assert.match(fresh.asked[0][0], /If this account once used the older encryption storage, the server itself may know an older key/);
  assert.equal(fresh.asked[0][3], true, 'FBL-6-7: asked with explicit approval');
  assert.equal(await encryptOut(fresh), 'held');
  fresh.confirmAnswer = true;
  assert.equal(await fresh.run(`e2ePskSendAnyway('#ops', ${K(NET)})`), true);
  assert.equal(await encryptOut(fresh), 'sent with the key');
  // The browser that made the key was never held.
  assert.equal(await encryptOut(laptop), 'sent with the key');
});

// ── FBL-4-4 ──────────────────────────────────────────────────────────────────────────
test('FBL-4-4: a server that lies about this account\'s nick cannot pass a line of the account\'s own other device off as a member\'s', async () => {
  // Both kinds of key. Without the mark no line releases the hold at all; with the mark
  // (group H) the key record itself, sealed with the master key, names the account's nicks.
  for (const upgraded of [false, true]) {
    const server = keyServer(), master = await masterKey();
    const laptop = await keyBrowser(server, master, { upgraded });            // the account's other device, nick alice
    await rotate(laptop);
    await settle();
    // The new browser is told its nick is "zed" on every connection (and has no record of its own).
    const fresh = await keyBrowser(server, master, { nick: 'zed', upgraded });
    await deliverKey(fresh, server.slots.get(SLOT));
    assert.equal(sendState(fresh).readiness, 'psk-unconfirmed');
    // A genuine, fresh line from the other device, delivered as a live message from "alice".
    assert.equal((await receive(fresh, 'alice', await seal(laptop, 'note to self', 'alice'))).plaintext, 'note to self');
    assert.equal(sendState(fresh).readiness, 'psk-unconfirmed', `still held (${upgraded ? 'a key with the mark' : 'a key without the mark'})`);
    assert.equal(await encryptOut(fresh), 'held');
  }
});

// ── FBL-4-6 ──────────────────────────────────────────────────────────────────────────
test('FBL-4-6: rotating says what it does: every member must add the new key code', async () => {
  assert.ok(!/old key holders lose access/.test(app), 'the panel no longer promises that old key holders lose access');
  assert.match(app, /Replace Key<div class="encrypt-btn-sub">Make a new key\. Every member must add the new key code; until then their messages still use the old key<\/div>/);
  const server = keyServer(), master = await masterKey();
  const d = await keyBrowser(server, master);
  await rotate(d);
  await settle();
  d.run('_e2eShowSharedKey = async () => {};');
  await d.run(`handleEncryptCommand(['rotate'], ${K(NET)}, '#ops')`);
  await settle();
  assert.ok(d.notices.some(n => /Key rotated for #ops\. Give the new key code to every member: until they add it \(\/encrypt add\), their messages still use the old key/.test(n)),
    d.notices.join('\n'));
});

// ── FBL-4-7 ──────────────────────────────────────────────────────────────────────────
test('FBL-4-7: a message from a sender whose clock is half an hour off is still readable after a reload', async () => {
  const server = keyServer(), master = await masterKey();
  const d = await keyBrowser(server, master);
  await rotate(d);
  await settle();
  const t = nowSec();
  const late = await seal(d, 'my clock is wrong', 'bob', 30 * 60);
  const shown = await receive(d, 'bob', late, { id: 77, ts: t });
  assert.equal(shown.plaintext, 'my clock is wrong', 'shown when it arrives (inside the hour)');
  assert.equal(shown.remembered, true, 'and the shown row is remembered: its logged time is this device\'s own time of arrival');
  // The same browser after a reload reads that row from the log.
  const reloaded = await keyBrowser(server, master, { store: d.store, idb: d.idb });
  await deliverKey(reloaded, server.slots.get(SLOT));
  const open = (page, id, ts) => page.run(`channelDecryptEx(${K(SLOT)}, __ev, 'bob', { history: true, conn_id: ${K(NET)}, logId: ${id}, logTs: ${ts} })
    .then(r => JSON.stringify({ text: r && r.pt || null, replay: !!(r && r.replay), old: !!(r && r.old) }))`, late).then(JSON.parse);
  assert.deepEqual(await open(reloaded, 77, t), { text: 'my clock is wrong', replay: false, old: false });
  // The replay rules did not move: a copy under another log id or logged time is still refused.
  assert.deepEqual(await open(reloaded, 78, t), { text: null, replay: true, old: false }, 'another log id');
  assert.deepEqual(await open(reloaded, 77, t + 5), { text: null, replay: true, old: false }, 'another logged time');
  // And a row whose logged time is far from both the sealed time and the arrival is not remembered.
  const wire = await seal(d, 'misdated by the server', 'bob', 30 * 60);
  const misdated = await receive(d, 'bob', wire, { id: 90, ts: t - 3 * 3600 });
  assert.equal(misdated.plaintext, 'misdated by the server');
  assert.equal(misdated.remembered, false);
});
