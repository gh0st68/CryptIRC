// R2-B review fixes (reactions): encrypted reactions fit one IRC line with every emoji the
// picker offers (M2), the plaintext reaction frame carries the whole message text cut only
// between characters (L1), and "❤" / "❤️" are one reaction. The server-side fixes (M1, L2,
// L3, L4) are Rust tests (src/reactions.rs, src/logs.rs, src/irc.rs).
// Offline: static/e2e.js and static/reactions.js run in node vm contexts with disposable
// WebCrypto keys and stubs for the page (no server, browser, network or user data).
// Usage: node scripts/test-e2e-r2fx-B.mjs [path/to/e2e.js] [path/to/reactions.js]
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const REACTIONS = readFileSync(process.argv[3] || new URL('../static/reactions.js', import.meta.url), 'utf8');
const EMOJI_DATA = readFileSync(new URL('../static/emoji-data.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const utf8 = s => Buffer.byteLength(s, 'utf8');

// The room src/reactions.rs privmsg_room leaves for a PRIVMSG's text: 510 bytes minus
// ":nick!user@host PRIVMSG target :" (80 bytes of user@host while ours is unknown).
const room = (nick, userhost, target) => 510 - (1 + nick + 1 + userhost + ' PRIVMSG '.length + target + ' :'.length);
// Long but real names: a 30-character nick, user@host unknown (80) or 10 + 1 + 63, and a
// 50-character channel or a 30-character nick as the target.
const ROOMS = [room(30, 80, 50), room(30, 80, 30), room(30, 74, 50)];

// Every emoji the picker offers (static/emoji-data.js, with each skin tone where it takes one,
// as reactions.js emojiWithTone makes them), longest UTF-8 first.
function pickerEmoji() {
  const ctx = vm.createContext({ window: {} });
  vm.runInContext(EMOJI_DATA, ctx);
  const tones = ['\u{1F3FB}', '\u{1F3FC}', '\u{1F3FD}', '\u{1F3FE}', '\u{1F3FF}'];
  const withTone = (emoji, tone) => { const [first, ...rest] = [...emoji]; if (rest[0] === '\u{FE0F}') rest.shift(); return first + tone + rest.join(''); };
  const all = [];
  for (const [e, , , toned] of ctx.window.CRYPTIRC_EMOJI_DATA.emoji) { all.push(e); if (toned) for (const t of tones) all.push(withTone(e, t)); }
  return all.sort((a, b) => utf8(b) - utf8(a));
}
// What reactions.js sendChatReaction seals for a picker emoji (index -1: the emoji itself).
const sealedPlaintext = emoji => JSON.stringify({ v: 1, ref: 'f'.repeat(32), emoji: -1, e: emoji, remove: 0 });

function engine() {
  const store = new Map();
  const localStorage = { getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) };
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, localStorage, console, currentUser: 'alice', structuredClone,
    setTimeout: () => 0, clearTimeout: () => {}, getNick: () => 'alice', wsend: () => true,
    sysMsg: () => {}, _isServiceNick: () => false, _dmTarget: n => n, updateE2EIndicator: () => {},
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(ENGINE);
  run(`E2E.keyReady = true; E2E.identityReady = true; E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };`);
  context.saveSession = async (nick, session) => { context.E2E.dmSessions[nick] = session; };
  context._e2eWriteDeviceSession = async () => {};
  return { run, context };
}

// A sending and a receiving Signal ratchet on one chain, both with a pinned identity (an
// established, verified chat), the sender far into its chains (long counters on the wire).
async function signalPair(e) {
  const pair = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const dh = b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', pair.publicKey)));
  const ck = b64(rand(32)), identityAD = b64(rand(64));
  e.context.E2E.dmSessions[key('bob')] = { nick: key('bob'), RK: b64(rand(32)), CKs: ck, CKr: null, Ns: 999999, Nr: 0, PN: 999999,
    DHs: { pub: dh, priv: '{}' }, DHr: dh.replace(/^B./, 'BA'), identityAD, skipped: {}, isInitiator: true };
  e.context.E2E.dmSessions[key('alice')] = { nick: key('alice'), RK: b64(rand(32)), CKs: null, CKr: ck, Ns: 0, Nr: 999999, PN: 0,
    DHs: { pub: dh.replace(/^B./, 'BB'), priv: '{}' }, DHr: dh, identityAD, skipped: {}, isInitiator: false };
  for (const nick of ['bob', 'alice']) e.context.E2E.trustStore[key(nick)] = { fingerprint: 'fp' };
  e.context._e2eSessFp = async () => 'fp';
  e.context._e2eSessPinMismatch = () => false;
  // The ratchet lock and multi-tab sync are not under test: seal with bob's chat directly.
  e.context.ratchetEncrypt = (nick, plaintext, reaction) => e.context._e2eEncryptAndCommit(key('bob'), plaintext, reaction, null, null);
}

test('M2: a Signal reaction with the longest picker emoji fits one IRC line, and opens', async () => {
  const emoji = pickerEmoji();
  assert.ok(emoji.length > 3000, 'the picker data loaded');
  const longest = emoji[0];
  assert.ok(utf8(longest) >= 25, `longest picker emoji: ${longest} (${utf8(longest)} bytes)`);
  const e = engine();
  await signalPair(e);
  for (const pick of [longest, '👨‍👩‍👧‍👦', '❤️']) {
    e.context.__pt = sealedPlaintext(pick);
    const wire = await e.run(`e2eEncryptReaction('bob', __pt, ${JSON.stringify(NET)}, 'dm')`);
    assert.match(wire, /^e2r1:[A-Za-z0-9_-]{87}\.\d+\.\d+\.[A-Za-z0-9_-]+$/, 'the compact form');
    for (const r of ROOMS) assert.ok(wire.length <= r, `${pick}: ${wire.length} bytes > room ${r}`);
    // The receiver reads the compact wire back into the envelope and opens it.
    e.context.__wire = wire;
    const env = e.run(`_e2eReactionEnvelope(__wire, E2E_REACTION_DM_PREFIX)`);
    assert.equal(env.h.p, 999999);
    e.context.__env = env;
    assert.equal(await e.run(`_ratchetDecryptInner(${JSON.stringify(key('alice'))}, __env, {reaction: true})`), sealedPlaintext(pick));
    // A changed field does not open (the header is authenticated).
    const forged = wire.replace(/\.(\d+)\./, (_, n) => `.${Number(n) + 1}.`);
    e.context.__env = e.run(`_e2eReactionEnvelope(${JSON.stringify(forged)}, E2E_REACTION_DM_PREFIX)`);
    await assert.rejects(e.run(`_ratchetDecryptInner(${JSON.stringify(key('alice'))}, __env, {reaction: true})`));
  }
  // Older CryptIRC's tag reactions carry the JSON form: still read.
  const env = { h: { d: e.context.E2E.dmSessions[key('bob')].DHs.pub, p: 3, n: 4 }, c: b64(rand(60)) };
  const legacy = 'e2r1:' + btoa(JSON.stringify(env));
  assert.deepEqual(JSON.parse(JSON.stringify(e.run(`_e2eReactionEnvelope(${JSON.stringify(legacy)}, E2E_REACTION_DM_PREFIX)`))), env);
  for (const bad of ['e2r1:AAAA.1.2', 'e2r1:A+B.1.2.CCCC', 'e2r1:AAAA.x.2.CCCC', 'e2r1:AAAA.1.2.CCCC.D', 'e2r1:%%%']) {
    assert.equal(e.run(`_e2eReactionEnvelope(${JSON.stringify(bad)}, E2E_REACTION_DM_PREFIX)`), null, bad);
  }
});

test('M2: a shared-key reaction with the longest picker emoji fits one IRC line, and opens', async () => {
  const e = engine();
  const aes = await webcrypto.subtle.importKey('raw', rand(32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  e.context.__aes = aes;
  e.run(`E2E.channelKeys = { '#vault': __aes }; E2E._chanKeyGen = { '#vault': 1 }; _e2ePskIds.set(__aes, 'kid1');`);
  e.context._e2ePskNetworkName = () => 'testnet';
  e.context._e2ePskKeyCurrent = () => true;
  e.context._e2ePskAdmitLive = async () => 'accepted';
  const longest = pickerEmoji()[0];
  for (const pick of [longest, '👩‍❤️‍💋‍👨', '🔥']) {
    e.context.__pt = sealedPlaintext(pick);
    const wire = await e.run(`channelEncrypt('#vault', __pt, 'bob', true, ${JSON.stringify(NET)})`);
    assert.match(wire, /^e2r1p:[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+\.\d{10}\.[01]$/, 'the compact form');
    for (const r of ROOMS) assert.ok(wire.length <= r, `${pick}: ${wire.length} bytes > room ${r}`);
    e.context.__w = wire;
    const opened = await e.run(`channelDecryptEx('#vault', __w, 'bob', { reaction: true, conn_id: ${JSON.stringify(NET)}, recipient: '#vault' })`);
    assert.equal(opened?.pt, sealedPlaintext(pick));
    assert.equal(opened.verified, true);
    // The older JSON form of the same envelope still opens; a changed time does not.
    const env = e.run(`_e2eReactionEnvelope(__w, E2E_REACTION_PSK_PREFIX)`);
    e.context.__w = 'e2r1p:' + btoa(JSON.stringify(env));
    assert.equal((await e.run(`channelDecryptEx('#vault', __w, 'bob', { reaction: true, conn_id: ${JSON.stringify(NET)}, recipient: '#vault' })`))?.pt,
      sealedPlaintext(pick));
    e.context.__w = wire.replace(/\.(\d{10})\./, (_, t) => `.${Number(t) - 1}.`);
    assert.equal((await e.run(`channelDecryptEx('#vault', __w, 'bob', { reaction: true, conn_id: ${JSON.stringify(NET)}, recipient: '#vault' })`))?.pt,
      undefined);
  }
});

function reactions() {
  const frames = [], toasts = [];
  const element = () => ({ addEventListener() {}, querySelectorAll: () => [], querySelector: () => null, append() {}, style: {} });
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: webcrypto, performance, setTimeout: () => 0, clearTimeout() {},
    document: { ...element(), getElementById: () => null, body: element(), activeElement: null },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    currentUser: 'alice', _wsAuthed: false, ws: {},
    networks: [{ config: { id: NET }, reactions: true }],
    _chanKeyFold: () => s => String(s || '').toLowerCase(),
    _dmTarget: t => t, _e2eRealTarget: t => t, getNick: () => 'alice',
    getBuf: () => [], isIgnored: () => false, _wsReady: () => true,
    showToast: text => toasts.push(text),
    wsend: frame => { frames.push(JSON.parse(JSON.stringify(frame))); return true; },
    e2eTargetState: () => ({ mode: 'none' }), encryptionDeviceLocked: () => false,
  });
  context.window = context;
  context.addEventListener = () => {};
  context.matchMedia = () => ({ matches: false });
  context.E2E = { keyReady: true, _lockGen: 1, _serverLocked: false, identityKeys: null, trustStore: {}, dmSessions: {} };
  const run = code => vm.runInContext(code, context);
  run(REACTIONS);
  run('journalReaction = async () => true;');
  return { run, frames, toasts, context };
}
const row = message => ({ _chatReaction: { message, connId: NET, target: '#pizza' } });
async function react(f, message, emoji) {
  f.context.__row = row(message);
  const before = f.frames.length;
  f.run(`reactToMessage(__row, ${JSON.stringify(emoji)})`);
  for (let i = 0; i < 40 && f.frames.length === before; i++) await new Promise(resolve => setImmediate(resolve));
  return f.frames[before]?.reaction;
}
const loneSurrogate = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

test('L1: the reaction frame carries the whole message text, never half a character', async () => {
  const f = reactions();
  // UTF-16 unit 499 is the first half of an emoji (the old cut at 500 left it alone, and the
  // server refused the whole frame).
  const emojiAt499 = 'a'.repeat(499) + '🦄 tail';
  let sent = await react(f, { id: 1, from: 'Bob', text: emojiAt499, kind: 'privmsg' }, '👍');
  assert.ok(sent, f.toasts.join(' | '));
  assert.ok(!loneSurrogate.test(sent.text), 'no lone surrogate');
  assert.equal(sent.text, emojiAt499, 'the whole text');
  // Links first: receivers quote the words after them; so must the line we send.
  const linksFirst = Array.from({ length: 30 }, (_, i) => `https://example.org/page/${i}`).join(' ') + ' and then the words';
  assert.ok(linksFirst.length > 500);
  sent = await react(f, { id: 2, from: 'Bob', text: linksFirst, kind: 'privmsg' }, '👍');
  assert.equal(sent.text, linksFirst);
  // Anything longer than an IRC line holds is still cut between characters.
  sent = await react(f, { id: 3, from: 'Bob', text: '🦄'.repeat(2000), kind: 'privmsg' }, '👍');
  assert.equal(sent.text, '🦄'.repeat(1024));
  assert.ok(!loneSurrogate.test(sent.text));
});

test('"❤" and "❤️" are one reaction (sent, shown, taken back and restored)', async () => {
  const f = reactions();
  assert.equal(f.run(`canonicalReactionEmoji('❤')`), '❤️');
  assert.equal(f.run(`canonicalReactionEmoji('❤️')`), '❤️');
  assert.equal(f.run(`canonicalReactionEmoji('☝🏽')`), '☝🏽', 'a skin tone already makes the emoji form');
  for (const same of ['👍', '✅', '🦄', '👨‍👩‍👧‍👦', '1️⃣']) assert.equal(f.run(`canonicalReactionEmoji(${JSON.stringify(same)})`), same);
  const message = { id: 4, from: 'Bob', text: 'pizza tonight?', kind: 'privmsg' };
  let sent = await react(f, message, '❤');
  assert.equal(sent.emoji, '❤️', 'sent as the emoji form');
  assert.equal(sent.remove, false);
  // Our own ❤️ is on it: picking "❤" takes it back.
  const reference = sent.reference;
  f.run(`chatReactions.set(reactionKey(${JSON.stringify(NET)}, '#pizza', ${JSON.stringify(reference)}, false),
    {connId: ${JSON.stringify(NET)}, encrypted: false, ownOrder: {}, entries: new Map([['❤️', new Map([['', 'alice']])]])});
    pendingChatReactions.clear();`);
  sent = await react(f, message, '❤');
  assert.deepEqual([sent.emoji, sent.remove], ['❤️', true]);
  // Saved history with both spellings: one chip with both people.
  const merged = f.run(`[...reactionEntryMap([['❤', [['bob', 'Bob']]], ['❤️', [['carol', 'Carol']]], ['👍', [['dave', 'Dave']]]])]
    .map(([e, names]) => [e, [...names.keys()].sort()])`);
  assert.deepEqual(JSON.parse(JSON.stringify(merged)), [['❤️', ['bob', 'carol']], ['👍', ['dave']]]);
});
