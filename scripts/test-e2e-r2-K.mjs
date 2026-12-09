// R2-K: message reactions without any IRC server module. A plaintext reaction IS its readable
// line ("* gh0st hearted bob's "pizza tonight?"", built by the server from the message's text
// and author); which emoji are offered no longer depends on IRC server capabilities.
// Loads static/reactions.js into a vm (no server, no browser).
// Usage: node scripts/test-e2e-r2-K.mjs [path/to/reactions.js]
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(process.argv[2] || new URL('../static/reactions.js', import.meta.url), 'utf8');
const NET = 'net-k';

function fixture({ mode = 'none' } = {}) {
  const frames = [], toasts = [];
  const element = () => ({ addEventListener() {}, querySelectorAll: () => [], querySelector: () => null, append() {}, style: {} });
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto, performance, setTimeout: () => 0, clearTimeout() {},
    document: { ...element(), getElementById: () => null, body: element(), activeElement: null },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    currentUser: 'alice', _wsAuthed: false, ws: {},
    // A network with no reaction capabilities at all: what the server reports today.
    networks: [{ config: { id: NET }, reactions: true }],
    _chanKeyFold: () => s => String(s || '').toLowerCase(),
    _dmTarget: t => t, _e2eRealTarget: t => t, getNick: () => 'alice',
    getBuf: () => [], isIgnored: () => false, _wsReady: () => true,
    showToast: text => toasts.push(text),
    wsend: frame => { frames.push(frame); return true; },
    e2eTargetState: () => ({ mode }),
    encryptionDeviceLocked: () => false,
    e2eEncryptReaction: async () => 'e2r1p:eyJ2IjoyLCJuIjoiQUFBQSIsImMiOiJCQkJCIiwidCI6MX0=',
  });
  context.window = context;
  context.addEventListener = () => {};
  context.matchMedia = () => ({ matches: false });
  context.E2E = { keyReady: true, _lockGen: 1, _serverLocked: false, identityKeys: null, trustStore: {}, dmSessions: {} };
  const run = code => vm.runInContext(code, context);
  run(source);
  run('journalReaction = async () => true;');
  return { run, frames, toasts, context };
}

const row = message => ({ _chatReaction: { message, connId: NET, target: '#pizza' } });

test('every emoji the picker offers is allowed on a network with no reactions module', () => {
  const f = fixture();
  for (const emoji of ['👍', '❤️', '😂', '👎', '🖕', '🦄', '👨‍👩‍👧‍👦', '🇺🇸', '1️⃣', '👍🏽']) {
    assert.equal(f.run(`reactionAllows(${JSON.stringify(NET)}, ${JSON.stringify(emoji)}, false)`), true, emoji);
  }
  for (const bad of ['👍👍', 'ok', '', '👍 ', '🇺🇸🇬🇧']) {
    assert.equal(f.run(`reactionAllows(${JSON.stringify(NET)}, ${JSON.stringify(bad)}, false)`), false, JSON.stringify(bad));
  }
});

test('turning reactions on keeps the counts of every emoji (no capability can withdraw one)', () => {
  const f = fixture();
  const kept = f.run(`(() => {
    const key = reactionKey(${JSON.stringify(NET)}, '#pizza', 'Ref1', false);
    chatReactions.set(key, {connId: ${JSON.stringify(NET)}, encrypted: false, ownOrder: {},
      entries: new Map([['👎', new Map([['bob', 'bob']])], ['🦄', new Map([['carol', 'carol']])]])});
    pendingChatReactions.set('p1', {connId: ${JSON.stringify(NET)}, emoji: '🖕'});
    reactionSupport(${JSON.stringify(NET)}, true);
    const state = chatReactions.get(key);
    return !!state && state.entries.has('👎') && state.entries.has('🦄') && pendingChatReactions.has('p1');
  })()`);
  assert.equal(kept, true);
  assert.equal(f.run(`reactionSupport(${JSON.stringify(NET)}, false); chatReactions.size + pendingChatReactions.size`), 0,
    'a disconnect still clears them');
});

test('a plaintext reaction (add and take back) sends the quoted text and the author, for the readable line', async () => {
  const f = fixture();
  f.context.__row = row({ id: 7, from: 'Bob', text: 'pizza tonight? https://x.org/a.gif', kind: 'privmsg' });
  f.run('reactToMessage(__row, "🦄")');
  await new Promise(resolve => setImmediate(resolve));
  for (let i = 0; i < 20 && !f.frames.length; i++) await new Promise(resolve => setImmediate(resolve));
  const reference = f.run('textReactionRef(' + JSON.stringify(NET) + ', __row._chatReaction.message)');
  assert.deepEqual(JSON.parse(JSON.stringify(f.frames.map(frame => frame.reaction))), [
    { kind: 'plain', reference, emoji: '🦄', remove: false, text: 'pizza tonight? https://x.org/a.gif', author: 'Bob' },
  ]);
  // Our own 🦄 is on it now: the same control takes it back, again with text and author.
  f.run(`chatReactions.set(reactionKey(${JSON.stringify(NET)}, '#pizza', ${JSON.stringify(reference)}, false),
    {connId: ${JSON.stringify(NET)}, encrypted: false, ownOrder: {}, entries: new Map([['🦄', new Map([['', 'alice']])]])});
    pendingChatReactions.clear();`);
  f.run('reactToMessage(__row, "🦄")');
  for (let i = 0; i < 20 && f.frames.length < 2; i++) await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(JSON.parse(JSON.stringify(f.frames[1]?.reaction ?? null)), { kind: 'plain', reference, emoji: '🦄', remove: true,
    text: 'pizza tonight? https://x.org/a.gif', author: 'Bob' });
  assert.equal(f.toasts.length, 0, f.toasts.join(' | '));
});

test('an encrypted chat still sends only the sealed body (no text, no author)', async () => {
  const f = fixture({ mode: 'psk' });
  f.context.__row = row({ id: 8, from: 'Bob', text: 'secret', kind: 'privmsg', encrypted: true, reactionRef: 'a'.repeat(32) });
  f.run('reactToMessage(__row, "🖕")');
  for (let i = 0; i < 20 && !f.frames.length; i++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(f.frames.length, 1);
  const { reaction } = f.frames[0];
  assert.deepEqual(Object.keys(reaction).sort(), ['body', 'kind']);
  assert.equal(reaction.kind, 'sealed');
  assert.match(atob(reaction.body.replace(/-/g, '+').replace(/_/g, '/')), /^e2r1p:/);
});

test('the text reference is the one the server computes (src/reactions.rs text_reference vectors)', () => {
  const f = fixture();
  const ref = (from, kind, text) => f.run(`textReactionRef(${JSON.stringify(NET)}, ${JSON.stringify({ id: 1, from, kind, text })})`);
  assert.equal(ref('bob', 'privmsg', 'pizza tonight?'), 'CRtJD3ViynC5Cv2Z9MRjBt');
  assert.equal(ref('gh0st', 'action', 'waves 👋 at everyone'), 'CRtrG0GRKPlss5zqCHPZyP');
  assert.equal(ref('alice', 'privmsg', '日本語 ok'), 'CRtJDZrjAvBotjAO0nixUm');
});
