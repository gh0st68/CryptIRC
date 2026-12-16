const CHAT_REACTIONS = new Map([
  ['❤️', 'Love'], ['👍', 'Like'], ['😂', 'Haha'], ['🎉', 'Celebrate'],
  ['🔥', 'Fire'], ['👀', 'Watching'], ['✅', 'Got it'], ['🙏', 'Thanks'],
  ['👎', 'Dislike'], ['🖕', 'Middle finger'],
]);
// Existing positions are part of the encrypted reaction format.
const CHAT_REACTION_EMOJI = [...CHAT_REACTIONS.keys()];
const CHAT_MESSAGE_REACTIONS = new Map([['👍', 'Like'], ['👎', 'Dislike'], ['❤️', 'Heart'], ['😂', 'Haha'], ['🖕', 'Middle finger']]);
const reactionAnchors = new Map();
const reactionAnchorTargets = new Map();
const chatReactions = new Map();
const pendingChatReactions = new Map();
const reactionReference = value => typeof value === 'string' && /^[A-Za-z0-9_+.\/-]{1,80}$/.test(value);
const reactionConnection = id => networks.find(network => network.config.id === id);
const reactionEnabled = id => reactionConnection(id)?.reactions === true;
// Exactly one emoji (with its skin tone, ZWJ sequence, flag or keycap), nothing else: the same
// rule as the web server (is_single_emoji).
function reactionEmojiValid(value) {
  if (typeof value !== 'string' || !value || new TextEncoder().encode(value).length > 32) return false;
  const chars = [...value];
  if (chars.length > 10) return false;
  const keycap = value.includes('\u20E3');
  let emoji = 0, afterZwj = false, flagHalf = false;
  for (const ch of chars) {
    const c = ch.codePointAt(0);
    const joiner = c === 0xFE0F || c === 0x200D || c === 0x20E3 || (c >= 0xE0020 && c <= 0xE007F) || (c >= 0x1F3FB && c <= 0x1F3FF);
    const ascii = keycap && /^[0-9#*]$/.test(ch);
    const pictograph = !joiner && (c === 0xA9 || c === 0xAE || c === 0x203C || c === 0x2049 || c === 0x2122 || c === 0x2139 ||
      (c >= 0x2194 && c <= 0x21AA) || (c >= 0x231A && c <= 0x23FF) || c === 0x24C2 || (c >= 0x25AA && c <= 0x27BF) ||
      c === 0x2934 || c === 0x2935 || (c >= 0x2B05 && c <= 0x2B55) || c === 0x3030 || c === 0x303D || c === 0x3297 ||
      c === 0x3299 || (c >= 0x1F000 && c <= 0x1FAFF));
    if (!joiner && !ascii && !pictograph) return false;
    if (pictograph || ascii) {
      const indicator = c >= 0x1F1E6 && c <= 0x1F1FF;
      if (indicator && flagHalf) flagHalf = false;
      else { flagHalf = indicator; if (!afterZwj) emoji++; }
    }
    afterZwj = c === 0x200D;
  }
  return emoji === 1;
}
const isReactionEmoji = emoji => CHAT_REACTIONS.has(emoji) || reactionEmojiValid(emoji);
// Emoji whose plain character shows as text unless U+FE0F follows ("❤" vs "❤️"): one
// reaction either way, kept in the emoji form (the same table as src/reactions.rs
// canonical_emoji). Skin tones already make the emoji form ("☝🏽").
const TEXT_DEFAULT_EMOJI = new Set([...'\u203C\u2049\u2600\u2618\u261D\u2620\u2639\u263A\u2665\u267B\u26A0\u2708\u270C\u270D\u2714\u2744\u2763\u2764']);
function canonicalReactionEmoji(emoji) {
  if (typeof emoji !== 'string') return emoji;
  const chars = [...emoji];
  let out = '';
  chars.forEach((ch,i) => {
    out += ch;
    const next = chars[i+1]?.codePointAt(0) ?? 0;
    if (TEXT_DEFAULT_EMOJI.has(ch) && next !== 0xFE0F && !(next >= 0x1F3FB && next <= 0x1F3FF)) out += '\uFE0F';
  });
  return out !== emoji && reactionEmojiValid(out) ? out : emoji;
}
// At most this many different emoji are shown on one message (like Discord's 20), chosen by one
// rule from the message's state (renderReactionRow). The state keeps more (up to
// REACTION_ORDER_KINDS_MAX), so one that comes while 20 are shown is there when one of those goes
// — whatever order a catch-up brings them in (codex-rx34/35).
const REACTION_KINDS_MAX = 20;
// The newest change of each emoji on one message (removals too) is remembered for this many
// different emoji — apart from the 20 shown, so a change is never undone by an older copy (the
// chat's shared record catching up) after 20 other emoji came and went (codex-rx33). Past it,
// the emoji changed longest ago is forgotten.
const REACTION_ORDER_KINDS_MAX = 256;
// Longest message text sent with a plaintext reaction (characters): more than any IRC line holds.
const REACTION_TEXT_MAX = 1024;
// Every emoji the picker offers, on every network: a plaintext reaction is a readable line
// ("* gh0st hearted bob's "pizza""), an encrypted one ciphertext, so no IRC server module
// has a say in which emoji are allowed.
const reactionAllows = (id, emoji, encrypted = false) => isReactionEmoji(emoji);
// A reaction's name: the original set's labels, or the picker data's names once loaded.
const reactionLabel = emoji => CHAT_REACTIONS.get(emoji) || emojiPickerName(emoji) || emoji;
// The network's case rule as the server announced it (its state snapshot, the rule it names a
// chat's reaction record by), else what this page saw, else RFC1459 (codex-rx12: never a default
// when the server has told us — on an ASCII network #a[b] and #a{b} are two chats).
function reactionCaseFold(id) {
  const cm = typeof networks !== 'undefined' && Array.isArray(networks) ? networks.find(n=>n?.config?.id === id)?.casemapping : null;
  if (typeof cm === 'string' && cm.trim()) {
    const t = cm.trim().toLowerCase();
    if (t === 'rfc1459' && typeof _ircFold === 'function') return _ircFold;
    if ((t === 'strict-rfc1459' || t === 'rfc1459-strict') && typeof _ircFoldStrict === 'function') return _ircFoldStrict;
    if (t !== 'rfc1459' && t !== 'strict-rfc1459' && t !== 'rfc1459-strict') return s=>String(s || '').toLowerCase();
  }
  return _chanKeyFold(id);
}
// The network's case rule by the same reading (rfc1459, strict-rfc1459 or ascii: what the server
// reads any other CASEMAPPING as, ircproto CaseMapping::from_token).
function reactionCaseRule(id) {
  const rule = value => {
    const t = typeof value === 'string' ? value.trim().toLowerCase() : '';
    return !t ? '' : t === 'rfc1459' ? 'rfc1459' : t === 'strict-rfc1459' || t === 'rfc1459-strict' ? 'strict-rfc1459' : 'ascii';
  };
  const told = rule(typeof networks !== 'undefined' && Array.isArray(networks) ? networks.find(n=>n?.config?.id === id)?.casemapping : null);
  if (told) return told;
  try { return rule(typeof _isupport !== 'undefined' ? _isupport[id]?.casemapping : null) || 'rfc1459'; } catch (_) { return 'rfc1459'; }
}
// A chat's name folded as its reaction record is named, as the server names it (src/e2e.rs
// record_fold): by the network's rule exactly — ASCII letters, and the punctuation RFC1459 and
// strict-rfc1459 pair up — and no other letter (codex-rx13: on an ASCII network `#Ä` and `#ä`
// are two channels, with two records).
function sealedRecordFold(id,name) {
  const rule = reactionCaseRule(id);
  const pairs = rule === 'ascii' ? {} : rule === 'strict-rfc1459' ? {'[':'{',']':'}','\\':'|'} : {'[':'{',']':'}','\\':'|','~':'^'};
  return String(name || '').replace(/[A-Z\[\]\\~]/g,c=>pairs[c] || (c >= 'A' && c <= 'Z' ? String.fromCharCode(c.charCodeAt(0) + 32) : c));
}
const reactionFold = (id, target) => reactionCaseFold(id)(target);
const reactionKey = (id, target, reference, encrypted) => JSON.stringify([id, reactionFold(id,target), reference, encrypted]);
const reactionAnchorKey = (id, msgId) => `${id}/${msgId}`;
// IRC msgids kept per chat: the newest messages', plus a few history pages.
const REACTION_ANCHORS_PER_CHAT = 1024;
// Older messages have no IRC msgid to react to. Every CryptIRC client derives the same
// reference from the sender and text instead: "CRt" + 19 base62 characters, the shape of a
// msgid so the IRC server relays it in +reply (src/reactions.rs is_text_reference).
const TEXT_REACTION_PREFIX = 'CRt';
const isTextReactionRef = value => typeof value === 'string' && /^CRt[A-Za-z0-9]{19}$/.test(value);
function textReactionRef(connId,message) {
  if (!message || message.encrypted === true || !['privmsg','action'].includes(message.kind) ||
      typeof message.text !== 'string' || !message.text.trim() || !message.from) return null;
  const input = `${reactionFold(connId,message.from)}\n${message.kind}\n${message.text}`;
  // cyrb128: a fast, fixed 128-bit string hash (identical on every client; not a secret).
  let h1=1779033703,h2=3144134277,h3=1013904242,h4=2773480762;
  for (let i=0,k; i<input.length; i++) {
    k=input.charCodeAt(i);
    h1=h2^Math.imul(h1^k,597399067); h2=h3^Math.imul(h2^k,2869860233);
    h3=h4^Math.imul(h3^k,951274213); h4=h1^Math.imul(h4^k,2716044179);
  }
  h1=Math.imul(h3^(h1>>>18),597399067); h2=Math.imul(h4^(h2>>>22),2869860233);
  h3=Math.imul(h1^(h3>>>17),951274213); h4=Math.imul(h2^(h4>>>19),2716044179);
  h1^=(h2^h3^h4); h2^=h1; h3^=h1; h4^=h1;
  let n=(BigInt(h1>>>0)<<96n)|(BigInt(h2>>>0)<<64n)|(BigInt(h3>>>0)<<32n)|BigInt(h4>>>0);
  const digits='0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
  let out='';
  for (let i=0; i<19; i++) { out+=digits[Number(n%62n)]; n/=62n; }
  return TEXT_REACTION_PREFIX+out;
}
const encryptedReactionReference = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const REACTION_HISTORY_LIMIT = 512;
const REACTION_RECEIPT_LIMIT = 64;
const reactionHistory = new Map();
const reactionHistoryQueues = new Map();

function reactionHistoryKey(connId,target,msgId) {
  return JSON.stringify([connId,reactionFold(connId,target),msgId]);
}

function reactionHistorySlot(encrypted) {
  return ['chat-reactions-v1',currentUser,encrypted ? 'sealed' : 'plain'];
}

const reactionReceiptKey = id => 'receipt:'+id;
const reactionReceiptId = key => typeof key === 'string' && /^receipt:[a-f0-9-]{36}$/.test(key) ? key.slice(8) : null;

async function readReactionHistory(slot,master) {
  const data = await _e2eIdbOp('readonly',store=>store.get(slot),2000);
  if (!data) return new Map();
  if (!master) return new Map(data);
  const aad = _e2eBlobAAD('chat-reactions-v1\n'+slot[1]);
  const bytes = await _e2eGcmDec(master,data,aad);
  try { return new Map(JSON.parse(new TextDecoder().decode(bytes))); }
  finally { bytes.fill(0); }
}

function refreshReactionHistoryRows() {
  for (const network of networks) if (network.reactions) refreshReactionRows(network.config.id);
}

function loadReactionHistory(encrypted) {
  if (!currentUser || !_wsAuthed || typeof _e2eIdbOp !== 'function') return null;
  const master = encrypted ? window.E2E?.e2eEncKey : null;
  if (encrypted && (!master || !E2E.keyReady)) return null;
  const prior = reactionHistory.get(encrypted);
  if (prior?.user === currentUser && prior.master === master) return prior;
  const slot = reactionHistorySlot(encrypted);
  const cache = {user:currentUser,master,records:new Map()};
  reactionHistory.set(encrypted,cache);
  cache.ready = readReactionHistory(slot,master).then(async records=>{
    if (reactionHistory.get(encrypted) !== cache || currentUser !== cache.user) return;
    if (encrypted && (!E2E.keyReady || E2E.e2eEncKey !== master)) return;
    cache.records = records;
    // (Clear History requests kept while locked are carried out before anything is used.)
    if (encrypted && typeof applySealedClears === 'function') await applySealedClears(cache);
    refreshReactionHistoryRows();
  }).catch(()=>{ if (reactionHistory.get(encrypted) === cache) reactionHistory.delete(encrypted); });
  return cache;
}

function storedReaction(connId,target,msgId,encrypted) {
  const record = loadReactionHistory(encrypted)?.records.get(reactionHistoryKey(connId,target,msgId));
  if (!record || !Array.isArray(record.entries) || (encrypted ? !encryptedReactionReference(record.reference) :
      !reactionReference(record.anchor) || record.reference !== record.anchor)) return null;
  return record;
}

function updateReactionHistory(slot, master, change, clear = false, publicationCurrent = null) {
  const lane = JSON.stringify(slot);
  const encrypted = slot[2] === 'sealed';
  const current = () => currentUser === slot[1] && (!master || window.E2E?.e2eEncKey === master) &&
    (!publicationCurrent || publicationCurrent());
  const task = (reactionHistoryQueues.get(lane) || Promise.resolve()).then(()=>_e2eXLock('chat-reaction-history:'+slot[2],async()=>{
    if (!current()) return false;
    // (Locked: nothing of the encrypted store is read or written — never dropped for a change of
    // one chat; forgetSavedReactions keeps a request for the next unlock instead.)
    if (encrypted && !master && !clear) return false;
    if (clear) {
      await _e2eIdbOp('readwrite',store=>store.delete(slot),2000);
      return true;
    }
    // A failed read is not an empty store. Leave earlier reactions intact.
    const records = await readReactionHistory(slot,master);
    if (!current() || change(records) === false) return false;
    const receipts=[],history=[];
    // Reopen may be days after the IRC server confirmed the click. Keep the
    // outstanding actions bounded by count independently of time spent away.
    for (const key of records.keys()) {
      // (The record of encrypted reactions applied, and results waiting for the server, are
      // never given up with ordinary history: they have bounds of their own.)
      if (typeof sealedKeptRecord === 'function' && sealedKeptRecord(key)) continue;
      if (!reactionReceiptId(key)) history.push(key);
      else receipts.push(key);
    }
    for (const key of receipts.slice(0,Math.max(0,receipts.length-REACTION_RECEIPT_LIMIT))) records.delete(key);
    for (const key of history.slice(0,Math.max(0,history.length-REACTION_HISTORY_LIMIT))) records.delete(key);
    let contents = [...records];
    if (master) {
      const plain = new TextEncoder().encode(JSON.stringify(contents));
      try { contents = await _e2eGcmEnc(master,plain,_e2eBlobAAD('chat-reactions-v1\n'+slot[1])); }
      finally { plain.fill(0); }
    }
    if (!current()) return false;
    let skipped=false;
    await _e2eIdbOp('readwrite',store=>current() ? (contents.length ? store.put(contents,slot) : store.delete(slot)) : (skipped=true,null),2000);
    if (skipped) return false;
    const cache = reactionHistory.get(encrypted);
    if (current() && cache?.user === slot[1] && cache.master === master) cache.records = records;
    return current();
  })).catch(()=>false);
  reactionHistoryQueues.set(lane,task);
  void task.then(()=>{ if (reactionHistoryQueues.get(lane) === task) reactionHistoryQueues.delete(lane); });
  return task;
}

function forgetSavedReactions(connId,target,mark = null) {
  if (!currentUser || typeof _e2eIdbOp !== 'function') return;
  // The network's console has no reactions: clearing it leaves the private chat with the user
  // named "status" (its own window, cleared by its own name) alone (codex-rx9).
  if (connId && target === 'status') return;
  // A Clear History with its mark (the server's log position): only what is at or below it goes;
  // what came after the clear stays. (Clear All Data with its mark: every chat, alike.)
  if (connId && Number.isSafeInteger(mark)) { forgetSavedReactionsUpTo(connId,target,mark); return; }
  if (!connId && Number.isSafeInteger(mark)) { forgetAllSavedReactionsUpTo(mark); return; }
  // The user "status"'s chat is kept under its query window's name.
  const scopes = !connId ? [''] : [...new Set([target,sealedBufTarget(target)])].map(name=>JSON.stringify([connId,reactionFold(connId,name)]).slice(0,-1)+',');
  const inScope = key => scopes.some(scope=>!scope || key.startsWith(scope));
  for (const key of chatReactions.keys()) if (inScope(key)) chatReactions.delete(key);
  // Encrypted reactions waiting here, their results (also those in the outbox, and the work on
  // them under way: it is dropped, see sealedEpoch) and this page's positions go too.
  const chat = connId ? JSON.stringify([connId,reactionFold(connId,sealedBufTarget(target))]) : null;
  for (const [, asked] of chat ? [[chat,sealedAsked.get(chat)]] : sealedAsked) if (asked) clearTimeout(asked.timer);
  for (const map of [sealedRows,sealedFailed,sealedBusy,sealedMore,sealedInstalled,sealedLive,sealedAsked,sealedAnswerFrom,sealedFull,sealedAnswerStarts,sealedFailedRows]) {
    if (chat) map.delete(chat); else map.clear();
  }
  if (chat) sealedEpochs.set(chat,(sealedEpochs.get(chat) || 0) + 1); else sealedEpochAll++;
  // This page's copy of the chat's shared record goes too (the server removed the record
  // itself, with the chat's history, and keeps the clear's mark: design 8).
  if (connId && typeof sealedRecordName === 'function') {
    void sealedRecordName(connId,target).then(name=>{ sealedRecords.delete(name); }).catch(()=>{});
  } else if (!connId) sealedRecords.clear();
  if (!connId) sealedPositions.clear();
  else for (const name of [target,sealedBufTarget(target)]) sealedPositions.delete(`${connId}/${String(name).toLowerCase()}`);
  // Encryption locked here: this chat's encrypted records go at the next unlock (a request is
  // kept meanwhile); nothing else of the store is touched (invariant 8).
  if (connId && !window.E2E?.e2eEncKey && typeof requestSealedClear === 'function') void requestSealedClear(scopes);
  for (const encrypted of [false,true]) {
    if (encrypted && connId && !window.E2E?.e2eEncKey) continue;
    const remove = records=>{
      for (const [key,entry] of records) {
        const row = reactionReceiptId(key) ? reactionHistoryKey(entry.connId,entry.target,entry.msgId) : key;
        if (inScope(row)) records.delete(key);
      }
      // (Our own changes of the chat still waiting for its shared record go too.)
      const share = records.get(SEALED_SHARE_KEY);
      if (Array.isArray(share)) {
        const left = share.filter(e=>!inScope(JSON.stringify([e?.connId,reactionFold(e?.connId,e?.target || '')]).slice(0,-1)+','));
        records.delete(SEALED_SHARE_KEY);
        if (left.length) records.set(SEALED_SHARE_KEY,left);
      }
    };
    const cache = reactionHistory.get(encrypted);
    if (cache) remove(cache.records);
    updateReactionHistory(reactionHistorySlot(encrypted),encrypted ? window.E2E?.e2eEncKey : null,remove,!connId);
  }
}

function forgetSavedReactionsUpTo(connId,target,mark) {
  const scope = JSON.stringify([connId,reactionFold(connId,sealedBufTarget(target))]).slice(0,-1)+',';
  for (const key of [...chatReactions.keys()]) if (key.startsWith(scope)) chatReactions.delete(key);
  if (typeof sealedRecordName === 'function') void sealedRecordName(connId,target).then(name=>{ sealedRecords.delete(name); }).catch(()=>{});
  // Encrypted: as a browser that reads the newer mark from the record (sealedPurgeCleared); while
  // locked, the chat's encrypted records go at the next unlock (they all predate the clear).
  if (window.E2E?.e2eEncKey) void sealedPurgeCleared(connId,target,mark);
  // (With its position: what came after the clear — saved meanwhile by another tab, or waiting
  // to be passed on — stays, codex-rx34.)
  else if (typeof requestSealedClear === 'function') void requestSealedClear([scope],mark);
  const remove = records=>{
    for (const [key] of [...records]) {
      if (!key.startsWith(scope)) continue;
      let id;
      try { id = JSON.parse(key)[2]; } catch (_) { continue; }
      if (Number.isSafeInteger(id) && id <= mark) records.delete(key);
    }
  };
  const cache = reactionHistory.get(false);
  if (cache) remove(cache.records);
  updateReactionHistory(reactionHistorySlot(false),null,remove,false);
}

// Clear All Data with its mark (codex-rx11): every chat's kept reactions at or below it go —
// saved chips, send and pending entries, done rows, rows waiting here — and what came after stays.
function forgetAllSavedReactionsUpTo(mark) {
  chatReactions.clear();
  sealedRecords.clear();
  sealedEpochAll++;
  for (const map of [sealedRows,sealedFailedRows]) for (const [key,rows] of map) {
    for (const id of [...rows.keys()]) if (id <= mark) rows.delete(id);
    if (!rows.size) map.delete(key);
  }
  for (const encrypted of [false,true]) {
    if (encrypted && !window.E2E?.e2eEncKey) {
      // (Locked: nothing newer can have been saved in it meanwhile — it goes whole, as before.)
      updateReactionHistory(reactionHistorySlot(true),null,()=>{},true);
      continue;
    }
    const remove = records=>{
      for (const [key,entry] of [...records]) {
        if (reactionReceiptId(key)) { if (!(entry?.msgId > mark)) records.delete(key); continue; }
        if (key === SEALED_SHARE_KEY) {
          const left = (Array.isArray(entry) ? entry : []).filter(e=>e?.id > 0 ? e.id > mark : (e?.row || 0) > mark);
          records.delete(key);
          if (left.length) records.set(key,left);
          continue;
        }
        let id;
        try { id = JSON.parse(key)?.[2]; } catch (_) { continue; }
        if (Number.isSafeInteger(id) ? id <= mark : id === 'sealed-wait') records.delete(key);
        else if (id === 'sealed-done') { records.delete(key); const left = (entry || []).filter(r=>r > mark); if (left.length) records.set(key,left); }
      }
    };
    const cache = reactionHistory.get(encrypted);
    if (cache) remove(cache.records);
    updateReactionHistory(reactionHistorySlot(encrypted),encrypted ? window.E2E?.e2eEncKey : null,remove,false);
  }
}

async function hashChatReactionReference(wire) {
  if (!/^(?:sd8~|\[e2edm2\])/.test(wire)) return null;
  try {
    const hash = await crypto.subtle.digest('SHA-256',new TextEncoder().encode(wire));
    return Array.from(new Uint8Array(hash,0,16), byte=>byte.toString(16).padStart(2,'0')).join('');
  } catch (_) { return null; }
}

function rememberReactionAnchor({conn_id, target, msg_id, reference}) {
  if (!reactionEnabled(conn_id) || !msg_id || !reactionReference(reference)) return;
  target = _dmTarget(target);
  const targetKey = JSON.stringify([conn_id,reactionFold(conn_id,target)]);
  const group = reactionAnchorTargets.get(targetKey) || {connId:conn_id,target,ids:new Map()};
  reactionAnchorTargets.delete(targetKey);
  reactionAnchorTargets.set(targetKey,group);
  if (reactionAnchorTargets.size > 48) {
    const [oldKey, oldGroup] = reactionAnchorTargets.entries().next().value;
    reactionAnchorTargets.delete(oldKey);
    for (const id of oldGroup.ids.values()) reactionAnchors.delete(reactionAnchorKey(oldGroup.connId,id));
    refreshReactionRows(oldGroup.connId,oldGroup.target);
  }
  // Full: the OLDEST message goes (log ids grow with time), not the one learnt first. An older
  // history page used to push out the newest messages' msgids; reacting to one of those then
  // named it by its text reference, which the server could take for a different message.
  if (!group.ids.has(reference) && group.ids.size >= REACTION_ANCHORS_PER_CHAT) {
    let oldReference = null, oldId = Infinity;
    for (const [ref, id] of group.ids) if (id < oldId) { oldReference = ref; oldId = id; }
    if (msg_id < oldId) return;
    group.ids.delete(oldReference);
    reactionAnchors.delete(reactionAnchorKey(conn_id,oldId));
    refreshReactionRows(conn_id,target,null,oldId);
  }
  const earlier = group.ids.get(reference);
  if (earlier && earlier !== msg_id) return;
  group.ids.set(reference,msg_id);
  reactionAnchors.set(reactionAnchorKey(conn_id,msg_id), {target,reference});
  refreshReactionRows(conn_id,target,null,msg_id);
}

// The IRC msgid anchor for our own row is issued only after the IRCd echoes
// the ordinary PRIVMSG. A web-server echo or an optimistic row can arrive earlier.
async function hasEchoedSignalMessage(peer,session) {
  const scope = _e2eDmScope(peer), connId = scope?.[1] || session.connId, target = _dmTarget(_e2eDmNick(peer));
  if (!connId || !session.isInitiator || !session.startEph || session.startEph !== session.x3dhPending?.ephemeral_pub ||
      !session.DHs?.pub || !session.Ns || (session.connId && session.connId !== connId)) return false;
  const self = reactionFold(connId,getNick(connId)), folded = reactionFold(connId,target);
  const rows = getBuf(connId,target);
  for (let i = rows.length - 1; i >= 0; i--) {
    const row = rows[i], wire = row._dmHistoryWire;
    if (!row.encrypted || !row.id || !row.from || reactionFold(connId,row.from) !== self ||
        typeof wire !== 'string' || !wire.startsWith(E2E_DM_PREFIX) || wire.length > E2E_FRAG_WIRE_MAX) continue;
    const anchor = reactionAnchors.get(reactionAnchorKey(connId,row.id));
    if (!anchor || reactionFold(connId,anchor.target) !== folded) continue;
    try {
      const env = e2eDmEnvelopeOf(wire);
      if (_e2eEnvelopeOk(env) && env.h?.d === session.DHs.pub && env.h.n < session.Ns &&
          _e2eOwnDigestMatches(peer,session,{dh:env.h.d,n:env.h.n},await _e2eSentDigest(env))) return true;
    } catch (_) { /* An unrecognized history row cannot confirm this chain. */ }
  }
  return false;
}

function resetChatReactions(connId) {
  for (const [id, pending] of pendingChatReactions) {
    if (!connId || pending.connId === connId) pendingChatReactions.delete(id);
  }
  if (!connId) { reactionAnchors.clear(); reactionAnchorTargets.clear(); chatReactions.clear(); reactionHistory.clear(); return; }
  for (const [key, group] of reactionAnchorTargets) if (group.connId === connId) reactionAnchorTargets.delete(key);
  for (const key of reactionAnchors.keys()) if (key.startsWith(`${connId}/`)) reactionAnchors.delete(key);
  for (const [key, entry] of chatReactions) if (entry.connId === connId) chatReactions.delete(key);
}

function clearEncryptedChatReactions() {
  reactionHistory.delete(true);
  // The chats' shared records this page read (opened with the account key) go too.
  if (typeof sealedRecords !== 'undefined') sealedRecords.clear();
  // Rows this page could not open are tried again after the next unlock.
  sealedRetryFailed();
  sealedFailed.clear();
  for (const [id, pending] of pendingChatReactions) if (pending.encrypted) pendingChatReactions.delete(id);
  for (const [key, entry] of chatReactions) if (entry.encrypted) chatReactions.delete(key);
  refreshReactionHistoryRows();
}

// Reactions are on while the network is connected (the server's reaction_support).
function reactionSupport(connId, enabled) {
  const network = reactionConnection(connId);
  if (network) network.reactions = enabled;
  if (!enabled) resetChatReactions(connId);
  refreshReactionRows(connId);
}

async function journalReaction(requestId, pending) {
  const cache = loadReactionHistory(pending.encrypted);
  if (!cache) return false;
  await cache.ready;
  if (currentUser !== cache.user || reactionHistory.get(pending.encrypted) !== cache) return false;
  const {connId,target,reference,emoji,remove,msgId,body,seq} = pending;
  return updateReactionHistory(reactionHistorySlot(pending.encrypted),cache.master,records=>{
    // Older open tabs prune entries without an until value on their next write.
    records.set(reactionReceiptKey(requestId),{connId,target,reference,emoji,remove,msgId,body,sender:getNick(connId),until:Number.MAX_SAFE_INTEGER,
      ...(Number.isSafeInteger(seq) && seq > 0 ? {seq} : {})});
  });
}

function forgetReactionReceipt(requestId, encrypted) {
  const cache = loadReactionHistory(encrypted);
  if (!cache) return;
  return updateReactionHistory(reactionHistorySlot(encrypted),cache.master,records=>records.delete(reactionReceiptKey(requestId)));
}

function recoverReactionReceipts(encrypted) {
  if (!_wsReady()) return;
  const cache = loadReactionHistory(encrypted), socket = ws;
  if (!cache) return;
  if (cache.receiptSocket !== socket) {
    cache.receiptSocket = socket;
    cache.receiptQueries = new Map();
  }
  void cache.ready.then(()=>{
    if (reactionHistory.get(encrypted) !== cache || currentUser !== cache.user || ws !== socket || !_wsReady()) return;
    const byConnection = new Map();
    for (const [key,pending] of cache.records) {
      const id = reactionReceiptId(key);
      if (!id || cache.receiptQueries.has(pending.connId) || !reactionConnection(pending.connId)) continue;
      if (!byConnection.has(pending.connId)) byConnection.set(pending.connId,[]);
      byConnection.get(pending.connId).push(id);
    }
    for (const [conn_id,request_ids] of byConnection) {
      if (wsend({type:'get_reaction_receipts',conn_id,request_ids})) cache.receiptQueries.set(conn_id,'sent');
    }
  });
}

async function receiveReactionReceipts({conn_id,receipts,retry_after_ms}) {
  if (Number.isSafeInteger(retry_after_ms) && retry_after_ms > 0) {
    const socket = ws;
    for (const [encrypted,cache] of reactionHistory) {
      if (cache.receiptSocket !== socket || cache.receiptQueries?.get(conn_id) !== 'sent') continue;
      cache.receiptQueries.set(conn_id,'waiting');
      setTimeout(()=>{
        if (ws !== socket || reactionHistory.get(encrypted) !== cache || currentUser !== cache.user) return;
        cache.receiptQueries.delete(conn_id);
        recoverReactionReceipts(encrypted);
      },Math.min(retry_after_ms,120000));
    }
    return;
  }
  if (!Array.isArray(receipts)) return;
  for (const receipt of receipts) {
    if (!await settleReactionReceipt(conn_id,receipt,false)) await settleReactionReceipt(conn_id,receipt,true);
  }
}

// IRC confirmed a reaction this browser sent (its receipt): saved as ours, in the order of its
// operation number (encrypted: invariant 3) or of the receipt. What an encrypted one says was
// sent to the server with it, sealed for the account's other browsers (src/reactions.rs
// finish_own): nothing is left to keep for them here.
async function settleReactionReceipt(connId, receipt, encrypted, matches = null) {
  if (!receipt || !reactionReceiptId(reactionReceiptKey(receipt.request_id)) || !Number.isSafeInteger(receipt.expires_at)) return false;
  const cache = loadReactionHistory(encrypted), key = reactionReceiptKey(receipt.request_id);
  if (!cache) return false;
  await cache.ready;
  if (currentUser !== cache.user || reactionHistory.get(encrypted) !== cache) return false;
  let pending, alreadySaved;
  const committed = await updateReactionHistory(reactionHistorySlot(encrypted),cache.master,records=>{
    const entry = records.get(key);
    if (!entry) {
      // Another tab in this browser can commit the IRC echo first. Repaint
      // from the durable row even when our copy never saw the pending action.
      for (const [historyKey,row] of records) {
        if (!row.ownReceipts || !Object.values(row.ownReceipts).includes(receipt.request_id)) continue;
        const [savedConn,target,msgId]=JSON.parse(historyKey);
        if (savedConn===connId) alreadySaved={historyKey,row,target,msgId};
        break;
      }
      return false;
    }
    if (entry.connId !== connId || (matches && !matches(entry))) return false;
    records.delete(key);
    pending = entry;
    const {target,msgId,reference,emoji,remove,sender} = entry;
    const seq = encrypted && Number.isSafeInteger(entry.seq) ? entry.seq : 0;
    const applied = saveReactionChange(records,reactionHistoryKey(connId,target,msgId),encrypted ? null : reference,
      reference,emoji,remove,sender,'',seq ? 0 : receipt.expires_at,receipt.request_id,seq ? sealedOrderOf(seq,0) : 0);
    // (An encrypted one stays pending for the account's other browsers in this same write: it
    // leaves this store only once the chat's shared record holds it, design 5. Not an unnumbered
    // one a numbered change already passed, codex-rx21.)
    if (encrypted && (applied || seq) && !sealedLiveOnly(target)) putSealedShare(records,sealedShareEntry(connId,target,{ref:reference,emoji,remove,order:sealedOrderOf(seq,0),nick:sender,id:msgId}));
  });
  if (reactionHistory.get(encrypted)!==cache||currentUser!==cache.user) return false;
  if (alreadySaved) {
    const {historyKey,row,target,msgId}=alreadySaved;
    cache.records.delete(key);
    cache.records.set(historyKey,row);
    pendingChatReactions.delete(receipt.request_id);
    refreshCommittedReaction(cache,connId,target,msgId,row.reference,encrypted);
    return true;
  }
  if (!committed || !pending) return false;
  pendingChatReactions.delete(receipt.request_id);
  refreshCommittedReaction(cache,connId,pending.target,pending.msgId,pending.reference,encrypted);
  if (encrypted) void flushSealedShares();
  return true;
}

// (`row`: the log row the change came in; `recv`: a confirmed live change of an older CryptIRC
// (no number), taken in the order it came — see sealedRecordPut, codex-rx27.)
function saveReactionChange(records, historyKey, anchor, reference, emoji, remove, sender, actor, order, receiptId, rowOrder = 0, row = 0, recv = false) {
  // Not about a message the chat's last Clear History removed (its clear mark, sealedPurgeCleared):
  // a change under way when the clear was learnt does not bring its chip back.
  if (sealedClearedAt(records,historyKey)) return false;
  const prior = records.get(historyKey);
  const record = prior?.reference === reference ? prior : null;
  const ownOrder = nullTable(record?.ownOrder);
  if (order && (ownOrder[emoji] || 0) >= order) return false;
  // An encrypted reaction's operation number (static/reactions.js, sealed module, invariant 3):
  // applied only above the highest one applied for this emoji and person; one without a number
  // (an older CryptIRC) never over a numbered one of the same person.
  const rows = reactionRowOrders(record?.rowOrder), lasts = reactionRowOrders(record?.rowLast);
  // (A change in the order it came: at the highest number applied for this emoji and person, after
  // the last applied change when its row is later — or one the server did not keep. The number
  // stays, so a delayed numbered copy is still refused, codex-rx27.)
  const later = recv && rowOrder > 0 && rowOrder <= (rows[emoji]?.[actor] || 0) && (!row || row > (lasts[emoji]?.[actor] || 0));
  // (One the server kept no row of, that changes nothing here: nothing to do.)
  if (later && !row && !!reactionEntryMap(record?.entries || []).get(emoji)?.has(actor) === !remove) return false;
  if (rowOrder && !later && !takeReactionRowOrder(rows,emoji,actor,rowOrder)) return false;
  if (rowOrder && Number.isSafeInteger(row) && row > 0) { const lr = lasts[emoji]?.[actor] || 0; if (row > lr) { lasts[emoji] = nullTable(lasts[emoji]); lasts[emoji][actor] = row; } }
  // (Also an unnumbered one ordered by its receipt — IRC's confirmation of a click made before
  // the upgrade: never over a numbered change of the same person, codex-rx21.)
  const applied = rows[emoji]?.[actor] || 0;
  if (!rowOrder && (order ? applied > SEALED_NUMBERED : applied)) return false;
  if (order) ownOrder[emoji] = order;
  const ownReceipts=nullTable(record?.ownReceipts);
  if (receiptId) ownReceipts[emoji]=receiptId;
  else if (order) delete ownReceipts[emoji];
  let keyConn = null;
  try { keyConn = JSON.parse(historyKey)?.[0] ?? null; } catch (_) {}
  const entries = reactionEntryMap(record?.entries || [],typeof keyConn === 'string' ? keyConn : null);
  updateReactionActors(entries,emoji,actor,sender,remove);
  records.delete(historyKey);
  if (entries.size || Object.keys(ownOrder).length || Object.keys(rows).length) records.set(historyKey,{
    ...(anchor ? {anchor} : {}),reference,ownOrder,ownReceipts,entries:[...entries].map(([code,names])=>[code,[...names]]),
    ...(Object.keys(rows).length ? {rowOrder:rows} : {}),...(Object.keys(lasts).length ? {rowLast:lasts} : {})
  });
  return true;
}

// Whether the message of `historyKey` ([network, chat, log id]) is at or below its chat's clear
// mark, as this store keeps it.
function sealedClearedAt(records,historyKey) {
  let parts;
  try { parts = JSON.parse(historyKey); } catch (_) { return false; }
  if (!Array.isArray(parts) || !Number.isSafeInteger(parts[2])) return false;
  const mark = records.get(JSON.stringify([parts[0],parts[1],'sealed-clear']));
  return Number.isSafeInteger(mark) && parts[2] <= mark;
}

// Per emoji, per person: the order of their newest encrypted reaction applied here. Tables
// keyed by a nick have no prototype (codex-rx6 #1): `__proto__`, `constructor` and
// `hasOwnProperty` are nicks like any other.
const nullTable = from => Object.assign(Object.create(null),from);
function reactionRowOrders(saved) {
  const out = Object.create(null);
  if (!saved || typeof saved !== 'object' || Array.isArray(saved)) return out;
  for (const [emoji,actors] of Object.entries(saved).slice(-REACTION_ORDER_KINDS_MAX)) {
    if (!isReactionEmoji(emoji) || !actors || typeof actors !== 'object' || Array.isArray(actors)) continue;
    const kept = Object.entries(actors).filter(([actor,row])=>typeof actor === 'string' && Number.isSafeInteger(row) && row > 0).slice(-65);
    if (kept.length) out[emoji] = nullTable(Object.fromEntries(kept));
  }
  return out;
}
function takeReactionRowOrder(rows,emoji,actor,rowOrder) {
  if ((rows[emoji]?.[actor] || 0) >= rowOrder) return false;
  const actors = nullTable(rows[emoji]);
  delete actors[actor];
  actors[actor] = rowOrder;
  const names = Object.keys(actors);
  for (const old of names.slice(0,Math.max(0,names.length-65))) delete actors[old];
  // (The emoji changed last goes last; past the limit, the one changed longest ago goes.)
  delete rows[emoji];
  rows[emoji] = actors;
  const kinds = Object.keys(rows);
  for (const old of kinds.slice(0,Math.max(0,kinds.length-REACTION_ORDER_KINDS_MAX))) delete rows[old];
  return true;
}

// `show`: also when this page holds no state for the message yet (someone else's reaction,
// shown at once like before: this page's state is what the chat and its menus read first).
function refreshCommittedReaction(cache,connId,target,msgId,reference,encrypted,show = false) {
  const key = reactionKey(connId,target,reference,encrypted);
  let state = chatReactions.get(key);
  if (!state && show) {
    if (chatReactions.size >= 2048) chatReactions.delete(chatReactions.keys().next().value);
    chatReactions.set(key,state = {connId,encrypted,entries:new Map(),ownOrder:Object.create(null),rowOrder:Object.create(null)});
  }
  if (state) {
    const row = cache.records.get(reactionHistoryKey(connId,target,msgId));
    state.entries = reactionEntryMap(row?.entries,connId);
    state.ownOrder = nullTable(row?.ownOrder);
    state.rowOrder = reactionRowOrders(row?.rowOrder);
  }
  refreshReactionRows(connId,target,reference);
}

// `rowOrder`: someone else's encrypted reaction kept by the server as a hidden row (its log
// id). Applied only when newer than every change of theirs to that emoji on that message
// already applied here (live, from history or from another browser's result, in any order).
function applyChatReaction(connId, target, reference, emoji, remove, sender, own, encrypted, order = 0, publicationCurrent = null, rowOrder = 0, recv = false) {
  emoji = canonicalReactionEmoji(emoji);
  if (!reactionEnabled(connId) || !reactionAllows(connId,emoji,encrypted) ||
      !(encrypted ? encryptedReactionReference(reference) : reactionReference(reference))) return;
  const key = reactionKey(connId,target,reference,encrypted);
  const group = reactionAnchorTargets.get(JSON.stringify([connId,reactionFold(connId,target)]));
  const message = (!encrypted && group?.ids.has(reference) ? {id:group.ids.get(reference)} : getBuf(connId,target).find(m=>
    m.id && (!encrypted || m.encrypted === true) &&
    // (Encrypted: only the reference computed from the message's own ciphertext, never a saved
    // record found by its id — codex-rx4 #14.)
    (encrypted ? m.reactionRef === reference : storedReaction(connId,target,m.id,false)?.reference === reference)));
  const saved = message && storedReaction(connId,target,message.id,encrypted);
  const anchor = message && (reactionAnchors.get(reactionAnchorKey(connId,message.id))?.reference || saved?.anchor);
  const cache = message && (encrypted || anchor) && loadReactionHistory(encrypted);
  // (The person, by the network's own rule — the one a chat's record is named by: on an ASCII
  // network Älice and älice are two people, codex-rx14.)
  const actor = own ? '' : sealedRecordFold(connId,sender);
  const display = () => {
    if (publicationCurrent && !publicationCurrent()) return;
    // (Not on a message the chat's last Clear History removed, even on screen: codex-rx9.)
    const kept = encrypted && message && loadReactionHistory(true)?.records;
    if (kept && sealedClearedAt(kept,reactionHistoryKey(connId,target,message.id))) return;
    let state = chatReactions.get(key);
    if (!state) {
      if (chatReactions.size >= 2048) chatReactions.delete(chatReactions.keys().next().value);
      const row = saved?.reference === reference ? saved : null;
      state = {connId,encrypted,entries:reactionEntryMap(row?.entries,connId),ownOrder:nullTable(row?.ownOrder),rowOrder:reactionRowOrders(row?.rowOrder)};
      chatReactions.set(key,state);
    }
    if (state.encrypted !== encrypted || (order && (state.ownOrder?.[emoji] || 0) >= order)) return;
    // (`recv`: in the order it came, at the number already applied — saveReactionChange, codex-rx27/28.)
    if (rowOrder && !(recv && rowOrder <= (state.rowOrder?.[emoji]?.[actor] || 0)) &&
        !takeReactionRowOrder(state.rowOrder ||= Object.create(null),emoji,actor,rowOrder)) return;
    if (order) (state.ownOrder ||= Object.create(null))[emoji] = order;
    updateReactionActors(state.entries,emoji,actor,sender,remove);
    refreshReactionRows(connId,target,reference);
  };
  if (cache) {
    const historyKey = reactionHistoryKey(connId,target,message.id);
    let newer;
    const write = updateReactionHistory(reactionHistorySlot(encrypted),cache.master,records=>{
      const changed = saveReactionChange(records,historyKey,anchor,reference,emoji,remove,sender,actor,order,undefined,rowOrder,0,recv);
      if (!changed && (order || rowOrder)) newer = records.get(historyKey);
      return changed;
    },false,publicationCurrent);
    if (order || rowOrder) {
      const socket = ws;
      void write.then(committed=>{
        if (currentUser !== cache.user || ws !== socket || (encrypted && E2E.e2eEncKey !== cache.master)) return;
        const current = reactionHistory.get(encrypted);
        if (current !== cache) { if (!current) display(); return; }
        if (newer) cache.records.set(historyKey,newer);
        if (committed || newer) refreshCommittedReaction(cache,connId,target,message.id,reference,encrypted,rowOrder > 0);
        else display();
      });
      return;
    }
  }
  display();
}

// (`connId`: the people are keyed by the network's own rule from the nick each was saved with —
// an entry saved by CryptIRC 0.5.49 and older under a key that rule does not give, `älice` for
// Älice on an ASCII network, is read under the key a change by that person now carries, so a
// removal applies to it: codex-rx15. Our own, '', stays.)
function reactionEntryMap(entries,connId = null) {
  const result = new Map();
  for (const entry of Array.isArray(entries) ? entries : []) {
    if (!Array.isArray(entry) || !isReactionEmoji(entry[0]) || !Array.isArray(entry[1])) continue;
    const emoji = canonicalReactionEmoji(entry[0]);
    if (!result.has(emoji) && result.size >= REACTION_ORDER_KINDS_MAX) continue;
    const actors = entry[1].filter(actor=>Array.isArray(actor) && typeof actor[0] === 'string' && typeof actor[1] === 'string')
      .map(([actor,name])=>[actor && connId && name ? sealedRecordFold(connId,name) : actor,name]);
    // Saved before "❤" and "❤️" were one reaction: merged.
    if (actors.length) result.set(emoji,new Map([...(result.get(emoji) || []),...actors.slice(0,65)].slice(0,65)));
  }
  return result;
}

function updateReactionActors(entries,emoji,actor,sender,remove) {
  let names = entries.get(emoji);
  if (!names) {
    if (remove || entries.size >= REACTION_ORDER_KINDS_MAX) return;
    names = new Map(); entries.set(emoji,names);
  }
  if (remove) names.delete(actor);
  else if (names.size < 64 || !actor || names.has(actor)) names.set(actor,sender);
  if (!names.size) entries.delete(emoji);
}

// A reaction by text reference (see textReactionRef): attach it to the newest message here
// with that sender and text. When this client knows that message's real msgid, use it.
function resolveTextReaction(ev,target) {
  const group = reactionAnchorTargets.get(JSON.stringify([ev.conn_id,reactionFold(ev.conn_id,target)]));
  if (group?.ids.has(ev.reference)) return ev;
  const message = [...getBuf(ev.conn_id,target)].reverse().find(m =>
    m.id && textReactionRef(ev.conn_id,m) === ev.reference);
  if (!message) return null;
  const known = reactionAnchors.get(reactionAnchorKey(ev.conn_id,message.id))?.reference ||
    storedReaction(ev.conn_id,target,message.id,false)?.reference;
  if (known && known !== ev.reference) return {...ev,reference:known};
  if (!known) rememberReactionAnchor({conn_id:ev.conn_id,target,msg_id:message.id,reference:ev.reference});
  return ev;
}

async function receiveChatReaction(ev) {
  if (reactionMode(ev.conn_id,ev.target) !== 'none') return;
  const target = _dmTarget(ev.target);
  if (isTextReactionRef(ev.reference)) {
    await loadReactionHistory(false)?.ready;
    ev = resolveTextReaction(ev,target);
    if (!ev) return;
  }
  const account = currentUser, socket = ws;
  await loadReactionHistory(false)?.ready;
  if (currentUser !== account || ws !== socket || reactionMode(ev.conn_id,ev.target) !== 'none') return;
  if (ev.own || !isIgnored(ev.from,ev.prefix)) {
    if (ev.own) {
      const matches = p => p.connId === ev.conn_id && p.reference === ev.reference && p.emoji === ev.emoji &&
        p.remove === ev.remove && reactionFold(ev.conn_id,p.target) === reactionFold(ev.conn_id,target);
      const pending = [...pendingChatReactions].find(([,p])=>!p.encrypted && matches(p));
      const receipt = ev.receipt || (pending && {request_id:pending[0],expires_at:0});
      if (receipt && await settleReactionReceipt(ev.conn_id,receipt,false,matches)) return;
      if (currentUser !== account || ws !== socket) return;
      if (pending) pendingChatReactions.delete(pending[0]);
    }
    applyChatReaction(ev.conn_id,target,ev.reference,ev.emoji,ev.remove===true,ev.from,ev.own===true,false,
      ev.own && ev.receipt?.expires_at || 0);
  }
}

// Reactions recorded by the server (its reaction log), sent with history: what this
// account's other devices did, and what others did while this browser was closed. Replayed
// in order through the live path; the newest one's time goes back with each Sync.
const reactionLogSeen = new Map();
const reactionLogKey = (connId, target) => JSON.stringify([connId, reactionFold(connId,_dmTarget(target))]);
function reactionLogAfter(connId, target) {
  return reactionLogSeen.get(reactionLogKey(connId,target)) ?? 0;
}
async function replayReactionLog(ev) {
  if (!Array.isArray(ev?.ops)) return;
  if (!ev.ops.length) {
    const key = reactionLogKey(ev.conn_id,ev.target);
    if (Number.isSafeInteger(ev.newest)) reactionLogSeen.set(key,Math.max(reactionLogSeen.get(key) ?? 0,ev.newest));
    return;
  }
  if (!reactionEnabled(ev.conn_id) || reactionMode(ev.conn_id,ev.target) !== 'none') return;
  const target = _dmTarget(ev.target);
  const account = currentUser, socket = ws;
  await loadReactionHistory(false)?.ready;
  if (currentUser !== account || ws !== socket || reactionMode(ev.conn_id,ev.target) !== 'none') return;
  const key = reactionLogKey(ev.conn_id,ev.target);
  let newest = Math.max(reactionLogSeen.get(key) ?? 0, Number.isSafeInteger(ev.newest) ? ev.newest : 0);
  for (const op of ev.ops.slice(-500)) {
    if (!op || typeof op.r !== 'string' || typeof op.e !== 'string' || typeof op.n !== 'string' || typeof op.a !== 'string') continue;
    if (Number.isSafeInteger(op.t)) newest = Math.max(newest,op.t);
    const own = op.a === '';
    if (!own && isIgnored(op.n)) continue;
    let reaction = {conn_id:ev.conn_id,target:ev.target,reference:op.r};
    if (isTextReactionRef(op.r)) { reaction = resolveTextReaction(reaction,target); if (!reaction) continue; }
    applyChatReaction(ev.conn_id,target,reaction.reference,op.e,op.x === true,op.n,own,false,0);
  }
  reactionLogSeen.set(key,newest);
}

async function receiveSealedReaction(ev) {
  if (!reactionEnabled(ev.conn_id) || !/^[A-Za-z0-9_-]{12,900}$/.test(ev.body) || ev.body.length % 4 === 1) return;
  // "Own" is proven here, never taken from the server (design 4): a line it marks as ours
  // whose sender is not our nick is that sender's.
  if (ev.own && sealedRecordFold(ev.conn_id,ev.from) !== sealedRecordFold(ev.conn_id,getNick(ev.conn_id))) ev = {...ev,own:false,receipt:null};
  let wire;
  try { wire=atob(ev.body.replace(/-/g,'+').replace(/_/g,'/')); } catch (_) { return; }
  // Someone else's, kept by the server as a hidden row of its chat (its log id and time).
  const logged = !ev.own && Number.isSafeInteger(ev.msg_id) && ev.msg_id > 0 && Number.isSafeInteger(ev.ts) && ev.ts > 0 ? ev.msg_id : 0;
  if (!window.E2E?.keyReady) {
    // Encryption is locked here: opened with the history around it once it is unlocked.
    if (logged) parkSealedReaction(ev,wire);
    return;
  }
  const generation = E2E._lockGen, account = currentUser, socket = ws;
  const target = _dmTarget(ev.target);
  if (ev.own) {
    // Proven ours by this browser's own send record (the pending request with this exact wire).
    const matches = p => p.connId === ev.conn_id && p.body === ev.body &&
      reactionFold(ev.conn_id,p.target) === reactionFold(ev.conn_id,target);
    const pending = [...pendingChatReactions].find(([,p])=>p.encrypted && matches(p));
    const receipt = ev.receipt || (pending && {request_id:pending[0],expires_at:0});
    if (receipt && await settleReactionReceipt(ev.conn_id,receipt,true,matches)) return;
    if (currentUser !== account || ws !== socket || generation !== E2E._lockGen) return;
    if (pending) {
      const [id, p] = pending;
      pendingChatReactions.delete(id);
      if (p.generation === generation) {
        applyChatReaction(p.connId,p.target,p.reference,p.emoji,p.remove,ev.from,true,true,0,null,sealedOrderOf(p.seq || 0,0));
        if (!sealedLiveOnly(p.target)) void shareOwnSealed(p.connId,p.target,{ref:p.reference,emoji:p.emoji,remove:p.remove,order:sealedOrderOf(p.seq || 0,0),nick:ev.from,id:p.msgId});
      }
      return;
    }
    // Made on another browser of this account: a Signal one opens only with our own sending
    // chain (proof it is ours); a shared-key one with the chat's key, as in 0.5.49 (codex-rx28:
    // one made on an older browser of the account, which writes no shared record, showed nowhere
    // else).
    receiveOwnSealedReaction(ev,target,receipt,generation,account,socket);
    return;
  }
  // (Someone this page ignores — by nick or host — is ignored here too, before anything is kept.)
  if (isIgnored(ev.from,ev.prefix)) return;
  if (logged) {
    await sealedStoreReady();
    if (currentUser !== account || ws !== socket || generation !== E2E._lockGen) return;
    if (sealedRowDone(ev.conn_id,target,logged) || !parkSealedReaction(ev,wire)) return;
    // A live Signal one while every earlier row of the chat is in the page (nothing waits
    // before it): through the live receive path, with every check it makes (an approved Resume,
    // a session restart's previous chain), what it says stored before the ratchet position
    // (design 2). Otherwise, and a shared-key one, by its chat's pass, in its place.
    // (It never skips a message's key on this path either — e2e.js `noSkip`: one whose earlier line
    // is not opened yet stays in the chat's queue, rule 0.)
    const before = sealedPendingRows(ev.conn_id,target,'dm').filter(row=>row.id < logged);
    if (wire.startsWith(E2E_REACTION_DM_PREFIX) && !ev.history && !before.length && sealedCaughtUp(ev.conn_id,target)) {
      const key = reactionLogKey(ev.conn_id,target);
      sealedInstalled.set(key,Math.max(sealedInstalled.get(key) || 0,logged));
      openLiveSealed(ev,wire,target,logged,generation,account,socket);
    } else kickSealedPass(ev.conn_id,target);
    return;
  }
  // Not kept by the server (no row, no position): opened as it comes, like a live message — never
  // a Signal one from history (the server does not hand those on; final review: it would open
  // ahead of the chat's older messages).
  if (ev.history && wire.startsWith(E2E_REACTION_DM_PREFIX)) return;
  openLiveSealed(ev,wire,target,0,generation,account,socket);
}

// The live receive path of someone else's reaction (`row`: the server's row, 0 for none).
function openLiveSealed(ev,wire,target,row,generation,account,socket) {
  const signal = wire.startsWith(E2E_REACTION_DM_PREFIX) && !_e2eIsChan(ev.target);
  const resume=signal ? e2eLiveResumeCheck(ev.from,ev.conn_id) : null;
  const pin=resume && E2E.trustStore[resume.peer]?.fingerprint;
  if (resume && (!pin || E2E.trustStore[resume.peer].keyChanged || !_e2eAllowHeldDm(ev.conn_id,ev.from,ev.prefix))) return;
  // (A shared-key one from an IRC playback: under the history rule, as its row would be.)
  const playback = !!ev.history && !signal;
  const pskIngress=wire.startsWith(E2E_REACTION_PSK_PREFIX)?_e2eCapturePskIngress(ev.conn_id,ev.target,ev.from,wire,playback ? 'history' : undefined):null;
  const pskAttempt=pskIngress?_e2eCapturePskAttempt(pskIngress):null;
  const current = () => E2E.keyReady && E2E._lockGen === generation && ws === socket &&
    currentUser === account && reactionEnabled(ev.conn_id);
  // What it says, into the chat's record and applied here, before the ratchet position is
  // saved. With a row: only once the record holds it (else nothing is saved and the row is
  // opened again later); without one: shown here in any case (the record as far as it goes).
  let committed = null;
  // (The private chat with "status": applied here only, as 0.5.49 did, codex-rx35.)
  const liveOnly = sealedLiveOnly(target);
  const applyLive = async (data,isCurrent) => {
    await loadReactionHistory(true)?.ready;
    if (!isCurrent()) return false;
    applyChatReaction(ev.conn_id,target,data.ref,data.emoji,data.remove,ev.from,false,true,0,isCurrent);
    return true;
  };
  // (Kept in this browser's store first, the chat's record written after, outside the chat's
  // queue: its messages never wait for the record, rule 0. The record is read before it is queued.)
  if (!liveOnly) void sealedRecordLoad(ev.conn_id,target).catch(()=>{});
  const beforeCommit = async plaintext => {
    const data = sealedReactionData(plaintext);
    if (!data) { if (row) await recordSealedDone(ev.conn_id,target,row); committed = true; return true; }
    if (liveOnly) { committed = await applyLive(data,current); return committed; }
    await loadReactionHistory(true)?.ready;
    committed = await sealedCommitOpened(ev.conn_id,target,row,ev.from,data,current,true);
    if (!committed && !row) {
      const op = {row:0,ref:data.ref,emoji:data.emoji,remove:data.remove,from:ev.from,order:sealedOrderOf(data.seq,0)};
      op.actor = sealedActor(ev.conn_id,op);
      committed = await applySealedOps(ev.conn_id,target,[op],current,[]);
    }
    return committed;
  };
  // (A Signal one the server logged never skips a key: e2e.js `noSkip`. One it did not keep is
  // opened as it comes, as in 0.5.49.)
  const options={conn_id:ev.conn_id,live:!playback,prefix:ev.prefix,kind:'Privmsg',reaction:true,resume,pskIngress,pskAttempt,
    ...(signal ? {beforeCommit} : {}),...(signal && row ? {noSkip:true} : {}),...(playback ? {historyReaction:e2ePskHistoryReactionGrant(wire)} : {})};
  const approved=()=>!resume || (resume.accepted?.pin===pin && _e2eAcceptedResumeCurrent(resume.peer,ev.from,options));
  const receivedAt=performance.now(), syncDeadline=receivedAt+30000;
  _e2eEnqueue(ev.conn_id,ev.target,async()=>{
    while (current() && E2E._resyncPending && performance.now() < syncDeadline) {
      _e2eKickResync();
      await _e2eResyncWait(Math.min(5000,syncDeadline-performance.now()));
    }
    if (!current() || E2E._resyncPending) return;
    if (resume && !(await _e2eWaitForResumeDecision(resume,receivedAt+10000-performance.now()))) return;
    if (!current() || !approved()) return;
    const mode = reactionMode(ev.conn_id,ev.target,true);
    if ((mode !== 'dm' && mode !== 'psk') || (mode === 'psk' && isIgnored(ev.from,ev.prefix))) return;
    try {
      if (!wire.startsWith(mode === 'psk' ? E2E_REACTION_PSK_PREFIX : E2E_REACTION_DM_PREFIX)) return;
      const result = await e2eDecryptIncoming(ev.from,ev.target,wire,options);
      if (signal) {
        // (Stored by beforeCommit; one that opened with a key another tab left saved nothing.)
        if (result.encrypted && typeof result.plaintext === 'string' && committed === null && current()) await beforeCommit(result.plaintext);
        if (row && committed !== true && current()) setTimeout(()=>kickSealedPass(ev.conn_id,target),30000);
        if (row && committed === true) dropSealedRow(ev.conn_id,target,row);
        return;
      }
      if (!result.encrypted || result.duplicate || typeof result.plaintext !== 'string' ||
          !current() || !approved() || isIgnored(ev.from,ev.prefix)) return;
      const publicationCurrent = () => current() && approved() &&
        reactionMode(ev.conn_id,ev.target,true)===mode && !isIgnored(ev.from,ev.prefix) && result.pskCurrent?.();
      await loadReactionHistory(true)?.ready;
      if (!publicationCurrent()) return;
      const data = sealedReactionData(result.plaintext);
      if (!data || (playback && !data.seq)) return;   // (unnumbered: only live)
      if (liveOnly) { if (!playback) await applyLive(data,publicationCurrent); return; }
      if (!await sealedCommitOpened(ev.conn_id,target,0,ev.from,data,publicationCurrent,true)) {
        const op = {row:0,ref:data.ref,emoji:data.emoji,remove:data.remove,from:ev.from,order:sealedOrderOf(data.seq,0)};
        op.actor = sealedActor(ev.conn_id,op);
        await applySealedOps(ev.conn_id,target,[op],publicationCurrent,[]);
      }
    } catch (_) { /* Ignore invalid reaction payloads. */ }
  });
}

// A Signal reaction this account made on another of its devices (the echo every device of the
// account gets): it was sealed with our own sending chain, so it opens here only as ours.
function receiveOwnSealedReaction(ev,target,receipt,generation,account,socket) {
  if (!/^[A-Za-z0-9_-]{12,900}$/.test(ev.body) || ev.body.length % 4 === 1) return;
  let wire;
  try { wire=atob(ev.body.replace(/-/g,'+').replace(/_/g,'/')); } catch (_) { return; }
  const current = () => E2E.keyReady && E2E._lockGen === generation && ws === socket &&
    currentUser === account && reactionEnabled(ev.conn_id);
  // (The chat's record is read before it is queued, never in the chat's queue: rule 0.)
  const recordRead = sealedLiveOnly(target) ? Promise.resolve() : sealedRecordLoad(ev.conn_id,target).catch(()=>null);
  _e2eEnqueue(ev.conn_id,ev.target,async()=>{
    if (!current()) return;
    const mode = reactionMode(ev.conn_id,ev.target,true);
    let plaintext, fresh = !ev.history, publicationCurrent = () => current() && reactionMode(ev.conn_id,ev.target,true) === mode;
    try {
      if (mode === 'dm' && wire.startsWith(E2E_REACTION_DM_PREFIX) && typeof e2eReadOwnReactionEcho === 'function') {
        plaintext = await e2eReadOwnReactionEcho(ev.conn_id,ev.target,ev.from,wire);
      } else if (mode === 'psk' && wire.startsWith(E2E_REACTION_PSK_PREFIX)) {
        const pskIngress = _e2eCapturePskIngress(ev.conn_id,ev.target,ev.from,wire,'echo');
        const result = await e2eDecryptIncoming(ev.from,ev.target,wire,{conn_id:ev.conn_id,live:true,prefix:ev.prefix,kind:'Privmsg',
          reaction:true,pskIngress,pskAttempt:_e2eCapturePskAttempt(pskIngress)});
        if (result?.encrypted && !result.duplicate) {
          plaintext = result.plaintext;
          fresh = fresh && Number.isSafeInteger(result.reactionTime) && Math.abs(Date.now() / 1000 - result.reactionTime) <= 3600;
          const pskCurrent = result.pskCurrent;
          publicationCurrent = () => current() && reactionMode(ev.conn_id,ev.target,true) === mode && !!pskCurrent?.();
        }
      }
      if (typeof plaintext !== 'string' || !publicationCurrent()) return;
      await loadReactionHistory(true)?.ready;
      if (!publicationCurrent()) return;
      const data = sealedReactionData(plaintext);
      if (!data || !getBuf(ev.conn_id,target).some(m=>m.reactionRef === data.ref)) return;
      // (The private chat with "status": as 0.5.49 — in the order IRC confirmed it, here only, codex-rx35.)
      if (sealedLiveOnly(target)) {
        applyChatReaction(ev.conn_id,target,data.ref,data.emoji,data.remove,ev.from,true,true,
          Number.isSafeInteger(receipt?.expires_at) ? receipt.expires_at : 0,publicationCurrent);
        return;
      }
      if (!data.seq && fresh) {
        // (Made just now on an older browser of this account (0.5.49: no number, no shared
        // record): shown and kept in the order IRC confirmed it — after a numbered change too, at
        // its number — as in 0.5.49, codex-rx28. A late or replayed copy is not: it goes by its
        // receipt, as below.)
        // (Against the chat's record as it is now: applied here at the number it holds, so a
        // numbered change it held does not come back over this one. Never written to the record:
        // a shared-key line marked ours by IRC is not proof that it is (anyone with the key could
        // seal one under our nick), and the record is what the account's other browsers trust as
        // ours (design 4). Each of them takes the live echo itself, as in 0.5.49.)
        void recordRead;
        const won = sealedRecordOf(ev.conn_id,target)?.e?.[sealedEntryKey(data.ref,data.emoji,'')];
        // (Among confirmations, by IRC's confirmation (its receipt): an older one that comes late
        // is still refused.)
        applyChatReaction(ev.conn_id,target,data.ref,data.emoji,data.remove,ev.from,true,true,
          Number.isSafeInteger(receipt?.expires_at) ? receipt.expires_at : 0,publicationCurrent,
          Math.max(SEALED_NUMBERED,Number.isSafeInteger(won?.[0]) ? won[0] : 0),true);
        return;
      }
      // (Numbered: by its number; an older CryptIRC's: in the order IRC confirmed it, its receipt.)
      const order = !data.seq && Number.isSafeInteger(receipt?.expires_at) ? receipt.expires_at : 0;
      applyChatReaction(ev.conn_id,target,data.ref,data.emoji,data.remove,ev.from,true,true,order,publicationCurrent,sealedOrderOf(data.seq,0));
    } catch (_) { /* An echo this device cannot open stays unshown, as before. */ }
  });
}

// ── Encrypted reactions made while this browser was away ────────────────────────────────
// The server keeps every encrypted reaction someone else makes as a hidden row of its
// conversation (src/logs.rs SEALED_REACTION_KIND), in log order with the messages around it,
// and hands the hidden rows to this browser with its own history load and catch-up (get_logs /
// sync with `sealed`). They never become chat rows: they are taken out of the answer first
// (takeSealedRows).
//
// DESIGN — the rules every path below keeps (codex-rx2, simplified after codex-rx3):
// 0. THE RULE (final reviews 1 and 2): ordinary messages are handled exactly as CryptIRC 0.5.49
//    (production 7b60c0f) handles them. Every catch-up, newest page and older page carries exactly
//    the messages 0.5.49 carried (the same pages, the same limits); every message is opened by
//    0.5.49's own code — the same selection, order, clock checks and place in the chat's queue
//    (e2e.js _e2eStageSignalMessages / _e2eCatchUpSignalHistory, unchanged) — and saved and
//    cleared as 0.5.49 did. Reactions only use the room left, after the messages and apart from
//    them: in a pass of their own, queued only once the chat's shared record is read, kept in
//    this browser's store inside the chat's queue and written to the record outside it; and a
//    Signal reaction never skips a key (e2e.js `noSkip`): it opens with the key kept for it or as
//    the very next line of its chain, else it waits for the lines before it. So nothing a
//    reaction does can move, hold up or take a message's key. Reactions that cannot open now
//    wait for a later answer, or for the messages before them — reactions only. Rules 1–8 below
//    hold reactions back, never messages; scripts/test-e2e-rx-away.mjs (DIFFERENTIAL PROPERTY)
//    and src/irc.rs (differential_every_answer_carries_exactly_productions_messages) check it
//    against production on random inputs.
// 1. One shared record per chat. What the account's browsers know of a chat's encrypted
//    reactions is ONE record: the latest operation per (message, emoji, person) and the hidden
//    rows already opened. It is an ordinary end-to-end key record of the account (named
//    `__rx_…`, sealed with the account key like every other), replaced by compare and swap.
//    So: there is no separate result key, no upload queue and no list of retired keys; a
//    recovery-code change seals it again with everything else (also an older CryptIRC's), and
//    a write that races the change is caught by the change's own stale check. A browser reads
//    the record before it opens anything of the chat, applies it, and opens only rows the
//    record does not hold; what it opens is kept in this browser's store (pending for the record)
//    before the ratchet moves on, and goes into the record right after, outside the chat's queue.
// 2. Signal order. A logged Signal reaction (row r) is opened only by its chat's reactions' pass
//    (after the messages' pass of its answer, or when the chat's next message is opened:
//    sealedMessageOpened) or, live, by the live receive path — and never skipping a key: with
//    the key kept for it (a later line of its chain was opened first), or as the very next line
//    of its chain; otherwise it waits (e2e.js `noSkip`). Only when r is at or below the chat's
//    installed position: raised only after a history answer was put in the page and only from a
//    range the page already holds (the newest page starts a range), or by a live reaction that
//    arrives while the chat is caught up on this socket. Otherwise the chat's catch-up is asked
//    for (from the installed position) until an answer comes. What it says is kept before the
//    ratchet position that used its key is saved (e2e.js `beforeCommit`); if it cannot be kept
//    the ratchet is not saved and the row is tried again later (its key is still there).
//    Live messages are never held for it: an ordinary Signal message (live, after a wake, before
//    a chat's first open) is opened the moment it arrives, as in CryptIRC 0.5.49. ACCEPTED LIMIT
//    (owner decision): if someone reacted while all of the account's browsers were closed and
//    then sends a new Signal message before the chat is opened (its catch-up), that reaction can
//    be lost — when more than E2E_MAX_SKIP messages lie between them, its key is gone. The same
//    holds for a newer message opened first in the Messages inbox's preview (codex-rx17: lost
//    only past E2E_MAX_SKIP lines between them, as checked; with fewer its key is kept).
//    ACCEPTED LIMITS — every limit agreed with the owner (codex-rx15 … final review 2). Each keeps
//    how CryptIRC 0.5.49 behaves, or can only leave a reaction missing or late; ordinary
//    messages are never held back or lost by any of them:
//    - Away reaction, then a new message: if someone reacted while all of the account's browsers
//      were closed and then sends a new Signal message before the chat is opened (or a newer
//      message is opened first in the Messages inbox's preview), the reaction is lost when more
//      than E2E_MAX_SKIP messages lie between them (point 2; codex-rx15/17). The same for every
//      Signal reaction a history answer brings, and one that did not fit in it (more of them than
//      an answer carries, or this page's queue full — rule 0): the messages are opened first, by
//      0.5.49's own pass, and the reaction after them with the key this browser kept when they
//      were — lost if that key is gone by then (another browser of the account adopted the session
//      meanwhile, a reload, or past E2E_MAX_SKIP). A Signal reaction from a replay that the server could not
//      keep is never opened as it comes; a kept copy comes with history (final review).
//    - Jumps & older pages (codex-rx20/21/36): after a jump from search or a notice, unseen
//      reactions on that page appear once the user scrolls through that part; a reaction logged
//      just after an older page's last message shows with the next page. An older page opens
//      only the reactions within its own messages and always carries all of its messages; when
//      more reactions lie among them than one answer carries, it brings those nearest its newer
//      end, and the rest show only if another device of the account opened them. A Signal
//      reaction from before the newest page's first message shows with the older page that
//      holds the messages around it.
//    - Bouncer after a clear: after a server restart, a bouncer replay — or the IRC process's own
//      replay when it reconnects — can bring back a cleared shared-key reaction.
//    - New Signal chats: a reaction in a brand-new Signal chat none of the user's devices has
//      opened yet shows as an unreadable line, as in production.
//    - Busy chats & lagging tabs: the oldest reactions drop out of the shared record (the server
//      keeps them 30 days); a tab that keeps falling far behind keeps reconnecting.
//    - Own reactions from a closed browser (point 5): only the browser that sent a reaction can
//      pass it on; one closed before it could leaves the account's other browsers without it
//      until it is opened again (the page says so when the write fails).
//    - Own reactions from an older browser (decision after codex-rx28): our own shared-key
//      reaction made on a browser from before the update shows as ours on the account's browsers
//      that get its echo live, as in 0.5.49; it is never written to the shared record, so a
//      browser that missed the echo does not show it.
//    - Old tabs (decision after codex-rx28): until a browser tab from before the update (0.5.49
//      or older) is reloaded — the updated app shows it a reload banner — a reaction involving
//      that tab can show differently between the old and the updated tabs (for example missing
//      in one).
//    - Vault-lock races (decision after codex-rx34): if another device locks or unlocks the vault
//      while a catch-up is being read, a reaction missed in that window appears after the next
//      reload or reconnect. Messages behave as in production: a history answer the server read
//      across a lock holds its messages as that read gave them, and none of its reactions.
//    - The private chat with a user named "status" (decisions after codex-rx34/35): reactions
//      there behave as in production — live only, sent and received through 0.5.49's live
//      handling with no shared record (no number claimed, nothing read or written), never
//      caught up from history; that chat and the network console read the shared "status" log
//      as production does (its Signal messages from history stay locked there, as in 0.5.49).
//    - Nick handover in channels (decision after codex-rx39): if someone takes over a nick whose
//      previous user changed the same emoji on the same message, the new person's reaction can
//      stay hidden until they change it again.
//    - Reactions behind an unopened message (final review 2, rule 0 — replaces the browser-clock,
//      host-ignore and newest-page-gap rules of codex-rx21/35/39/40): a Signal reaction never
//      skips a key, so while a Signal message before it in its chain is not opened here — 0.5.49
//      left it locked (this browser's clock, an ignore by host, past the 60 newest of an answer,
//      the "status" chat's history), or it is not in the page yet (a bouncer's playback the
//      newest page left out, an older page not loaded) — the reaction waits. It opens as soon as
//      that message is opened, or a later message is (its key is then kept), from any path; if
//      neither happens it does not show, and this browser's saved position stays behind it. A
//      row that claims a later place than any line here (one that would not open anyway) waits
//      too, unreported, until the chat's lines reach it. Reactions themselves are aged by the
//      server's time.
//    - Skipped-key catch-up in parts (final review 2, b HIGH 4): when the reactions of such a
//      catch-up come in several answers, it can stay pending after the last of them, so a newer
//      skipped reaction may wait for the next reconnect, unlock or reload to be caught up.
//    - Before the server's time is known (final review 2, b MED 2): a shared-key reaction judged
//      before this page's first history answer — by a wrong browser clock — can stay set aside
//      until the next reload or unlock, even when that answer brings it again.
//    - Clear History (final review 2): it reports what 0.5.49 reported — the history is cleared.
//      Clearing the chat's shared reaction record beside it is best effort: if that fails, the
//      browsers still drop what they keep of the chat up to the clear's mark, and the record
//      keeps its old entries.
//    - Many emoji on one message (codex-rx34/35): at most 20 different emoji are shown — with
//      more, the 20 that sort first — and the state keeps up to REACTION_ORDER_KINDS_MAX; past
//      that, the emoji changed longest ago is forgotten.
// 3. Order. Every reaction carries `s` in its ciphertext: the number of the operation on
//    (message, emoji, its author), odd = add, even = remove; the sender claims the next number
//    above the highest it knows, from this page and from the shared record (applied changes
//    and numbers other browsers of the account claimed), in the shared record itself before
//    it sends (compare and swap), so our own clicks on several browsers take one order. A
//    click whose number cannot be claimed is not sent. A change applies
//    only above the highest order applied for that key: numbered changes order by their
//    number, above every unnumbered one; unnumbered ones (CryptIRC up to 0.5.49) by their log
//    row. Unnumbered shared-key reactions are taken only live (as in 0.5.49), never from
//    history. The same on every path (the saved chips, the shared record, the waiting list, the
//    record fill), in channels too (decision after codex-rx39: log order reverted).
// 4. Author. Someone else's reaction is kept under the nick its ciphertext authenticates (the
//    shared key binds the sender's nick; a Signal chat has one other person), exactly as live
//    reactions always were: no separate author id that a channel member could claim or that a
//    recovery-code change would alter. (A nick change therefore does not carry a person's earlier
//    reactions along, as before.) Our own are ours only when this browser proves it (a Signal
//    echo that opens with our own sending chain, this browser's send record, or the shared
//    record, which only this account can write); the server's `own` flag only routes.
// 5. Own reactions. When IRC confirms a reaction this browser sent, it is written to the
//    shared record; until that write succeeds it stays pending in this browser's store (put
//    there in the same write that saves the confirmation) and is written at the next
//    connection or unlock. Only the browser that sent it can pass it on: one closed before
//    that leaves the account's other browsers without it until it is opened again (a stated
//    limit; the page says so when a write fails).
// 6. Shared-key rows that cannot be opened yet (settings, a key loading or rotating) stay
//    pending and are tried again; one that does not open with the keys here is reported like
//    a Signal row and tried again when a channel key is installed.
// 7. Length: a reaction's plaintext is padded to SEALED_REACTION_PAD bytes, and a chat's
//    record to exactly SEALED_RECORD_BYTES.
// 8. Clear History of one chat removes that chat's records only. The server removes its shared
//    record itself and keeps the clear's log position as the record's mark: a write built
//    from before it is refused, and nothing about a message or row at or below it is written
//    again. A browser that reads a mark newer than the one it last knew (it missed the clear)
//    drops what it keeps of the chat up to the mark first, drops the work on the chat under
//    way, and keeps no chip of a message at or below it again. While locked, this browser's
//    own records go at the next unlock, before anything of the store is used.
const SEALED_ROW_KIND = 'sealed-reaction', SEALED_RESULT_ROW_KIND = 'sealed-result', SEALED_OWN_ROW_KIND = 'sealed-own';
const sealedHiddenKind = kind => kind === SEALED_ROW_KIND || kind === SEALED_RESULT_ROW_KIND || kind === SEALED_OWN_ROW_KIND;
const SEALED_ROWS_PER_CHAT = 1024, SEALED_CHATS = 64, SEALED_DONE_PER_CHAT = 1024, SEALED_WAIT_PER_CHAT = 64;
const SEALED_RECORD_BYTES = 40960, SEALED_RECORD_ROWS = 1200, SEALED_SHARE_MAX = 512, SEALED_RESERVE_MAX = 64, SEALED_GAPS_MAX = 512, RX_REPLAY_DAYS = 30;
const SEALED_REACTION_PAD = 160, SEALED_SEQ_MAX = 2 ** 31, SEALED_NUMBERED = 2 ** 40;
const SEALED_SHARE_KEY = JSON.stringify(['sealed-share']);
const sealedRows = new Map();        // reactionLogKey → Map(row id → hidden row) still to open here
const sealedFailed = new Map();      // reactionLogKey → Set(row id) of rows that did not open here
const sealedAnswerFrom = new Map();  // reactionLogKey → where the catch-up being put in the page starts
const sealedAnswerStarts = new Set(); // reactionLogKey of a newest page whose rows start before its first line
const sealedFull = new Map();        // reactionLogKey → a catch-up whose rows did not all fit here
const sealedFailedRows = new Map();  // reactionLogKey → rows set aside as not opened (sealedRowFailed)
const sealedPositions = new Map();   // bk → newest hidden row id an installed answer of this page covered
const sealedInstalled = new Map();   // reactionLogKey → position up to which every row of the chat is in the page
const sealedLive = new Map();        // reactionLogKey → the socket an answer of the chat was installed on
const sealedAsked = new Map();       // reactionLogKey → {socket, tries, timer}: a catch-up asked for, not answered
const sealedBusy = new Map();        // reactionLogKey → history answers of this chat being processed
const sealedMore = new Set();        // reactionLogKey: the rest of a catch-up is on its way
const sealedEpochs = new Map();      // reactionLogKey → Clear History count (work started before it is dropped)
let sealedEpochAll = 0;
const sealedEpoch = key => sealedEpochAll + (sealedEpochs.get(key) || 0);
const sealedBufTarget = target => typeof _dmTarget === 'function' ? _dmTarget(target) : target;
const sealedChatKey = (connId,target) => [connId,reactionFold(connId,sealedBufTarget(target))];
const sealedDoneKey = (connId,target) => JSON.stringify([...sealedChatKey(connId,target),'sealed-done']);
const sealedWaitKey = (connId,target) => JSON.stringify([...sealedChatKey(connId,target),'sealed-wait']);
// Records that are never given up with ordinary reaction history (updateReactionHistory).
const sealedKeptRecord = key => key === SEALED_SHARE_KEY;
const sealedSetOf = (map,key) => { let set = map.get(key); if (!set) { if (map.size >= SEALED_CHATS) map.delete(map.keys().next().value); map.set(key,set = new Set()); } return set; };
const sealedWireOk = text => typeof text === 'string' && text.length <= 1024 &&
  (text.startsWith(E2E_REACTION_DM_PREFIX) || text.startsWith(E2E_REACTION_PSK_PREFIX));
const sealedSha = async text => {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text)));
  return Array.from(digest.subarray(0,16),b=>b.toString(16).padStart(2,'0')).join('');
};

// The hidden rows of a history answer (`ev.lines` keeps only the messages). Nothing else sees them.
function takeSealedRows(ev) {
  if (!Array.isArray(ev?.lines)) return [];
  const hidden = [], kept = [];
  for (const line of ev.lines) (line && sealedHiddenKind(line.kind) ? hidden : kept).push(line);
  if (hidden.length) ev.lines = kept;
  return hidden;
}

// History answer frames ask for the hidden rows (the newest page and catch-ups; inbox
// previews of one line do not need them). A catch-up names this page's own position in the
// hidden rows apart from its messages'.
// (Every catch-up names its request — sealedHistoryFrame: its answer, to this socket only, is told
// from another source's, codex-rx32.)
let sealedReqSeq = 0;
// A live Signal message of this chat was opened past lines this browser had not seen (it kept
// their keys): an encrypted reaction among them can be opened only here — the account's other
// browsers do not have those keys — so the chat's reactions are caught up now (its rows after
// this page's position: a catch-up when its history is in the page, else its newest page, which
// brings those after this browser's saved position), and its pass opens them with the kept keys
// and puts them in the chat's record, where the other browsers find them (codex-rx28).
// (Pending until the answer to its own request is in the page — asked once per connection and
// lock, and asked again after a reconnect or an unlock (retrySealedReactions) when that answer
// never came, codex-rx30/32.)
const sealedSkipPending = new Map();   // bk → {connId, target, ws, gen, req}: the socket and lock generation it was asked on (ws null: not yet), its request id
// A history answer is in the page (`cover`): it ends a pending skipped-key catch-up only when it is
// the answer to that very request (its id) — never another, older or delayed answer of the chat,
// whatever it covers (codex-rx31/32) — and holds all it asked for (one that says more comes
// leaves it pending: asked again after a reconnect or an unlock, from where the page is then).
function sealedSkipAnswered(connId,target,cover) {
  const k = bk(connId,_dmTarget(target)), p = sealedSkipPending.get(k);
  if (p && cover && typeof p.req === 'string' && cover.req === p.req && !cover.more) sealedSkipPending.delete(k);
}
// The "status" log — the network console, and the private chat with the user named "status" —
// has no reaction catch-up (accepted limit, codex-rx34): no position, no catch-up of its own.
const sealedStatusLog = target => { const t = String(target || '').toLowerCase(); return t === 'status' || t === '\u200bstatus'; };
// Its encrypted reactions go through 0.5.49's live handling, sending and receiving: never read
// from or written to a shared record, never numbered or caught up (accepted limit, codex-rx35).
const sealedLiveOnly = target => sealedStatusLog(target) || sealedStatusLog(_dmTarget(target));
// A catch-up answer that covers nothing although it was to — its read was cut off: the vault
// was locked during it (on another device), or a file could not be read. Its reactions may be
// missing here: the chat no longer counts as caught up, so a newer live reaction never moves
// its position past them (it asks for the chat's catch-up instead); otherwise they come with
// the next reconnect's or reload's catch-up (accepted limit, codex-rx34).
function sealedAnswerInterrupted(connId,target) {
  if (!connId || typeof target !== 'string' || !target || sealedStatusLog(target)) return;
  sealedLive.delete(reactionLogKey(connId,target));
}
function sealedCatchUpSkipped(connId,target) {
  if (sealedStatusLog(target) || sealedStatusLog(_dmTarget(target))) return;   // (no catch-up there, codex-rx34)
  const name = _dmTarget(target), k = bk(connId,name), prior = sealedSkipPending.get(k);
  if (prior && prior.ws === ws) return;
  if (!prior) {
    if (sealedSkipPending.size >= 4 * SEALED_CHATS) sealedSkipPending.delete(sealedSkipPending.keys().next().value);
    sealedSkipPending.set(k,{connId,target:name,ws:null});
  }
  sealedSkipAsk(k);
}
function sealedSkipAsk(k) {
  const p = sealedSkipPending.get(k);
  if (!p || !window.E2E?.keyReady || !_wsReady() || !reactionEnabled(p.connId)) return;
  p.ws = ws; p.gen = E2E._lockGen;
  const key = reactionLogKey(p.connId,p.target), installed = sealedInstalled.get(key) || 0;
  const last = typeof _lastMsgId !== 'undefined' ? _lastMsgId[k] || 0 : 0;
  // (Its own request id: only the answer to it ends it, sealedSkipAnswered, codex-rx32.)
  p.req = 'rxs' + (++sealedReqSeq);
  if (installed > 0) { wsend({type:'sync',conn_id:p.connId,target:p.target,after_id:Math.max(last,installed),hidden_after:installed,req:p.req,
    reactions_after:typeof reactionLogAfter === 'function' ? reactionLogAfter(p.connId,p.target) : 0}); return; }
  // (A chat whose history is not in this page — an inbox preview: its newest page, paced with the
  // other bulk requests, so an inbox of many chats sends no burst.)
  const frame = {type:'get_logs',conn_id:p.connId,target:p.target,limit:200,req:p.req};
  if (typeof _wsendBulk === 'function') _wsendBulk(frame); else wsend(frame);
}
// History requests carry what the server needs for the reactions (`sealed`, this page's position
// in the chat's hidden rows); their messages are asked exactly as before (rule 0).
function sealedHistoryFrame(obj) {
  if (obj?.type === 'sync') {
    const k = bk(obj.conn_id,obj.target), covered = sealedPositions.get(k);
    const frame = {...obj,sealed:true,...(Number.isSafeInteger(covered) && obj.hidden_after === undefined ? {hidden_after:covered} : {})};
    // (Every catch-up names its request: its answer — to this socket only — is told from another
    // source's, codex-rx32.)
    if (frame.req === undefined) frame.req = 'rxq' + (++sealedReqSeq);
    return frame;
  }
  if (obj?.type === 'get_logs' && (obj.limit == null || obj.limit >= 20)) {
    // (The newest page: from this browser's saved position in the chat's reactions.)
    const saved = obj.before == null ? sealedSavedPositions()[bk(obj.conn_id,obj.target)] : null;
    return {...obj,sealed:true,...(Number.isSafeInteger(saved) && saved > 0 ? {hidden_after:saved} : {})};
  }
  return obj;
}

// A history answer of `target` (its buffer name) is being put in the page.
function sealedHistoryStart(connId,target) {
  const key = reactionLogKey(connId,target);
  sealedBusy.set(key,(sealedBusy.get(key) || 0) + 1);
}
// The answer is in the page: only now does what it covers count (`cover`: registerSealedRows'
// answer), and the chat's rows that wait are opened.
function sealedHistoryDone(connId,target,cover = null) {
  const key = reactionLogKey(connId,target), left = (sealedBusy.get(key) || 1) - 1;
  if (left > 0) sealedBusy.set(key,left); else { sealedBusy.delete(key); sealedAnswerFrom.delete(key); sealedAnswerStarts.delete(key); }
  if (cover) { sealedInstallCover(connId,target,cover); sealedSkipAnswered(connId,target,cover); }
  // Not while the chat shows a window of the past, nor while the rest of a catch-up is coming.
  const frozen = typeof _historyView !== 'undefined' && _historyView?.bk === bk(connId,_dmTarget(target));
  if (left <= 0 && !frozen && !sealedMore.has(key)) kickSealedPass(connId,target);
  // (Shared-key rows keep no ratchet order: those of a page shown in a window of the past — a
  // message opened from search or an old notice — are opened with it, codex-rx17.)
  else if (left <= 0 && frozen && sealedPendingRows(connId,target,'psk').length) {
    void sealedRecordLoad(connId,target).then(()=>runSealedPskPass(connId,target)).catch(()=>{});
  }
  void applySealedWaiting(connId,target);
}
function sealedInstallCover(connId,target,cover) {
  const key = reactionLogKey(connId,target), k = bk(connId,target);
  if (cover.socket !== ws) return;
  const installed = sealedInstalled.get(key) || 0;
  // (A catch-up extends what the page holds only from a range it holds; the newest page starts one.)
  if (cover.after === null || cover.after === undefined || cover.after <= installed) {
    if (cover.upto > installed) {
      if (sealedInstalled.size >= 4 * SEALED_CHATS && !sealedInstalled.has(key)) sealedInstalled.delete(sealedInstalled.keys().next().value);
      sealedInstalled.set(key,cover.upto);
    }
    if (cover.upto > (sealedPositions.get(k) || 0)) {
      sealedPositions.delete(k);
      if (sealedPositions.size >= 4 * SEALED_CHATS) sealedPositions.delete(sealedPositions.keys().next().value);
      sealedPositions.set(k,cover.upto);
    }
    sealedLive.set(key,ws);
    sealedSavePositionSoon(connId,target);
  }
  // (The reactions that did not fit in the answer: those alone.)
  if (cover.more) sealedRowsFollow(connId,target);
}
// The rest of a chat's reactions that did not fit in an answer, asked at once — reactions only:
// its messages are all in the page already (the final review's rule). From the newest message this
// page has; the rows from where they are.
function sealedRowsFollow(connId,target) {
  const key = reactionLogKey(connId,target), installed = sealedInstalled.get(key) || 0;
  if (!installed || !_wsReady()) return;
  const name = _dmTarget(target), last = typeof _lastMsgId !== 'undefined' ? _lastMsgId[bk(connId,name)] || 0 : 0;
  wsend({type:'sync',conn_id:connId,target:name,after_id:Math.max(last,installed),hidden_after:installed,
    reactions_after:typeof reactionLogAfter === 'function' ? reactionLogAfter(connId,name) : 0});
}

// Registers the hidden rows of a history answer for `target` (its buffer name). `covered`: the
// committed position the answer covers up to (the newest page and a catch-up; null for an older
// page), never past a row this page could not keep; `after`: where a catch-up was asked from.
// `more`: the server has more after it, asked for at once. Returns what the answer covers, for
// sealedHistoryDone (it counts once the answer is in the page).
function registerSealedRows(connId,target,rows,covered = null,more = false,after = null,hiddenAfter = null,starts = false,tail = false,lowest = null,req = null) {
  if (!connId || typeof target !== 'string') return null;
  const key = reactionLogKey(connId,target);
  // (`starts`: the newest page, which starts this page's range; with `hiddenAfter` (this
  // browser's saved position, codex-rx10) its rows before its first line are in its pass too.)
  // (Where its rows start: the server's `hidden_after`, which can be behind its messages'
  // `after` — the rows are what this page's position is about, codex-rx9.)
  const rowsFrom = Number.isSafeInteger(hiddenAfter) ? hiddenAfter : after;
  let full = 0;
  for (const row of Array.isArray(rows) ? [...rows].sort((a,b)=>(a?.id || 0) - (b?.id || 0)) : []) {
    if (!row || !Number.isSafeInteger(row.id) || row.id <= 0 || !Number.isSafeInteger(row.ts) || typeof row.text !== 'string') continue;
    if (full || row.kind !== SEALED_ROW_KIND) continue;
    // (`irc_recipient`: the nick a private row was addressed to — ours then: codex-rx15.)
    if (addSealedRow(connId,target,{id:row.id,ts:row.ts,from:row.from,text:row.text,recipient:row.irc_recipient,
      recipientKnown:typeof row.irc_recipient === 'string'}) === 'full') full = row.id;
  }
  const asked = sealedAsked.get(key);
  if (asked) { clearTimeout(asked.timer); sealedAsked.delete(key); }
  // (A catch-up of this page — each names its request, sealedHistoryFrame — always says what it
  // covers: one that says nothing was cut off, codex-rx32. The newest page: app.js knows when it
  // was to, and says so through sealedAnswerInterrupted.)
  if (!starts && typeof req === 'string' && (covered === null || covered === undefined)) sealedAnswerInterrupted(connId,target);
  if (!Number.isSafeInteger(covered) || covered <= 0) return null;
  const upto = full ? Math.min(covered,full - 1) : covered;
  // (Where this catch-up starts, while it is put in the page: sealedRowsForAnswer.)
  if (Number.isSafeInteger(rowsFrom)) sealedAnswerFrom.set(key,Math.min(rowsFrom,sealedAnswerFrom.get(key) ?? rowsFrom));
  if (starts && Number.isSafeInteger(rowsFrom)) sealedAnswerStarts.add(key);
  // (The rest of a catch-up is asked for once this part is in the page: sealedInstallCover. A
  // page whose rows did not all fit here goes on once the rows here are opened: sealedDrained.)
  if (more === true && !full) sealedMore.add(key); else sealedMore.delete(key);
  // (A queue that filled holds this chat's later messages back until the rest of its rows came:
  // an answer from at or before where it filled that fits lifts it, codex-rx12.)
  if (full) sealedFull.set(key,{connId,target,msgAfter:Number.isSafeInteger(after) ? after : 0,at:full,asked:false});
  else if (sealedFull.has(key) && Number.isSafeInteger(rowsFrom) && rowsFrom < sealedFull.get(key).at) sealedFull.delete(key);
  // (A tail — the newest messages of a backlog past the server's read budget — holds none from
  // where it was asked: its reactions cover nothing from there, codex-rx12.)
  const a = Number.isSafeInteger(after) ? after : Number.isSafeInteger(lowest) && lowest > 0 ? lowest - 1 : null;
  const tailUpto = tail === true && Number.isSafeInteger(a) ? Math.min(upto,a) : upto;
  return {upto:tailUpto,after:!starts && Number.isSafeInteger(rowsFrom) ? rowsFrom : null,socket:ws,more:more === true && !full,
    starts:starts === true,req:typeof req === 'string' ? req : null};
}

// 'added', 'known' (waiting already, or done), 'full' (no room: not kept), or false (not one).
// (`recipient`: the nick a private row was addressed to; `recipientKnown`: as the server kept it,
// which a copy that came another way — tried with our nick of now — takes, codex-rx16.)
function addSealedRow(connId,target,row) {
  if (!sealedWireOk(row.text) || typeof row.from !== 'string' || !row.from || row.from.length > 64) return false;
  const key = reactionLogKey(connId,target);
  const recipient = typeof row.recipient === 'string' && row.recipient && row.recipient.length <= 64 ? row.recipient : null;
  const known = !!(recipient && row.recipientKnown);
  if (sealedRowDone(connId,target,row.id)) return 'known';
  if (sealedFailed.get(key)?.has(row.id)) {
    // (Set aside after it did not open with the nick it was tried with: with the nick the server
    // kept for it, it is tried again.)
    const aside = sealedFailedRows.get(key)?.get(row.id);
    if (aside && known && aside.text === row.text && aside.recipient !== recipient) {
      aside.recipient = recipient; aside.recipientKnown = true;
      sealedRetryFailed(r=>r === aside);
    }
    // (Set aside while its sender was ignored, and no longer: tried again, codex-rx22.)
    else if (aside?.ignoredAside && aside.text === row.text && !isIgnored(aside.from)) {
      aside.ignoredAside = false;
      sealedRetryFailed(r=>r === aside);
    }
    return 'known';
  }
  let rows = sealedRows.get(key);
  if (!rows) {
    if (sealedRows.size >= SEALED_CHATS) sealedEvictQueue(sealedRows.keys().next().value);
    sealedRows.set(key,rows = new Map());
  }
  const prior = rows.get(row.id);
  if (prior?.text === row.text) {
    if (known && !prior.recipientKnown) { prior.recipient = recipient; prior.recipientKnown = true; }
    return 'known';
  }
  if (!rows.has(row.id) && rows.size >= SEALED_ROWS_PER_CHAT) return 'full';
  rows.set(row.id,{id:row.id,ts:row.ts,from:row.from,text:row.text,kind:SEALED_ROW_KIND,sealedReaction:true,
    recipient,recipientKnown:known,connId,target:_dmTarget(target)});
  return 'added';
}
// A chat's queue that gives way to another chat's (rows waiting in more than SEALED_CHATS
// chats): its position goes back to before its first row not opened, and its history counts as
// not in the page on this connection, so those rows come again with its next catch-up instead
// of being skipped (codex-rx13).
function sealedEvictQueue(key) {
  const rows = sealedRows.get(key);
  sealedRows.delete(key);
  const ids = [...(rows?.keys() || [])];
  if (!ids.length) return;
  const low = Math.min(...ids) - 1, row = rows.get(ids[0]);
  if ((sealedInstalled.get(key) || 0) > low) sealedInstalled.set(key,low);
  sealedLive.delete(key);
  const k = row?.connId ? bk(row.connId,row.target) : null;
  if (k && (sealedPositions.get(k) || 0) > low) sealedPositions.set(k,low);
}
// The account's reaction store is read (rows already done here are known).
function sealedStoreReady() {
  return Promise.resolve(loadReactionHistory(true)?.ready).catch(()=>{});
}
function sealedRowDone(connId,target,id) {
  // (A row the chat's record left to be opened again — its entry gave way — is not done here
  // either, whatever this browser's own list says: codex-rx10.)
  if ((sealedRecordOf(connId,target)?.g || []).includes(id)) return false;
  const done = loadReactionHistory(true)?.records.get(sealedDoneKey(connId,target));
  if (Array.isArray(done) && done.includes(id)) return true;
  return sealedRecordHasRow(connId,target,id);
}

// Rows still to be opened here, in the order the server received them (their log ids). `mode`:
// 'dm' (Signal) — only those every earlier row of the chat is in the page for — or 'psk'. (A
// Signal one never skips a message's key whatever is in the page: e2e.js `noSkip`.)
function sealedPendingRows(connId,target,mode) {
  const rows = sealedRows.get(reactionLogKey(connId,target));
  if (!rows?.size) return [];
  const prefix = mode === 'psk' ? E2E_REACTION_PSK_PREFIX : E2E_REACTION_DM_PREFIX;
  const upto = mode === 'psk' ? Infinity : sealedInstalled.get(reactionLogKey(connId,target)) || 0;
  return [...rows.values()].filter(row=>row.text.startsWith(prefix) && row.id <= upto && sealedRowPending(connId,target,row))
    .sort((a,b)=>a.id-b.id);
}
// Signal rows of a history answer's own range (its `lines`, being put in the page now): those
// up to its last line, from its first one (or within what the page already holds). They are
// opened in the answer's own reactions' pass, after its messages (rule 0); nothing of another
// answer's range goes with it.
// (Only within the answer's own messages: a reaction logged after an older page's last message,
// or an answer of reactions alone, waits for the page that holds the messages around it —
// accepted limit, owner decision after codex-rx20.)
function sealedRowsForAnswer(connId,target,lines) {
  const ids = (Array.isArray(lines) ? lines : []).map(l=>l?.id).filter(id=>Number.isSafeInteger(id) && id > 0);
  if (!ids.length) return [];
  const key = reactionLogKey(connId,target), installed = sealedInstalled.get(key) || 0, from = sealedAnswerFrom.get(key);
  // (A catch-up from what this page holds: its rows before its first line are in its range
  // too — they go in the same pass, before the messages after them, codex-rx8.)
  const low = Math.min(...ids,Number.isSafeInteger(from) && (from <= installed || sealedAnswerStarts.has(key)) ? from + 1 : Infinity), high = Math.max(...ids);
  const rows = sealedRows.get(key);
  return [...(rows?.values() || [])].filter(row=>row.text.startsWith(E2E_REACTION_DM_PREFIX) && row.id <= high &&
    (row.id >= low || row.id <= installed) && sealedRowPending(connId,target,row)).sort((a,b)=>a.id-b.id);
}
// Signal rows that wait for earlier rows of their chat to reach the page.
function sealedRowsAhead(connId,target) {
  const rows = sealedRows.get(reactionLogKey(connId,target)), upto = sealedInstalled.get(reactionLogKey(connId,target)) || 0;
  return [...(rows?.values() || [])].filter(row=>row.text.startsWith(E2E_REACTION_DM_PREFIX) && row.id > upto && sealedRowPending(connId,target,row));
}
function sealedRowPending(connId,target,row) {
  const key = reactionLogKey(connId,target);
  return !!row && sealedRows.get(key)?.get(row.id) === row && !sealedFailed.get(key)?.has(row.id) && !sealedRowDone(connId,target,row.id);
}
// A row that did not open here although nothing changed meanwhile. Not recorded as done: a
// reload or unlock tries again (a shared-key one also when a channel key is installed).
// It leaves the queue for a list of its own (codex-rx10: it never holds a queue place), from
// which a retry (unlock, a channel key installed) puts it back.
function sealedRowFailed(connId,target,row,quiet = false) {
  const key = reactionLogKey(connId,target);
  if (sealedRows.get(key)?.get(row?.id) !== row) return;
  const failed = sealedSetOf(sealedFailed,key);
  if (failed.size >= 4 * SEALED_ROWS_PER_CHAT) failed.delete(failed.values().next().value);
  failed.add(row.id);
  let aside = sealedFailedRows.get(key);
  if (!aside) sealedFailedRows.set(key,aside = new Map());
  if (aside.size >= SEALED_ROWS_PER_CHAT) aside.delete(aside.keys().next().value);
  aside.set(row.id,row);
  sealedRows.get(key)?.delete(row.id);
  if (!sealedRows.get(key)?.size) sealedRows.delete(key);
  if (!quiet) noteSealedUnavailable(connId,target);
  sealedDrained(key);
}
// Rows set aside as not opened (`which` of them) go back in the queue, to be tried again.
function sealedRetryFailed(which = () => true) {
  for (const [key,aside] of sealedFailedRows) {
    for (const [id,row] of aside) {
      if (!which(row)) continue;
      let rows = sealedRows.get(key);
      if (!rows) sealedRows.set(key,rows = new Map());
      if (rows.size >= SEALED_ROWS_PER_CHAT) break;
      rows.set(id,row);
      aside.delete(id);
      sealedFailed.get(key)?.delete(id);
    }
    if (!aside.size) sealedFailedRows.delete(key);
  }
}
// A contact's Signal session was set up anew here (they restarted it, or it is the first): their
// reactions set aside because the session before could not open them go back in the chat's
// queue and are tried in its next pass with this one (codex-rx14: the messages were opened by
// the recovery pass, the reaction stayed missing).
function sealedSessionReplaced(connId,nick) {
  const target = _dmTarget(nick), key = reactionLogKey(connId,target);
  let any = false;
  sealedRetryFailed(row=>{
    const hit = row.connId === connId && reactionLogKey(row.connId,row.target) === key && row.text.startsWith(E2E_REACTION_DM_PREFIX);
    if (hit) any = true;
    return hit;
  });
  if (any) kickSealedPass(connId,target);
}
// Said once per chat and page (codex-rx3 #14): only what is known.
const sealedToldUnavailable = new Set(), sealedUnavailableDue = new Map();
function noteSealedUnavailable(connId,target) {
  const key = reactionLogKey(connId,target);
  if (sealedToldUnavailable.has(key) || sealedUnavailableDue.has(key)) return;
  sealedUnavailableDue.set(key,setTimeout(()=>{
    sealedUnavailableDue.delete(key);
    const aside = sealedFailedRows.get(key), failed = sealedFailed.get(key);
    const left = [...(failed || [])].filter(id=>aside?.has(id) && !aside.get(id).ignoredAside && !sealedRowDone(connId,target,id)).length;
    if (!left || sealedToldUnavailable.has(key) || typeof sysMsg !== 'function') return;
    if (sealedToldUnavailable.size >= 256) sealedToldUnavailable.delete(sealedToldUnavailable.values().next().value);
    sealedToldUnavailable.add(key);
    try {
      sysMsg(connId,_dmTarget(target),`🔐 ${left === 1 ? 'An encrypted reaction' : left+' encrypted reactions'} in this chat could not be opened on this device. This device tries again when you reload the page or unlock encrypted chats.`,'system',{noUnread:true});
    } catch (_) {}
  },15000));
}
function dropSealedRow(connId,target,id) {
  const key = reactionLogKey(connId,target), rows = sealedRows.get(key);
  rows?.delete(id);
  if (rows && !rows.size) sealedRows.delete(key);
  sealedDrained(key);
  sealedSavePositionSoon(connId,target);
}
// This browser's position in a chat's reactions, kept across visits (codex-rx10): every row up
// to it was opened (or set aside) here. A newest page asks for the rows after it, so a reaction
// made before that page is opened in its place on the next visit, before the messages after it.
const sealedSavedSlot = () => 'cryptirc-rx-pos-v1:' + currentUser;
function sealedSavedPositions() {
  try { const v = JSON.parse(localStorage.getItem(sealedSavedSlot()) || '{}'); return v && typeof v === 'object' ? v : {}; } catch (_) { return {}; }
}
const sealedSaveDue = new Map();
function sealedSavePositionSoon(connId,target) {
  const key = reactionLogKey(connId,target);
  if (sealedSaveDue.has(key)) return;
  sealedSaveDue.set(key,setTimeout(()=>{
    sealedSaveDue.delete(key);
    const installed = sealedInstalled.get(key) || 0;
    if (!installed || sealedLive.get(key) !== ws) return;
    // (Rows that wait, and rows set aside to be tried again, keep it behind them: codex-rx11.)
    const waiting = [...(sealedRows.get(key)?.keys() || []),...(sealedFailedRows.get(key)?.keys() || [])].filter(id=>id <= installed);
    // (Nor past the first row a queue that filled could not keep, codex-rx13.)
    const held = sealedFull.get(key)?.at;
    const position = Math.min(waiting.length ? Math.min(...waiting) - 1 : installed,Number.isSafeInteger(held) ? held - 1 : Infinity);
    const all = sealedSavedPositions(), k = bk(connId,_dmTarget(target));
    if ((all[k] || 0) >= position) return;
    delete all[k];
    all[k] = position;
    const keys = Object.keys(all);
    for (const old of keys.slice(0,Math.max(0,keys.length - 512))) delete all[old];
    try { localStorage.setItem(sealedSavedSlot(),JSON.stringify(all)); } catch (_) {}
  },1000));
}
// A catch-up whose rows did not all fit here (SEALED_ROWS_PER_CHAT) goes on from the installed
// position once half of them are opened (codex-rx9: a full queue never ends the catch-up).
function sealedDrained(key) {
  const full = sealedFull.get(key);
  if (!full || full.asked || (sealedRows.get(key)?.size || 0) > SEALED_ROWS_PER_CHAT / 2) return;
  full.asked = true;   // (the hold stays until that answer came: registerSealedRows)
  const installed = sealedInstalled.get(key) || 0;
  if (installed > 0 && _wsReady()) wsend({type:'sync',conn_id:full.connId,target:_dmTarget(full.target),after_id:Math.max(installed,full.msgAfter),
    hidden_after:installed,reactions_after:typeof reactionLogAfter === 'function' ? reactionLogAfter(full.connId,full.target) : 0});
}

// Whether every row of the chat logged before now has reached this page on the current socket.
function sealedCaughtUp(connId,target) {
  const key = reactionLogKey(connId,target);
  // (Never while rows that did not fit here wait outside the queue: a later row would move the
  // position past them, codex-rx13.)
  if (sealedLive.get(key) !== ws || !ws || sealedMore.has(key) || sealedBusy.get(key) > 0 || sealedAsked.has(key) || sealedFull.has(key)) return false;
  const wanted = (connId+'/'+_dmTarget(target)).toLowerCase();
  const asked = name => typeof name === 'string' && name.toLowerCase() === wanted;
  try {
    if (typeof _pendingSyncs !== 'undefined' && [..._pendingSyncs].some(asked)) return false;
    if (typeof _pendingLogs !== 'undefined' && [..._pendingLogs.keys()].some(asked)) return false;
  } catch (_) {}
  return true;
}
// Asks for the chat's catch-up from its installed position (or its newest page). Stays asked
// until an answer comes: again after 20 s … 2 min on this socket, and again on a new one.
function sealedAsk(connId,target) {
  const key = reactionLogKey(connId,target), prior = sealedAsked.get(key);
  if (prior && prior.socket === ws) return;
  if (prior) clearTimeout(prior.timer);
  const entry = {socket:ws,tries:0,timer:null};
  sealedAsked.set(key,entry);
  const send = () => {
    if (!_wsReady() || sealedAsked.get(key) !== entry || entry.socket !== ws) { if (sealedAsked.get(key) === entry) sealedAsked.delete(key); return; }
    const name = _dmTarget(target), installed = sealedInstalled.get(key) || 0;
    if (installed > 0) wsend({type:'sync',conn_id:connId,target:name,after_id:installed,reactions_after:reactionLogAfter(connId,name)});
    else wsend({type:'get_logs',conn_id:connId,target:name,limit:200});
    entry.timer = setTimeout(()=>{
      if (sealedAsked.get(key) !== entry) return;
      if (!sealedRowsAhead(connId,target).length || entry.tries >= 12) { sealedAsked.delete(key); return; }
      entry.tries++;
      send();
    },Math.min(120000,20000 * 2 ** Math.min(entry.tries,3)));
  };
  send();
}

// The rows of a chat that wait here are opened now, in order, after the chat's shared record.
function kickSealedPass(connId,target) {
  if (!window.E2E?.keyReady) return;
  const key = reactionLogKey(connId,target);
  if (sealedBusy.get(key) > 0) return;
  void sealedRecordLoad(connId,target).then(()=>{
    // (Rows the record says are done — another browser opened them — leave the queue.)
    for (const row of [...(sealedRows.get(key)?.values() || [])]) if (sealedRowDone(connId,target,row.id)) dropSealedRow(connId,target,row.id);
    if (sealedPendingRows(connId,target,'dm').length && typeof e2eStageSealedReactions === 'function') {
      e2eStageSealedReactions(connId,_e2eRealTarget(_dmTarget(target)));
    }
    const ahead = sealedRowsAhead(connId,target);
    if (ahead.length) {
      if (sealedCaughtUp(connId,target) && ahead.every(row=>row.liveSocket === ws)) {
        sealedInstalled.set(key,Math.max(sealedInstalled.get(key) || 0,...ahead.map(row=>row.id)));
        if (typeof e2eStageSealedReactions === 'function') e2eStageSealedReactions(connId,_e2eRealTarget(_dmTarget(target)));
      } else sealedAsk(connId,target);
    }
    if (sealedPendingRows(connId,target,'psk').length) runSealedPskPass(connId,target);
    // (After the chat's passes, in its queue: sealedUnstall.)
    if (sealedFull.has(key) && typeof _e2eEnqueue === 'function') void _e2eEnqueue(connId,_e2eRealTarget(_dmTarget(target)),()=>sealedUnstall(connId,target));
  });
}
// A message of a Signal chat was opened (a history pass, a live line): its reactions that wait for
// an earlier line of their chain (e2e.js `noSkip`) are tried again, after it in the chat's queue.
const sealedOpenedDue = new Set();
function sealedMessageOpened(connId,target) {
  const name = _dmTarget(target), key = reactionLogKey(connId,name);
  if (!sealedRows.get(key)?.size || sealedOpenedDue.has(key)) return;
  sealedOpenedDue.add(key);
  setTimeout(()=>{ sealedOpenedDue.delete(key); kickSealedPass(connId,name); },0);
}
// THE rule that reactions never hold messages back (codex-rx22/23, final review): a chat's queue
// that filled asks the rest of its reactions once half of its rows are opened (sealedDrained);
// its messages are never held for them. Once the chat's
// passes have run, the rows they left — rows the chat cannot open now, whatever the reason (its
// encryption method changed, no session or key here, its contact ignored, the record could not
// be written) — are set aside, to be tried again (unlock, reload, a new session or key), and the
// catch-up goes on to the newer messages.
function sealedUnstall(connId,target) {
  const key = reactionLogKey(connId,target), full = sealedFull.get(key);
  if (!full || full.asked) return;
  for (const row of [...(sealedRows.get(key)?.values() || [])]) if (sealedRowPending(connId,target,row)) sealedRowFailed(connId,target,row);
}
// Every chat with rows waiting (after an unlock or a new connection): deferred clears first,
// then our own reactions not yet written to their records, then the passes.
let sealedRetriedFor = null;
async function retrySealedReactions() {
  if (!window.E2E?.keyReady) return;
  // (A new connection or an unlock: a change notice may have been missed meanwhile. Any other
  // state refresh reads nothing again.)
  const fresh = sealedRetriedFor?.ws !== ws || sealedRetriedFor?.gen !== E2E._lockGen;
  sealedRetriedFor = {ws,gen:E2E._lockGen};
  if (fresh) sealedRecordsStale();
  await sealedStoreReady();
  void flushSealedShares();
  // Every chat whose history is in the page reads its record (one loaded while encryption was
  // locked had none read), one after another.
  const chats = typeof buffers === 'undefined' ? [] : Object.keys(buffers).map(k=>[k.slice(0,k.indexOf('/')),k.slice(k.indexOf('/')+1)])
    .filter(([connId,target])=>connId && target && target !== 'status' && reactionEnabled(connId))
    .map(([connId,target])=>[connId,sealedSpelling(connId,target)]);
  if (fresh) void (async () => { for (const [connId,target] of chats) await sealedRecordLoad(connId,target,true).catch(()=>null); })();
  for (const rows of sealedRows.values()) {
    const row = rows.values().next().value;
    if (row?.connId) kickSealedPass(row.connId,row.target);
  }
  // (A catch-up asked because keys were skipped, whose answer never came — the connection
  // dropped, codex-rx30, or the vault was locked meanwhile, codex-rx32: asked again.)
  for (const [k,p] of [...sealedSkipPending]) if (p.ws !== ws || p.gen !== E2E._lockGen) sealedSkipAsk(k);
}

// A live encrypted reaction the server kept (ev.msg_id): parked with its row, opened by its
// chat's pass. It arrived live on this socket (see kickSealedPass and the shared-key pass).
function parkSealedReaction(ev,wire) {
  const target = _dmTarget(ev.target);
  // (A private one: the nick it was addressed to, as the server says — a replay can bring one
  // addressed to our earlier nick — else our nick of now.)
  const told = typeof ev.irc_recipient === 'string' && ev.irc_recipient ? ev.irc_recipient : null;
  const added = addSealedRow(ev.conn_id,target,{id:ev.msg_id,ts:ev.ts,from:ev.from,text:wire,
    recipient:/^[#&+!]/.test(target) ? null : told || getNick(ev.conn_id),recipientKnown:!!told});
  if (added !== 'added' && added !== 'known') return false;
  const row = sealedRows.get(reactionLogKey(ev.conn_id,target))?.get(ev.msg_id);
  // (Live on this socket, unless the server marked it as playback.)
  if (row && !ev.history) row.liveSocket = ws;
  return true;
}

// ── What a reaction says ────────────────────────────────────────────────────────────────
// {ref, emoji, remove, seq} (seq 0: an older CryptIRC's).
function sealedReactionData(plaintext) {
  try {
    const data = JSON.parse(plaintext);
    const emoji = data?.emoji === -1 ? (reactionEmojiValid(data.e) ? data.e : null) :
      Number.isInteger(data?.emoji) && data.emoji >= 0 ? CHAT_REACTION_EMOJI[data.emoji] : null;
    if (data?.v !== 1 || !encryptedReactionReference(data.ref) || !emoji || (data.remove !== 0 && data.remove !== 1)) return null;
    let seq = 0;
    if (data.s !== undefined) {
      if (!Number.isSafeInteger(data.s) || data.s < 1 || data.s > SEALED_SEQ_MAX || (data.s % 2 === 0) !== (data.remove === 1)) return null;
      seq = data.s;
    }
    return {ref:data.ref,emoji:canonicalReactionEmoji(emoji),remove:data.remove === 1,seq};
  } catch (_) { return null; }
}
// The plaintext of a reaction we send: padded to SEALED_REACTION_PAD bytes.
function sealedReactionPlaintext(reference,emoji,remove,seq) {
  const index = CHAT_REACTION_EMOJI.indexOf(emoji);
  // (No number — the private chat with "status", as 0.5.49 sent them: none.)
  const body = {v:1,ref:reference,emoji:index,...(index < 0 ? {e:emoji} : {}),remove:remove ? 1 : 0,...(seq > 0 ? {s:seq} : {})};
  const bare = new TextEncoder().encode(JSON.stringify({...body,p:''})).length;
  if (bare > SEALED_REACTION_PAD) throw new Error('reaction too large');
  return JSON.stringify({...body,p:' '.repeat(SEALED_REACTION_PAD - bare)});
}
// The order of a change (design 3): numbered above every unnumbered one; unnumbered by row.
const sealedOrderOf = (seq,row) => seq > 0 ? SEALED_NUMBERED + seq : (Number.isSafeInteger(row) && row > 0 ? row : 0);
// The next operation number for our own reaction: above the highest known here and in the
// record `rec` (its applied change and the number another browser claimed: sealedReserveSeq).
function sealedNextSeq(connId,target,msgId,reference,emoji,remove,rec = sealedRecordOf(connId,target)) {
  const state = chatReactions.get(reactionKey(connId,target,reference,true));
  const saved = storedReaction(connId,target,msgId,true);
  const fromOrder = o => o > SEALED_NUMBERED ? o - SEALED_NUMBERED : 0;
  const known = Math.max(fromOrder(state?.rowOrder?.[emoji]?.[''] || 0),
    saved?.reference === reference ? fromOrder(reactionRowOrders(saved.rowOrder)[emoji]?.[''] || 0) : 0,
    fromOrder(rec?.e?.[sealedEntryKey(reference,emoji,'')]?.[0] || 0),
    fromOrder(rec?.r?.[sealedReserveKey(reference,emoji)] || 0),
    // (The highest number this account claimed in the chat: it outlives entries the record
    // gives way for, so a click is never numbered below one already sent, codex-rx10.)
    Number.isSafeInteger(rec?.n) ? rec.n : 0);
  const odd = known % 2 === 1;
  return known + (remove ? (odd ? 1 : 2) : (odd ? 2 : 1));
}
// The person a change is kept under: our own '', or the authenticated nick (design 4).
const sealedActor = (connId,op) => op.own ? '' : sealedRecordFold(connId,op.from);

// ── The shared record of a chat (design 1) ────────────────────────────────────────────────
// Kept here as one snapshot {blob, rec, clear} (the record, the exact bytes it was read as, and
// the chat's clear mark the server gave with it): a replacement is built from a snapshot and
// sent as replacing exactly those bytes; nothing else in between counts. Every change notice,
// new connection or unlock moves the entry's generation on; a read is done again until it
// began at the current generation, so a notice that comes while a read is under way is never
// lost. Cleared on lock (clearEncryptedChatReactions), never filled by a read that began under
// another key.
const sealedRecords = new Map();   // record name → {connId, target, snap: {blob, rec, clear} | null, loading, gen, read}
async function sealedRecordName(connId,target) {
  const real = _e2eRealTarget(_dmTarget(target));
  return '__rx_' + await sealedSha(JSON.stringify(['rx-record-v1',connId,sealedRecordFold(connId,real)]));
}
// The spelling to name a chat's record by when all there is is its window's key (lowercased:
// under a rule that lowercases ASCII letters only, `#CAFÉ` is not `#café`, codex-rx13): the one
// this page read the record under, else the open window's own.
function sealedSpelling(connId,lowered) {
  const name = sealedRecordNames.get(reactionLogKey(connId,lowered)), entry = name ? sealedRecords.get(name) : null;
  if (entry?.connId === connId && typeof entry.target === 'string') return entry.target;
  if (typeof active !== 'undefined' && active?.conn_id === connId && typeof active.target === 'string' &&
      String(active.target).toLowerCase() === String(lowered).toLowerCase()) return active.target;
  return lowered;
}
// An entry's key: the message, the emoji and the person, as one JSON array (a nick can hold
// any character, `|` among them). A claimed number's (`r`): the message and the emoji.
const sealedEntryKey = (ref,emoji,actor) => JSON.stringify([ref,emoji,actor]);
const sealedReserveKey = (ref,emoji) => JSON.stringify([ref,emoji]);
function sealedEntryParts(k) {
  try {
    const parts = JSON.parse(k);
    return Array.isArray(parts) && parts.length === 3 && parts.every(p=>typeof p === 'string') ? parts : null;
  } catch (_) { return null; }
}
const sealedRecordNames = new Map();   // reactionLogKey → its record's name (set when read)
function sealedRecordOf(connId,target) {
  if (sealedLiveOnly(target)) return null;
  return sealedRecords.get(sealedRecordNames.get(reactionLogKey(connId,target)))?.snap?.rec || null;
}
// The chat's clear mark as its record was last read (0: none known).
function sealedRecordClearOf(connId,target) {
  if (sealedLiveOnly(target)) return 0;
  const snap = sealedRecords.get(sealedRecordNames.get(reactionLogKey(connId,target)))?.snap;
  return snap?.clear || 0;
}
// (`g`: rows below the floor whose entries the record gave way for, opened again: codex-rx9.)
function sealedRecordHasRow(connId,target,id) {
  const rec = sealedRecordOf(connId,target);
  return !!rec && (rec.d.includes(id) || id <= (rec.f || 0)) && !(rec.g || []).includes(id);
}
// Every cached record is read again before it is next used (a new connection, an unlock).
function sealedRecordsStale() { for (const entry of sealedRecords.values()) entry.gen++; }
const sealedEmptyRecord = () => ({v:1,e:Object.create(null),r:Object.create(null),d:[],f:0,g:[],n:0});
const sealedClearOf = reply => Number.isSafeInteger(reply?.rx_clear) && reply.rx_clear > 0 ? reply.rx_clear : 0;
async function sealedOpenRecord(name,blob) {
  if (!blob) return sealedEmptyRecord();
  const bytes = await aesDecryptBlob(blob,_e2eCtxSession(name));
  try {
    const rec = JSON.parse(new TextDecoder().decode(bytes));
    if (rec?.v !== 1 || !rec.e || typeof rec.e !== 'object' || !Array.isArray(rec.d)) throw new Error('bad record');
    const e = Object.create(null), r = Object.create(null);
    for (const [k,v] of Object.entries(rec.e)) if (sealedEntryParts(k) && Array.isArray(v)) e[k] = v;
    for (const [k,v] of Object.entries(rec.r && typeof rec.r === 'object' ? rec.r : {})) if (Number.isSafeInteger(v) && v > SEALED_NUMBERED) r[k] = v;
    return {v:1,e,r,d:rec.d.filter(Number.isSafeInteger),f:Number.isSafeInteger(rec.f) ? rec.f : 0,
      g:Array.isArray(rec.g) ? rec.g.filter(Number.isSafeInteger).slice(-SEALED_GAPS_MAX) : [],
      n:Number.isSafeInteger(rec.n) && rec.n > 0 ? rec.n : 0};
  } finally { bytes.fill(0); }
}
// The record's plaintext: always exactly SEALED_RECORD_BYTES, so its size says nothing of what
// it holds. Over that, adds give way first (oldest first), then removals (one stays while the
// add it undoes can still be read from history), then the lowest rows.
function sealedRecordBytes(rec,channel = false) {
  const next = {v:1,e:nullTable(rec.e),r:nullTable(rec.r),d:[...rec.d].sort((a,b)=>a-b),f:rec.f || 0,g:[...(rec.g || [])],n:rec.n || 0};
  // (Over the bound, the oldest opened rows leave the list — never raising the floor, which
  // would count every older row as opened, also one no browser ever saw: codex-rx11. A row that
  // left may be opened again if it is fetched again: a shared-key one simply applies again.)
  while (next.d.length > SEALED_RECORD_ROWS) next.d.shift();
  const size = () => new TextEncoder().encode(JSON.stringify({...next,p:''})).length;
  const since = Math.floor(Date.now()/1000) - (RX_REPLAY_DAYS + 1) * 86400;
  const rank = k => next.e[k][1] === 1 && next.e[k][4] >= since ? 1 : 0;
  let keys = null;
  while (size() > SEALED_RECORD_BYTES) {
    keys ||= Object.keys(next.e).sort((a,b)=>rank(a) - rank(b) || next.e[a][4] - next.e[b][4] || (a < b ? -1 : 1));
    if (keys.length) {
      // (In a channel its row is no longer marked opened either — below the floor, as a gap —
      // so a browser that comes back opens it again from the server's history while that keeps
      // it (codex-rx8/9). A Signal row cannot be opened twice: its key was used; it stays done.)
      const k = keys.shift(), row = next.e[k][5];
      delete next.e[k];
      if (channel && Number.isSafeInteger(row) && row > 0) {
        next.d = next.d.filter(id=>id !== row);
        // (Also above the floor: it overrides every browser's own "opened" list, codex-rx12.)
        if (!next.g.includes(row)) next.g = [...next.g,row].slice(-SEALED_GAPS_MAX);
      }
    }
    else if (next.d.length) next.d.shift();
    else break;
  }
  return {rec:next,plain:new TextEncoder().encode(JSON.stringify({...next,p:' '.repeat(Math.max(0,SEALED_RECORD_BYTES - size()))}))};
}
// Reads the chat's record (once, and again whenever its generation moved on) and applies it.
async function sealedRecordLoad(connId,target,fresh = false) {
  if (sealedLiveOnly(target)) return null;   // (no shared record there, codex-rx35)
  if (!window.E2E?.keyReady || typeof _e2eRequestSession !== 'function') return null;
  const master = E2E.e2eEncKey;
  const name = await sealedRecordName(connId,target);
  // (Locked, or another key, meanwhile: nothing is kept.)
  if (!E2E.keyReady || E2E.e2eEncKey !== master) return null;
  let entry = sealedRecords.get(name);
  if (!entry) {
    if (sealedRecords.size >= 4 * SEALED_CHATS) sealedRecords.delete(sealedRecords.keys().next().value);
    sealedRecords.set(name,entry = {connId,target:_dmTarget(target),snap:null,loading:null,gen:1,read:0});
  } else if (fresh) entry.gen++;
  if (sealedRecordNames.size >= 8 * SEALED_CHATS) sealedRecordNames.delete(sealedRecordNames.keys().next().value);
  sealedRecordNames.set(reactionLogKey(connId,target),name);
  if (entry.loading) return entry.loading;
  if (entry.snap && entry.read === entry.gen) return entry.snap.rec;
  entry.loading = (async () => {
    for (let reads = 0; reads < 4 && entry.read !== entry.gen; reads++) {
      const gen = entry.gen;
      const reply = await _e2eRequestSession(name);
      if (!reply || E2E.e2eEncKey !== master || !E2E.keyReady || sealedRecords.get(name) !== entry) break;
      try {
        const rec = await sealedOpenRecord(name,reply.blob || '');
        if (E2E.e2eEncKey !== master || sealedRecords.get(name) !== entry) break;
        entry.snap = {blob:reply.blob || '',rec,clear:sealedClearOf(reply)};
        entry.read = gen;
        await sealedPurgeCleared(connId,target,entry.snap.clear);
        await applySealedRecord(connId,target,rec);
      } catch (_) { break; /* Unreadable (another key): nothing of it is applied. */ }
    }
    return entry.snap?.rec || null;
  })().finally(()=>{
    entry.loading = null;
    // (Moved on again during the last read: read once more, a moment later.)
    if (entry.snap && entry.read !== entry.gen && sealedRecords.get(name) === entry) setTimeout(()=>void sealedRecordLoad(connId,target),1000);
  });
  return entry.loading;
}
// The server says a chat record of this account changed (e2e.js routes e2e_rx_changed); `rev`
// is what it holds now (its SHA-256, '' when removed): one held here already is not read again.
async function receiveSealedRecordChanged(ev) {
  if (typeof ev?.partner !== 'string' || !ev.partner.startsWith('__rx_')) return;
  let entry = sealedRecords.get(ev.partner);
  if (entry?.snap && typeof ev.rev === 'string' && (entry.snap.blob ? await _e2eSha256Hex(entry.snap.blob) : '') === ev.rev &&
      (Number.isSafeInteger(ev.clear) ? ev.clear : 0) <= (entry.snap.clear || 0)) return;
  if (!entry && window.E2E?.keyReady && typeof buffers !== 'undefined') {
    // (Not read here yet: the open chat it belongs to, if any, reads it now.)
    for (const k of Object.keys(buffers)) {
      const cut = k.indexOf('/'), connId = k.slice(0,cut), target = sealedSpelling(connId,k.slice(cut+1));
      if (!connId || !target || !reactionEnabled(connId)) continue;
      if (await sealedRecordName(connId,target) === ev.partner) { await sealedRecordLoad(connId,target,true); return; }
    }
    return;
  }
  if (entry && window.E2E?.keyReady) void sealedRecordLoad(entry.connId,entry.target,true);
}
// Changes the chat's record: `change(next, clear)` edits `next` (built from one snapshot, with
// that snapshot's clear mark) and says whether it changed anything. Sent as replacing exactly
// that snapshot's bytes (compare and swap) and naming the mark; after a refusal, built again
// from what the server holds now. True once stored (or nothing to change); false when it could
// not be (the caller keeps what it had).
async function sealedRecordUpdate(connId,target,change) {
  if (!window.E2E?.keyReady) return false;
  const master = E2E.e2eEncKey, name = await sealedRecordName(connId,target);
  if (!E2E.keyReady || E2E.e2eEncKey !== master) return false;
  let entry = sealedRecords.get(name);
  if (!entry?.snap || entry.read !== entry.gen) { await sealedRecordLoad(connId,target); entry = sealedRecords.get(name); }
  if (!entry?.snap) return false;
  let snap = entry.snap;
  for (let attempt = 0; attempt < 6; attempt++) {
    const gen = entry.gen, clear = snap.clear || 0;
    const next = {v:1,e:nullTable(snap.rec.e),r:nullTable(snap.rec.r),d:[...snap.rec.d],f:Math.max(snap.rec.f || 0,clear),g:[...(snap.rec.g || [])],n:snap.rec.n || 0};
    if (!change(next,clear)) return true;
    const {rec,plain} = sealedRecordBytes(next,typeof _e2eIsChan === 'function' && _e2eIsChan(_e2eRealTarget(_dmTarget(target))));
    let blob;
    try { blob = await aesEncryptBlob(plain,_e2eCtxSession(name)); } catch (_) { return false; } finally { plain.fill(0); }
    if (E2E.e2eEncKey !== master) return false;
    const req = crypto.randomUUID();
    const done = await _e2eReq({type:'e2e_store_session',partner:name,blob,expect:snap.blob ? await _e2eSha256Hex(snap.blob) : '',rx_clear:clear,req},
      'e2e_session_committed',8000,ev=>ev.req === req && ev.partner === name,0);
    if (done?.ok) {
      if (sealedRecords.get(name) === entry && E2E.e2eEncKey === master) {
        entry.snap = {blob,rec,clear};
        if (entry.gen === gen) entry.read = gen;
      }
      return true;
    }
    if (!done || typeof done.conflict !== 'string') return false;
    try {
      const current = {blob:done.conflict,rec:await sealedOpenRecord(name,done.conflict),clear:Math.max(clear,sealedClearOf(done))};
      if (E2E.e2eEncKey !== master) return false;
      if (sealedRecords.get(name) === entry) entry.snap = current;
      snap = current;
      await sealedPurgeCleared(connId,target,current.clear);
      await applySealedRecord(connId,target,current.rec);
    } catch (_) { return false; }
  }
  return false;
}
// Puts `entries` ({ref, emoji, actor, order, remove, nick, own, pos}) and opened `rows` in the
// chat's record. An entry about something from before the chat's last Clear History (`pos`:
// its message's or row's log id, at or below the mark) is never written (design 8); our own
// one also releases the number it claimed. True once stored; 'cleared' when everything given
// was from before the clear; false when it could not be stored.
async function sealedRecordPut(connId,target,entries,rows = []) {
  let dropped = false;
  const stored = await sealedRecordUpdate(connId,target,(next,clear)=>{
    const keep = entries.filter(e=>!((e.pos || 0) > 0 && e.pos <= clear));
    dropped = entries.length > 0 && !keep.length;
    let changed = false;
    const now = Math.floor(Date.now()/1000);
    for (const e of keep) {
      const rk = sealedReserveKey(e.ref,e.emoji);
      if (e.own && next.r[rk] && next.r[rk] <= e.order) { delete next.r[rk]; changed = true; }
      const k = sealedEntryKey(e.ref,e.emoji,e.actor), prior = next.e[k], row = Number.isSafeInteger(e.row) && e.row > 0 ? e.row : 0;
      // (A confirmed live change of an older CryptIRC — no number, `recv` — goes in the order it
      // came: after the change the record holds when its row is later (or the server kept none),
      // at the highest number seen, so a delayed numbered copy is still refused, codex-rx27.)
      const order = e.recv && prior ? Math.max(prior[0],e.order) : e.order;
      const later = e.recv && prior && order === prior[0] && (!row || row > (prior[5] || 0));
      if (prior && prior[0] >= order && !later) continue;
      next.e[k] = [order,e.remove ? 1 : 0,String(e.nick || '').slice(0,64),e.own ? 1 : 0,now,row,...(e.recv ? [1] : [])];
      changed = true;
    }
    for (const row of rows) {
      if (next.g.includes(row)) { next.g = next.g.filter(id=>id !== row); changed = true; continue; }
      if (Number.isSafeInteger(row) && row > next.f && !next.d.includes(row)) { next.d.push(row); changed = true; }
    }
    return changed;
  });
  return stored && dropped ? 'cleared' : stored;
}
// Our next operation number on (message, emoji), claimed in the chat's shared record before
// the reaction is sent: every browser of the account numbers above every number another one
// claimed, so the last click wins everywhere (design 3). 0 when it could not be claimed.
async function sealedReserveSeq(connId,target,msgId,reference,emoji,remove) {
  let seq = 0;
  const ok = await sealedRecordUpdate(connId,target,next=>{
    seq = sealedNextSeq(connId,target,msgId,reference,emoji,remove,next);
    next.n = Math.max(next.n || 0,seq);
    const rk = sealedReserveKey(reference,emoji);
    delete next.r[rk];
    next.r[rk] = SEALED_NUMBERED + seq;
    // (A claim whose reaction was never sent stays until the bound: the oldest go first.)
    for (const k of Object.keys(next.r).slice(0,Math.max(0,Object.keys(next.r).length - SEALED_RESERVE_MAX))) delete next.r[k];
    return true;
  });
  return ok && seq > 0 && seq <= SEALED_SEQ_MAX ? seq : 0;
}
// A chat's record says it was cleared (its clear mark) later than this browser last knew:
// everything this browser keeps of the chat up to the mark goes (saved chips, the send
// journal's and pending entries, done and waiting rows), here and in this page, before the
// record is applied (codex-rx6 #3: a browser that missed the clear's notice).
const sealedPurgedHere = new Map();   // the chat's clear-mark key → the mark this page dropped its own state up to
async function sealedPurgeCleared(connId,target,mark) {
  if (!(mark > 0)) return;
  const cache = loadReactionHistory(true);
  if (!cache) return;
  await cache.ready;
  const chat = sealedChatKey(connId,target), markKey = JSON.stringify([...chat,'sealed-clear']);
  // (Already in the store — another tab of this browser saved the clear first: this page still
  // drops what it holds and shows of the chat up to the mark, once, codex-rx20.)
  const saved = (cache.records.get(markKey) || 0) >= mark;
  if (saved && (sealedPurgedHere.get(markKey) || 0) >= mark) return;
  // (Work on the chat under way now is dropped, as with a Clear History here: sealedEpoch.)
  const ek = JSON.stringify(chat);
  sealedEpochs.set(ek,(sealedEpochs.get(ek) || 0) + 1);
  const scope = JSON.stringify(chat).slice(0,-1)+',', fold = chat[1];
  const inChat = e => e?.connId === connId && reactionFold(connId,_dmTarget(e.target || '')) === fold;
  const ok = saved || await updateReactionHistory(reactionHistorySlot(true),cache.master,records=>{
    for (const [key,entry] of [...records]) {
      if (reactionReceiptId(key)) { if (inChat(entry) && entry.msgId <= mark) records.delete(key); continue; }
      if (key === SEALED_SHARE_KEY) {
        const left = (Array.isArray(entry) ? entry : []).filter(e=>!inChat(e) || sealedWaitsPast(e,mark));
        records.delete(key);
        if (left.length) records.set(key,left);
        continue;
      }
      if (!key.startsWith(scope)) continue;
      let id;
      try { id = JSON.parse(key)[2]; } catch (_) { continue; }
      if (Number.isSafeInteger(id) && id <= mark) records.delete(key);
      else if (id === 'sealed-wait' || id === 'sealed-done') {
        records.delete(key);
        const left = (Array.isArray(entry) ? entry : []).filter(r=>id === 'sealed-done' ? r > mark : sealedWaitsPast(r,mark));
        if (left.length) records.set(key,left);
      }
    }
    records.delete(markKey);
    records.set(markKey,mark);
  });
  if (!ok) return;
  if (sealedPurgedHere.size >= 4 * SEALED_CHATS && !sealedPurgedHere.has(markKey)) sealedPurgedHere.delete(sealedPurgedHere.keys().next().value);
  sealedPurgedHere.set(markKey,Math.max(mark,sealedPurgedHere.get(markKey) || 0));
  for (const [key,state] of [...chatReactions]) if (state.encrypted && key.startsWith(scope)) chatReactions.delete(key);
  const rows = sealedRows.get(reactionLogKey(connId,target));
  for (const id of [...(rows?.keys() || [])]) if (id <= mark) rows.delete(id);
  refreshReactionRows(connId,_dmTarget(target));
}
// A message with this verified reference is shown: what the chat's record (as read here) holds
// for it and this page does not have yet is applied (codex-rx8: also beyond what waited here).
const sealedFilling = new Set();
// A record's entries by message reference (built once per record read).
const sealedRecordIndex = new WeakMap();
function sealedRecordKeysFor(rec,reference) {
  let index = sealedRecordIndex.get(rec);
  if (!index) {
    index = new Map();
    for (const k of Object.keys(rec.e)) {
      const ref = sealedEntryParts(k)?.[0];
      if (ref) index.set(ref,[...(index.get(ref) || []),k]);
    }
    sealedRecordIndex.set(rec,index);
  }
  return index.get(reference) || [];
}
function sealedRecordFill(connId,target,reference) {
  const rec = typeof sealedRecords === 'undefined' ? null : sealedRecordOf(connId,target);
  if (!rec || !encryptedReactionReference(reference) || !sealedRecordKeysFor(rec,reference).length) return;
  const message = getBuf(connId,target).find(m=>m.reactionRef === reference && m.encrypted === true);
  const records = loadReactionHistory(true)?.records;
  const busy = reactionLogKey(connId,target) + '\n' + reference;
  if (!message || !records || sealedFilling.has(busy) || sealedClearedAt(records,reactionHistoryKey(connId,target,message.id))) return;
  const state = chatReactions.get(reactionKey(connId,target,reference,true));
  const saved = storedReaction(connId,target,message.id,true);
  const known = (emoji,actor) => Math.max(state?.rowOrder?.[emoji]?.[actor] || 0,
    saved?.reference === reference ? reactionRowOrders(saved.rowOrder)[emoji]?.[actor] || 0 : 0);
  const ops = [];
  for (const k of sealedRecordKeysFor(rec,reference)) {
    const parts = sealedEntryParts(k), v = rec.e[k];
    if (!parts || !Array.isArray(v) || !isReactionEmoji(parts[1])) continue;
    const order = Number.isSafeInteger(v[0]) ? v[0] : 0, row = Number.isSafeInteger(v[5]) ? v[5] : 0, recv = v[6] === 1;
    // (A change taken in the order it came, at the number already applied here: when its row is
    // later, or — one the server kept no row of — when it differs from what is shown, codex-rx27/28.)
    const last = saved?.reference === reference ? reactionRowOrders(saved.rowLast)[parts[1]]?.[parts[2]] || 0 : 0;
    const shownNow = !!(state?.entries || (saved?.reference === reference ? reactionEntryMap(saved.entries,connId) : null))?.get(parts[1])?.has(parts[2]);
    const later = recv && known(parts[1],parts[2]) === order && (row ? row > last : shownNow === (v[1] === 1));
    if (!order || (known(parts[1],parts[2]) >= order && !later)) continue;
    ops.push({row,ref:parts[0],emoji:parts[1],actor:parts[2],order,remove:v[1] === 1,from:String(v[2] || ''),own:v[3] === 1,recv});
  }
  if (!ops.length) return;
  sealedFilling.add(busy);
  void applySealedOps(connId,target,ops,null,[]).catch(()=>{}).finally(()=>sealedFilling.delete(busy));
}
// Applies the record's state here (every key at its order: an older change never undoes it).
async function applySealedRecord(connId,target,rec) {
  const ops = [];
  for (const [k,v] of Object.entries(rec?.e || {})) {
    const parts = sealedEntryParts(k);
    if (!parts || !Array.isArray(v)) continue;
    const [ref,emoji,actor] = parts;
    if (!encryptedReactionReference(ref) || !isReactionEmoji(emoji)) continue;
    ops.push({row:Number.isSafeInteger(v[5]) ? v[5] : 0,ref,emoji,actor,order:Number.isSafeInteger(v[0]) ? v[0] : 0,remove:v[1] === 1,from:String(v[2] || ''),own:v[3] === 1,
      recv:v[6] === 1});
  }
  if (ops.length) await applySealedOps(connId,target,ops,null,[]);
}

// ── Applying changes here ───────────────────────────────────────────────────────────────
// The message with this verified reference shown here, or null (a Signal message's reference
// is derived from its ciphertext; never taken from a saved record by its id).
async function sealedMessageFor(connId,target,ref) {
  const rows = getBuf(connId,target);
  const ready = m => m.id && m.encrypted === true && (!m._dmHistoryState || m._dmHistoryState === 'ready') &&
    (!m._pskHistoryState || m._pskHistoryState === 'ready' || m._pskHistoryState === 'archive');
  const found = rows.find(m=>ready(m) && m.reactionRef === ref);
  if (found) return found;
  if (typeof restoreSignalReactionReference !== 'function') return null;
  for (const m of rows.slice(-512)) {
    if (!ready(m) || m.reactionRef || m._dmHistoryState !== 'ready' || !m._dmHistoryWire) continue;
    await restoreSignalReactionReference(connId,m);
    if (m.reactionRef === ref) return m;
  }
  return null;
}
// Changes (`ops`: {row, ref, emoji, actor, order, remove, from, own}) in ONE write of this
// browser's store, with `doneRows` marked done: applied to their messages, or kept until those
// are shown (sealed-wait). Fenced by the chat's clear generation. Returns whether it was written.
async function applySealedOps(connId,target,ops,current = null,doneRows = [],pending = []) {
  target = _dmTarget(target);
  const key = reactionLogKey(connId,target), epoch = sealedEpoch(key);
  const live = () => (!current || current()) && sealedEpoch(key) === epoch;
  const cache = loadReactionHistory(true);
  if (!cache) return false;
  await cache.ready;
  if (!live()) return false;
  const placed = [];
  for (const op of ops) {
    const shown = (op.own || !isIgnored(op.from)) && reactionAllows(connId,op.emoji,true) && reactionEnabled(connId);
    placed.push({op,shown,message:shown ? await sealedMessageFor(connId,target,op.ref) : null});
  }
  if (!live()) return false;
  const committed = await updateReactionHistory(reactionHistorySlot(true),cache.master,records=>{
    for (const {op,shown,message} of placed) {
      if (message) {
        const anchor = reactionAnchors.get(reactionAnchorKey(connId,message.id))?.reference || storedReaction(connId,target,message.id,true)?.anchor;
        saveReactionChange(records,reactionHistoryKey(connId,target,message.id),anchor,op.ref,op.emoji,op.remove === true,
          op.from,op.actor,0,undefined,op.order || 0,op.row || 0,op.recv === true);
      } else if (shown) keepSealedWaiting(records,sealedWaitKey(connId,target),op);
    }
    if (doneRows.length) markSealedDone(records,connId,target,doneRows);
    for (const entry of pending) putSealedShare(records,entry);
  },false,live);
  if (!committed) return false;
  for (const {op,message} of placed) if (message) refreshCommittedReaction(cache,connId,target,message.id,op.ref,true,true);
  return true;
}
function markSealedDone(records,connId,target,rows) {
  const doneKey = sealedDoneKey(connId,target);
  const done = (Array.isArray(records.get(doneKey)) ? records.get(doneKey) : []).filter(Number.isSafeInteger);
  for (const row of rows) if (Number.isSafeInteger(row) && row > 0 && !done.includes(row)) done.push(row);
  done.sort((a,b)=>a-b);
  records.delete(doneKey);
  records.set(doneKey,done.slice(-SEALED_DONE_PER_CHAT));
}
function keepSealedWaiting(records,waitKey,op) {
  const same = w => w?.ref === op.ref && w.emoji === op.emoji && w.actor === op.actor;
  // (`op` over a waiting change of the same key: by its number, as everywhere, codex-rx39.)
  const over = w => (w.order || 0) <= (op.order || 0);
  const waiting = (Array.isArray(records.get(waitKey)) ? records.get(waitKey) : []).filter(w=>!(same(w) && over(w)));
  if (waiting.some(same)) return;
  // (`row`: its own place in the chat's history, for a Clear History while its message is not here.)
  waiting.push({ref:op.ref,emoji:op.emoji,actor:op.actor,order:op.order || 0,remove:op.remove === true,from:op.from,
    ...(Number.isSafeInteger(op.row) && op.row > 0 ? {row:op.row} : {}),...(op.recv === true ? {recv:true} : {})});
  records.delete(waitKey);
  records.set(waitKey,waiting.slice(-SEALED_WAIT_PER_CHAT));
}
// Records rows as done here (a row whose reaction says nothing valid).
function recordSealedDone(connId,target,row) {
  return applySealedOps(connId,target,[],null,[row]);
}
// An opened reaction (row 0: one the server did not keep): into the chat's record first, then
// applied here with its row marked done (design 1). False: not stored; nothing changed here.
// `local` (a pass in the chat's queue, rule 0): never the record's own read or write there — kept
// in this browser's store, as what the record held when it was read says, and written to the
// record right after, outside the queue (flushSealedShares).
async function sealedCommitOpened(connId,target,row,from,data,current,local = false) {
  // (No number — an older CryptIRC's, taken only live: in the order it came, codex-rx27.)
  const op = {row,ref:data.ref,emoji:data.emoji,remove:data.remove,from,own:false,order:sealedOrderOf(data.seq,row),recv:!data.seq};
  op.actor = sealedActor(connId,op);
  // (Its place for Clear History: the message it is about when it is in the page, else its row.)
  const message = await sealedMessageFor(connId,target,data.ref);
  const pos = message?.id || row;
  // (Local: a row from before the chat's last Clear History the record was read with is done —
  // nothing of it is shown.)
  if (local && pos > 0 && pos <= sealedRecordClearOf(connId,target)) return row ? recordSealedDone(connId,target,row) : true;
  const stored = local ? false : await sealedRecordPut(connId,target,[{...op,nick:from,pos}],row ? [row] : []);
  // (A row from before the chat's last Clear History: done, nothing of it is shown.)
  if (stored === 'cleared') return true;
  // Not written to the record now: what it says is kept here, pending, in the same write that
  // applies it, and written to the record later (flushSealedShares) — so the ratchet can move on:
  // its key is never needed again (codex-rx10). False only if that write failed too.
  if (!stored) {
    // (What the record held when it was read wins here too, by the record's own rule — sealedRecordPut:
    // a change that would lose there is not applied.)
    const prior = local ? sealedRecordOf(connId,target)?.e?.[sealedEntryKey(op.ref,op.emoji,op.actor)] : null;
    const order = op.recv && prior ? Math.max(prior[0],op.order) : op.order;
    const later = op.recv && prior && order === prior[0] && (!row || row > (prior[5] || 0));
    const shown = prior && prior[0] >= order && !later ?
      {...op,order:prior[0],remove:prior[1] === 1,from:String(prior[2] || from),row:prior[5] || 0,recv:prior[6] === 1 && (prior[5] || 0) === (row || 0)} : {...op,order};
    const kept = await applySealedOps(connId,target,[shown],current,row ? [row] : [],[{connId,target:_dmTarget(target),ref:op.ref,
      emoji:op.emoji,remove:op.remove === true,order:op.order,nick:from,actor:op.actor,own:false,row,id:message?.id || 0,...(op.recv ? {recv:true} : {})}]);
    if (kept) setTimeout(()=>void flushSealedShares(),local ? 0 : 30000);
    return kept;
  }
  // What the record holds for it wins here too: a change that lost there is not applied.
  const won = sealedRecordOf(connId,target)?.e?.[sealedEntryKey(op.ref,op.emoji,op.actor)];
  const applied = won && won[0] >= op.order && !(won[0] === op.order && !op.recv) ?
    {...op,order:won[0],remove:won[1] === 1,from:String(won[2] || from),row:won[5] || 0,recv:won[6] === 1 && (won[5] || 0) === (row || 0)} : op;
  return applySealedOps(connId,target,[applied],current,row ? [row] : []);
}
// A Signal reaction of the pass, opened: e2e.js calls this before it saves the ratchet position
// that used its key (design 2).
async function sealedSignalCommit(connId,target,row,plaintext,current) {
  const data = sealedReactionData(plaintext);
  if (!data) { await recordSealedDone(connId,target,row.id); return true; }
  return sealedCommitOpened(connId,target,row.id,row.from,data,current,true);
}

// Changes kept for messages not shown here yet: applied once they are, in one write.
const sealedWaitChecks = new Set();
async function applySealedWaiting(connId,target) {
  target = _dmTarget(target);
  const cache = loadReactionHistory(true), waitKey = sealedWaitKey(connId,target), key = reactionLogKey(connId,target);
  if (!cache || sealedWaitChecks.has(waitKey)) return;
  await cache.ready;
  const waiting = cache.records.get(waitKey);
  if (!Array.isArray(waiting) || !waiting.length) return;
  const epoch = sealedEpoch(key);
  sealedWaitChecks.add(waitKey);
  try {
    const shown = [];
    for (const op of waiting) {
      if (!op || !encryptedReactionReference(op.ref) || !isReactionEmoji(op.emoji) || typeof op.actor !== 'string') continue;
      const message = await sealedMessageFor(connId,target,op.ref);
      if (message) shown.push({op,message});
    }
    if (!shown.length || sealedEpoch(key) !== epoch) return;
    const committed = await updateReactionHistory(reactionHistorySlot(true),cache.master,records=>{
      for (const {op,message} of shown) {
        const anchor = reactionAnchors.get(reactionAnchorKey(connId,message.id))?.reference || storedReaction(connId,target,message.id,true)?.anchor;
        // (With its row: its place for a Clear History, and an older CryptIRC's change in the order it came.)
        saveReactionChange(records,reactionHistoryKey(connId,target,message.id),anchor,op.ref,op.emoji,op.remove === true,op.from,
          op.actor,0,undefined,op.order || 0,Number.isSafeInteger(op.row) ? op.row : 0,op.recv === true);
      }
      const applied = new Set(shown.map(({op})=>JSON.stringify([op.ref,op.emoji,op.actor,op.order])));
      const left = (records.get(waitKey) || []).filter(op=>!applied.has(JSON.stringify([op?.ref,op?.emoji,op?.actor,op?.order])));
      records.delete(waitKey);
      if (left.length) records.set(waitKey,left);
    },false,()=>sealedEpoch(key) === epoch);
    if (committed) for (const {op,message} of shown) refreshCommittedReaction(cache,connId,target,message.id,op.ref,true,true);
  } finally { sealedWaitChecks.delete(waitKey); }
}
const sealedWaitDue = new Map();
function scheduleSealedWaiting(connId,target) {
  const key = sealedWaitKey(connId,target);
  if (sealedWaitDue.has(key)) return;
  sealedWaitDue.set(key,setTimeout(()=>{ sealedWaitDue.delete(key); void applySealedWaiting(connId,target); },0));
}
function sealedWaiting(connId,target) {
  const cache = reactionHistory.get(true);
  if (!cache || cache.user !== currentUser) return false;
  const waiting = cache.records.get(sealedWaitKey(connId,target));
  return Array.isArray(waiting) && waiting.length > 0;
}

// ── Shared-key rows (design 6) ───────────────────────────────────────────────────────────
// Opened in log order with the key that is current for them, under one rule for every row: the
// history admission (the time sealed into it within the 30 days the server keeps such rows).
// A numbered one is then ordered by its number against the shared record; an unnumbered one
// (CryptIRC 0.5.49 and older) only when it came live on this socket (not a playback) within the
// hour, as such reactions always were. Not ready (settings, a key loading or rotating): tried
// again a few times over the next minutes. One that does not open with the keys here fails
// like a Signal row (the chat says so, quietly) and is tried again when a channel key is
// installed (sealedKeysChanged), at unlock or at reload.
const sealedPskRetry = new Map();   // reactionLogKey → {timer, tries}
function runSealedPskPass(connId,target) {
  const generation = E2E._lockGen, account = currentUser, socket = ws;
  const real = _e2eRealTarget(_dmTarget(target)), key = reactionLogKey(connId,target), epoch = sealedEpoch(key);
  const current = () => E2E.keyReady && E2E._lockGen === generation && currentUser === account && ws === socket && reactionEnabled(connId) &&
    sealedEpoch(key) === epoch;
  const later = () => {
    const prior = sealedPskRetry.get(key) || {timer:null,tries:0};
    if (prior.timer || prior.tries >= 8) return;
    prior.tries++;
    prior.timer = setTimeout(()=>{
      prior.timer = null;
      // (Rows set aside because the chat could not open them then come back for this try.)
      sealedRetryFailed(r=>r.pskNotNow === true && reactionLogKey(r.connId,r.target) === key);
      runSealedPskPass(connId,target);
    },Math.min(120000,1000 * 2 ** prior.tries));
    sealedPskRetry.set(key,prior);
  };
  let aside = false;
  _e2eEnqueue(connId,real,async()=>{
    await loadReactionHistory(true)?.ready;
    for (const row of sealedPendingRows(connId,target,'psk')) {
      if (!current()) return;
      if (!sealedRowPending(connId,target,row)) continue;
      // (Someone else's whatever our nick is now: the server keeps a row only for a reaction that
      // was not ours when it came — a nick someone else used while we were away can be ours now,
      // codex-rx36.)
      // (Its sender ignored: not opened in this pass, and not counted as opened either — set
      // aside quietly, it opens when history brings it again once they are no longer ignored, or
      // at unlock or reload, codex-rx22.)
      if (isIgnored(row.from)) { row.ignoredAside = true; sealedRowFailed(connId,target,row,true); continue; }
      // (The chat's encryption settings still being checked: it waits, as its messages do.)
      if (typeof e2eTargetState === 'function' && e2eTargetState(real,{conn_id:connId,receivedReaction:true})?.mode === 'blocked') { later(); return; }
      // (A private row: opened as addressed to the nick it came to, which may not be ours now —
      // the server keeps that nick with the row, codex-rx15.) With the chat's saved shared key,
      // as its messages in history are, whatever method the chat uses now (codex-rx23: a chat
      // that moved to Signal keeps its shared key for older messages and their reactions).
      const ingress = _e2eCapturePskIngress(connId,real,row.from,row.text,'history',row.recipient || undefined);
      const attempt = ingress ? _e2eCapturePskAttempt(ingress) : null;
      // (Not openable now — no shared key for it here: set aside, to be tried again (later, a
      // key installed, unlock, reload), never left in the queue where a full one holds the
      // chat's reaction catch-up back, codex-rx22.)
      if (!(attempt?.slots || []).some(slot=>slot && E2E.channelKeys?.[slot])) {
        row.pskNotNow = true;
        sealedRowFailed(connId,target,row);
        aside = true;
        continue;
      }
      row.pskNotNow = false;
      let result = null;
      try {
        result = await e2eDecryptIncoming(row.from,real,row.text,{conn_id:connId,live:false,kind:'Privmsg',reaction:true,
          historyReaction:e2ePskHistoryReactionGrant(row.text),pskIngress:ingress,pskAttempt:attempt});
      } catch (_) { result = null; }
      if (!current()) return;
      const data = result?.encrypted && !result.duplicate && typeof result.plaintext === 'string' ? sealedReactionData(result.plaintext) : null;
      const fresh = Number.isSafeInteger(result?.reactionTime) && Math.abs(Date.now() / 1000 - result.reactionTime) <= 3600;
      if (data && !data.seq && !(row.liveSocket === ws && fresh)) {
        // (Unnumbered, not live: never taken — from history. Not counted as opened either: its
        // live copy, when it comes after, is still taken once, codex-rx25.)
        dropSealedRow(connId,target,row.id); continue;
      }
      if (!data) { sealedRowFailed(connId,target,row); continue; }
      const pskCurrent = result.pskCurrent;
      if (await sealedCommitOpened(connId,target,row.id,row.from,data,()=>current() && (!pskCurrent || pskCurrent()),true)) dropSealedRow(connId,target,row.id);
      else { later(); return; }
    }
    if (aside) { later(); return; }
    sealedPskRetry.delete(key);
  }).catch(()=>{});
}
// A channel key was installed (stored here, or loaded from the account): shared-key rows that
// did not open are tried again at once.
function sealedKeysChanged() {
  for (const [key,retry] of sealedPskRetry) { clearTimeout(retry.timer); sealedPskRetry.delete(key); }
  sealedRetryFailed(row=>row.text.startsWith(E2E_REACTION_PSK_PREFIX));
  for (const [key,rows] of sealedRows) {
    const row = rows.values().next().value;
    if (row?.connId && sealedPendingRows(row.connId,row.target,'psk').length) runSealedPskPass(row.connId,row.target);
  }
}

// ── Our own reactions (design 5) ──────────────────────────────────────────────────────────
// Written to the chat's record when IRC confirms them; until then (or until the write
// succeeds) kept in this browser's store and written at the next connection or unlock.
// The pending entry, inside a write of this browser's store (with the change it confirms).
function putSealedShare(records,entry) {
  if (entry.id > 0 && sealedClearedAt(records,reactionHistoryKey(entry.connId,entry.target,entry.id))) return;
  const list = (Array.isArray(records.get(SEALED_SHARE_KEY)) ? records.get(SEALED_SHARE_KEY) : [])
    .filter(e=>!(e?.connId === entry.connId && e.ref === entry.ref && e.emoji === entry.emoji && (e.actor || '') === (entry.actor || '') &&
      (e.order || 0) <= entry.order));
  list.push(entry);
  records.delete(SEALED_SHARE_KEY);
  records.set(SEALED_SHARE_KEY,list.slice(-SEALED_SHARE_MAX));
}
// (`id`: the log id of the message it is about: a Clear History of the chat after it drops it.)
// Where a change waiting here is in its chat's history, for a Clear History up to `mark`: the
// message it is about, else its own row; one whose place is not known is kept (applied later only
// to a message after the clear: sealedClearedAt), codex-rx35.
const sealedWaitsPast = (e,mark) => { const pos = (e?.id > 0 ? e.id : 0) || (e?.row > 0 ? e.row : 0); return !(pos > 0 && pos <= mark); };
const sealedShareEntry = (connId,target,change) => ({connId,target:_dmTarget(target),ref:change.ref,emoji:change.emoji,
  remove:change.remove === true,order:change.order,nick:change.nick || getNick(connId),id:Number.isSafeInteger(change.id) ? change.id : 0});
// Our own change (confirmed by IRC without a receipt this browser kept): saved as pending first,
// then written to the record (flushSealedShares).
async function shareOwnSealed(connId,target,change) {
  const cache = loadReactionHistory(true);
  if (!cache) return false;
  await cache.ready;
  const entry = sealedShareEntry(connId,target,change);
  if (!await updateReactionHistory(reactionHistorySlot(true),cache.master,records=>{ putSealedShare(records,entry); })) return false;
  await flushSealedShares();
  return true;
}
// Writes the pending entries to their chats' records; each leaves the list once stored (or
// once known to be from before its chat's last Clear History). When one stays, this page says
// so once (a notice that goes by: it is saved on this device, which passes it on when it is
// connected again; nothing else can).
let sealedSharing = null;
function flushSealedShares() {
  if (sealedSharing) return sealedSharing.then(()=>flushSealedShares());
  sealedSharing = (async () => {
    const cache = loadReactionHistory(true);
    if (!cache || !window.E2E?.keyReady) return;
    await cache.ready;
    const list = cache.records.get(SEALED_SHARE_KEY);
    if (!Array.isArray(list) || !list.length) return;
    const stored = [], left = [];
    for (const e of list) {
      // (Never for the private chat with "status": it has no shared record — dropped, codex-rx35.)
      if (e && sealedLiveOnly(e.target)) { stored.push(e); continue; }
      // (Our own change, or someone else's that was opened here while the record could not be
      // written: with its row.)
      const own = e?.own !== false;
      if (e && await sealedRecordPut(e.connId,e.target,[{...e,actor:own ? '' : String(e.actor || ''),own,pos:e.id || e.row || 0}],
        Number.isSafeInteger(e.row) && e.row > 0 ? [e.row] : [])) stored.push(e);
      else if (e) left.push(e);
    }
    if (stored.length) await updateReactionHistory(reactionHistorySlot(true),cache.master,records=>{
      const rest = (records.get(SEALED_SHARE_KEY) || []).filter(e=>!stored.some(s=>s.connId === e?.connId && s.ref === e.ref && s.emoji === e.emoji &&
        (s.actor || '') === (e.actor || '') && s.order === e.order));
      records.delete(SEALED_SHARE_KEY);
      if (rest.length) records.set(SEALED_SHARE_KEY,rest);
    });
    for (const e of left) if (e.own !== false) sealedShareNotice(e.connId,e.target);
  })().finally(()=>{ sealedSharing = null; });
  return sealedSharing;
}
const sealedToldShare = new Set();
function sealedShareNotice(connId,target) {
  const key = reactionLogKey(connId,target);
  if (sealedToldShare.has(key) || typeof showToast !== 'function') return;
  if (sealedToldShare.size >= 256) sealedToldShare.clear();
  sealedToldShare.add(key);
  try { showToast('Your encrypted reaction was sent, but is not on your other devices yet. This device passes it on when it is connected again.'); } catch (_) {}
}

// ── Clear History while encryption is locked (design 8) ──────────────────────────────────
// The chat's records go at the next unlock, before anything of the store is used: a request (a
// digest of the account and the chat, no name) waits in this browser's storage meanwhile.
const sealedClearSlot = () => ['chat-reactions-clear-v1',currentUser];
async function sealedScopeDigest(scope) { return sealedSha(JSON.stringify(['chat-reactions-clear',currentUser,scope])); }
// Clear History requests kept while encryption is locked here: a scope's digest (all of it), or
// [digest, mark] — a clear with its position: only what is at or below it goes (codex-rx34).
function sealedClearItems(list) {
  const out = new Map();   // digest → mark (Infinity: all)
  for (const item of Array.isArray(list) ? list : []) {
    const [digest,mark] = typeof item === 'string' ? [item,Infinity] :
      Array.isArray(item) && typeof item[0] === 'string' && Number.isSafeInteger(item[1]) && item[1] > 0 ? item : [null,0];
    if (digest) out.set(digest,Math.max(out.get(digest) || 0,mark));
  }
  return out;
}
async function requestSealedClear(scopes,mark = null) {
  const digests = await Promise.all(scopes.map(sealedScopeDigest));
  const slot = sealedClearSlot();
  await _e2eIdbOp('readwrite',store=>{
    const read = store.get(slot);
    read.onsuccess = () => {
      const items = sealedClearItems(read.result);
      for (const d of digests) items.set(d,Math.max(items.get(d) || 0,Number.isSafeInteger(mark) && mark > 0 ? mark : Infinity));
      store.put([...items].map(([d,m])=>m === Infinity ? d : [d,m]).slice(-4096),slot);
    };
    return read;
  },2000).catch(()=>{});
}
let sealedClearsRunning = null;
function applySealedClears(cache = loadReactionHistory(true)) {
  if (sealedClearsRunning) return sealedClearsRunning;
  if (!cache || typeof _e2eIdbOp !== 'function') return Promise.resolve();
  sealedClearsRunning = (async () => {
    const slot = sealedClearSlot();
    const list = await _e2eIdbOp('readonly',store=>store.get(slot),2000).catch(()=>null);
    if (!Array.isArray(list) || !list.length) return;
    const wanted = sealedClearItems(list);
    // (Each scope this store holds with the mark it is cleared up to — Infinity: all of it.)
    const scopes = new Map();
    const scopeOf = async scope => { if (!scopes.has(scope)) scopes.set(scope,wanted.get(await sealedScopeDigest(scope)) || 0); return scopes.get(scope); };
    for (const key of cache.records.keys()) {
      let parts;
      try { parts = JSON.parse(reactionReceiptId(key) ? '[]' : key); } catch (_) { continue; }
      if (!Array.isArray(parts) || parts.length < 2 || typeof parts[0] !== 'string' || typeof parts[1] !== 'string') continue;
      await scopeOf(JSON.stringify([parts[0],parts[1]]).slice(0,-1)+',');
    }
    const shareScope = e => JSON.stringify([e?.connId,reactionFold(e?.connId,e?.target || '')]).slice(0,-1)+',';
    const share = cache.records.get(SEALED_SHARE_KEY);
    for (const e of Array.isArray(share) ? share : []) await scopeOf(shareScope(e));
    const markFor = row => { for (const [scope,mark] of scopes) if (mark && row.startsWith(scope)) return mark; return 0; };
    const any = [...scopes.values()].some(m=>m > 0);
    const ok = !any || await updateReactionHistory(reactionHistorySlot(true),cache.master,records=>{
      for (const [key,entry] of [...records]) {
        if (key === SEALED_SHARE_KEY) continue;
        if (reactionReceiptId(key)) {
          const mark = markFor(reactionHistoryKey(entry.connId,entry.target,entry.msgId));
          if (mark && !(entry.msgId > mark)) records.delete(key);
          continue;
        }
        const mark = markFor(key);
        if (!mark) continue;
        if (mark === Infinity) { records.delete(key); continue; }
        // (A clear with its position, as sealedPurgeCleared: what is at or below it goes.)
        let id;
        try { id = JSON.parse(key)[2]; } catch (_) { continue; }
        if (Number.isSafeInteger(id) && id <= mark) records.delete(key);
        else if (id === 'sealed-wait' || id === 'sealed-done') {
          records.delete(key);
          const left = (Array.isArray(entry) ? entry : []).filter(r=>id === 'sealed-done' ? r > mark : sealedWaitsPast(r,mark));
          if (left.length) records.set(key,left);
        }
      }
      for (const [scope,mark] of scopes) {
        if (!mark || mark === Infinity) continue;
        const markKey = scope + JSON.stringify('sealed-clear') + ']';
        const was = records.get(markKey);
        records.delete(markKey);
        records.set(markKey,Math.max(Number.isSafeInteger(was) ? was : 0,mark));
      }
      const list = records.get(SEALED_SHARE_KEY);
      if (Array.isArray(list)) {
        const left = list.filter(e=>{ const mark = scopes.get(shareScope(e)) || 0; return !mark || (mark !== Infinity && sealedWaitsPast(e,mark)); });
        records.delete(SEALED_SHARE_KEY);
        if (left.length) records.set(SEALED_SHARE_KEY,left);
      }
    });
    // (Only the requests carried out go: one added meanwhile — or one for the same chat with a
    // later position — stays.)
    const carried = new Set(list.map(d=>JSON.stringify(d)));
    if (ok) await _e2eIdbOp('readwrite',store=>{
      const read = store.get(slot);
      read.onsuccess = () => {
        const left = (Array.isArray(read.result) ? read.result : []).filter(d=>!carried.has(JSON.stringify(d)));
        if (left.length) store.put(left,slot); else store.delete(slot);
      };
      return read;
    },2000).catch(()=>{});
  })().finally(()=>{ sealedClearsRunning = null; });
  return sealedClearsRunning;
}

function reactionMode(connId, target, receivedReaction=false) {
  return typeof e2eTargetState === 'function' ? e2eTargetState(target,{conn_id:connId,receivedReaction}).mode : 'blocked';
}

const reactionModeWaits = new Set();
async function sendChatReaction(connId, target, reference, emoji, remove, encrypted, msgId, text = '', author = '') {
  emoji = canonicalReactionEmoji(emoji);
  if (target==='status' || !reactionEnabled(connId) || !reactionAllows(connId,emoji,encrypted) || !reactionReference(reference)) return;
  if (!Number.isSafeInteger(msgId) || msgId <= 0) { showToast('Wait for the original message to finish sending.'); return; }
  if (!_wsReady()) { showToast('Connect to IRC to react.'); return; }
  const foldedTarget = reactionFold(connId,target);
  if (pendingChatReactions.size >= 64 || [...pendingChatReactions.values()].some(p =>
    p.connId === connId && reactionFold(connId,p.target) === foldedTarget && p.reference === reference && p.emoji === emoji)) return;
  // Right after a chat opens (page reload, reconnect, switching chats) its encryption state
  // is briefly "checking". A tap in that window used to be refused as "React to messages in
  // the current encryption mode." Wait for it to settle, as the composer does.
  const waitKey = JSON.stringify([connId,foldedTarget,reference,emoji]);
  if (reactionModeWaits.has(waitKey)) return;   // a repeated tap while the first one waits
  reactionModeWaits.add(waitKey);
  try {
    const waitAccount = currentUser, waitSocket = ws;
    for (let waited = 0; waited < 8000; waited += 200) {
      const state = typeof e2eTargetState === 'function' ? e2eTargetState(target,{conn_id:connId}) : null;
      if (!state || state.mode !== 'blocked' || !(state.waitable || ['checking','loading'].includes(state.readiness))) break;
      await new Promise(resolve => setTimeout(resolve,200));
      if (waitAccount !== currentUser || waitSocket !== ws || !_wsReady()) return;
    }
  } finally { reactionModeWaits.delete(waitKey); }
  if (pendingChatReactions.size >= 64 || [...pendingChatReactions.values()].some(p =>
    p.connId === connId && reactionFold(connId,p.target) === foldedTarget && p.reference === reference && p.emoji === emoji)) return;
  const mode = reactionMode(connId,target);
  const request_id = crypto.randomUUID();
  const generation = window.E2E?._lockGen;
  const signalIdentity = encrypted && mode==='dm' ? E2E.identityKeys : null;
  const wireTarget = _e2eRealTarget(target);
  const peer = signalIdentity && _e2eDmKey(_e2eCanon(wireTarget,connId) || _e2eK(wireTarget),connId);
  const peerFingerprint = peer && E2E.trustStore[peer]?.fingerprint;
  const start = peer && E2E.dmSessions[peer]?.startEph;
  const account = currentUser, socket = ws;
  const pending = {connId,target,reference,emoji,remove,encrypted,generation,msgId};
  pendingChatReactions.set(request_id,pending);
  const stillCurrent = () => {
    if (account !== currentUser || socket !== ws || !_wsReady() || !pendingChatReactions.has(request_id) ||
        (encrypted && (!E2E.keyReady || E2E._serverLocked || encryptionDeviceLocked()))) return false;
    if (signalIdentity && (signalIdentity !== E2E.identityKeys || generation !== E2E._lockGen)) {
      showToast('Reaction not sent. Your encryption identity changed. Reopen the conversation and try again.');
      return false;
    }
    if (peer && (!peerFingerprint || E2E.trustStore[peer]?.fingerprint !== peerFingerprint || E2E.trustStore[peer].keyChanged ||
        E2E.dmSessions[peer]?.startEph !== start || _e2eSessPinMismatch(peer,E2E.dmSessions[peer]) !== false)) {
      showToast('Reaction not sent. Check this contact’s Signal identity and session in Encryption.');
      return false;
    }
    return true;
  };
  let queued = false, journaled = false;
  // A plaintext reaction is sent as a readable line that quotes the message and names its
  // author ("* gh0st hearted bob's "pizza tonight?""); every CryptIRC shows it as a chip.
  // The whole text (cut, if ever, between characters, never inside one), so the server quotes
  // the same excerpt every other CryptIRC computes from the message it received.
  let reaction = {kind:'plain',reference,emoji,remove,text:Array.from(String(text || '')).slice(0,REACTION_TEXT_MAX).join(''),
    author:String(author || '')};
  try {
    if (!stillCurrent()) return;
    if (encrypted) {
      if (mode !== 'dm' && mode !== 'psk') {
        // DSE-4-2: a shared key held for sending says why.
        const held = typeof e2eTargetState === 'function' ? e2eTargetState(target,{conn_id:connId}) : null;
        showToast(held?.pskUnconfirmed ? 'Reaction not sent. ' + held.reason : 'Unlock encrypted chat to react.'); return;
      }
      if (!encryptedReactionReference(reference)) return;
      // Its operation number, claimed in the chat's shared record above every number this page
      // and the account's other browsers know or claimed for our own reaction (design 3), and
      // its plaintext, padded (design 7). Never sent with a number that was not claimed: the
      // claim is tried a few times while the click waits, then the click is refused.
      await loadReactionHistory(true)?.ready;
      // (The private chat with "status": no number, no shared record — as 0.5.49, codex-rx35.)
      const liveOnly = sealedLiveOnly(target);
      let seq = 0;
      for (let attempt = 0; !liveOnly && !seq && attempt < 3 && stillCurrent(); attempt++) {
        if (attempt) await new Promise(resolve=>setTimeout(resolve,1000 * attempt));
        seq = await sealedReserveSeq(connId,target,msgId,reference,emoji,remove).catch(()=>0);
      }
      if (!stillCurrent()) return;
      if (!seq && !liveOnly) { showToast('Reaction not sent: your devices could not agree on its order (the server did not answer). Try again.'); return; }
      const wire = await e2eEncryptReaction(wireTarget,sealedReactionPlaintext(reference,emoji,remove,seq),connId,mode);
      if (!stillCurrent()) return;
      if (E2E._lockGen !== generation || reactionMode(connId,target) !== mode || !reactionEnabled(connId) || !reactionAllows(connId,emoji,true)) {
        showToast('Encrypted chat is unavailable.'); return;
      }
      const body = btoa(wire).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
      if (body.length > 900) { showToast('This reaction is too large to send.'); return; }
      reaction = {kind:'sealed',body,...(signalIdentity ? {e2e_identity_revision:_e2eIdentityRevisions.get(signalIdentity)} : {})};
      pending.body = body;
      pending.seq = seq;
    } else if (mode !== 'none') { showToast('React to messages in the current encryption mode.'); return; }
    journaled = await journalReaction(request_id,pending);
    if (!stillCurrent()) return;
    if (reactionMode(connId,target) !== mode) {
      showToast(signalIdentity && E2E._resyncPending ? 'Reaction not sent. Encryption is syncing. Try again when the chat is ready.' :
        'Reaction not sent. The encryption setting for this chat changed.');
      return;
    }
    if (!reactionEnabled(connId) || !reactionAllows(connId,emoji)) return;
    if (!journaled) showToast('Device storage is unavailable. This reaction may be lost when you close the app.');
    queued = wsend({type:'react',conn_id:connId,target:wireTarget,request_id,reaction});
    if (!queued) { showToast('Connect to IRC to react.'); return; }
    // R4FX-B (M2): behind a long message on this network the reaction waits its turn (the
    // IRC server's flood limit); say so instead of looking stuck.
    setTimeout(()=>{
      if (!pendingChatReactions.has(request_id)) return;
      showToast(typeof _sendLaneBusy === 'function' && _sendLaneBusy(connId) ?
        'Waiting for IRC to confirm this reaction: a long message on this network is still being sent, and the reaction goes out after it.' :
        'Waiting for IRC to confirm this reaction.');
    },15000);
    setTimeout(()=>pendingChatReactions.delete(request_id),60000);
  } catch (error) {
    if (stillCurrent()) showToast(typeof E2EReactionWait !== 'undefined' && error instanceof E2EReactionWait ? error.message : 'Could not send this reaction.');
  }
  finally {
    if (!queued) {
      pendingChatReactions.delete(request_id);
      if (journaled && account === currentUser) void forgetReactionReceipt(request_id,encrypted);
    }
  }
}

async function receiveReactionResult({request_id,error}) {
  if (!error || !reactionReceiptId(reactionReceiptKey(request_id))) return;
  const pending = pendingChatReactions.get(request_id);
  if (pending) {
    pendingChatReactions.delete(request_id);
    void forgetReactionReceipt(request_id,pending.encrypted);
    showToast(error);
    return;
  }
  // A web/core reattach or another tab can deliver the refusal after this
  // browser lost its in-memory request. Match only this account's journal.
  const account=currentUser, socket=ws;
  const current=()=>currentUser===account&&ws===socket;
  const deleted=await Promise.all([false,true].map(async encrypted=>{
    const cache=loadReactionHistory(encrypted);
    if (!cache) return false;
    await cache.ready;
    return current() && reactionHistory.get(encrypted)===cache && await forgetReactionReceipt(request_id,encrypted);
  }));
  if (current() && deleted.some(Boolean)) showToast(error);
}

let openMessageActions = null;

// how: '' (closed here: leave the Back history entry too), 'back' (the Back button closed it)
// or 'handoff' (the emoji list or the reactions list opens next and takes the entry over).
// Returns whether there is an entry to hand over.
function closeChatMessageActions(restoreFocus = false, how = '') {
  const state = openMessageActions;
  if (!state) return false;
  openMessageActions = null;
  state.observer?.disconnect();
  state.menu.remove();
  state.row.classList.remove('actions-open');
  if (state.overlay && !how && typeof _overlayClose === 'function') _overlayClose('message-actions');
  if (restoreFocus && state.row.isConnected) state.row.focus({preventScroll:true});
  return state.overlay && how === 'handoff';
}
const insideMessageActions = target => !!openMessageActions &&
  (openMessageActions.row.contains(target) || openMessageActions.menu.contains(target));

document.addEventListener('click',event=>{
  if (openMessageActions && !insideMessageActions(event.target)) closeChatMessageActions();
});

document.addEventListener('keydown',event=>{
  if (event.key !== 'Escape' || !openMessageActions?.menu.isConnected) return;
  if (!insideMessageActions(event.target)) { closeChatMessageActions(); return; }
  closeChatMessageActions(true);
  event.preventDefault();
  event.stopImmediatePropagation();
},true);

window.addEventListener('resize',()=>{
  if (openMessageActions && !openMessageActions.sheet) placeMessageActions(openMessageActions);
});

document.addEventListener('focusin',event=>{
  if (!openMessageActions || insideMessageActions(event.target)) return;
  // Releasing the hold that just opened this menu (see messageHoldRelease).
  if (messageHoldRelease && performance.now() < messageHoldRelease.until) return;
  // A tap/click on another message focuses it before its click is delivered. Removing the
  // open menu here shifts every message below it up by the menu's height, so the click then
  // lands on whatever moved under the finger and the tapped message never opens its menu
  // (seen on phones). That click closes this menu itself (toggle or the document handler).
  if (event.target.closest?.('.msg-row')?._chatReaction) return;
  closeChatMessageActions();
});

document.addEventListener('selectionchange',()=>{
  const selection = window.getSelection();
  if (selection && !selection.isCollapsed && openMessageActions?.row.contains(selection.anchorNode) && !openMessageActions.sheet) {
    closeChatMessageActions();
  }
});

// Opening a message's menu, like Discord: hold a finger on it for half a second (phones),
// right-click it, double-click it or use its hover ⋯ button (mouse), or press Enter
// (keyboard). Double-tap (touch) gives a 👍 — only ever adds one; a plain tap or click does
// nothing.
const MESSAGE_HOLD_MS = 500;
const MESSAGE_DOUBLE_TAP_MS = 350;
const MESSAGE_TAP_SLOP = 10;
const MESSAGE_CONTROLS = 'a,button,input,label,select,textarea,summary,audio,video,img,iframe,[contenteditable],[role="button"],[data-nick],[data-cryptirc-click],.msg-link-preview,.tweet-card,.message-actions,.message-reactions';
let messageHold = null;
let lastMessageTap = null;
let lastMessageTouchAt = -Infinity;
// Releasing a hold must not press whatever menu button the opened menu moved under the finger:
// only the click a browser synthesizes at the release point, right after it.
let messageHoldRelease = null;
// Better still, cancel the release's touchend: no compatibility mousedown, focus change or
// click follows it at all (focus moving out of the new menu used to close it on Android).
document.addEventListener('touchend',event=>{
  if (!event.touches.length) liftHaptic();
  if (messageHoldRelease && performance.now() < messageHoldRelease.until && event.cancelable && !event.touches.length) {
    event.preventDefault();
    messageHoldRelease = null;   // only that release: the next tap (say, on Reply) works normally
  }
},{capture:true,passive:false});
document.addEventListener('click',event=>{
  const release = messageHoldRelease;
  // Wherever it lands: opening the menu can move messages, so it may hit a menu button or
  // another message (which would close the menu that just opened).
  if (release && performance.now() < release.until && event.detail > 0 &&
      messagePointDistance(release,{x:event.clientX,y:event.clientY}) <= 24) {
    messageHoldRelease = null;
    event.preventDefault();
    event.stopImmediatePropagation();
  }
},true);

const messagePointDistance = (a,b) => Math.hypot(a.x-b.x,a.y-b.y);

// A short buzz when a hold opens the menu, like Discord. Android: the Vibration API, right when
// the menu opens. iPhone (no Vibration API, also not for home-screen apps): Safari on iOS 18+
// gives a haptic tick when a switch checkbox is toggled, so a hidden one is toggled through its
// label, but only in direct response to a touch, so it ticks when the finger lifts after the
// hold (pointerup/touchend), not on the hold's timer. That click is the app's own: it is
// stopped at the window, before any "click outside closes this" handler can see it.
const HOLD_HAPTIC_ID = 'cryptirc-hold-haptic';
window.addEventListener('click',event=>{
  if (event.target?.closest?.('#'+HOLD_HAPTIC_ID)) event.stopImmediatePropagation();
},true);
for (const type of ['input','change']) window.addEventListener(type,event=>{
  if (event.target?.closest?.('#'+HOLD_HAPTIC_ID)) event.stopImmediatePropagation();
},true);
let liftHapticPending = 0;
function holdHaptic() {
  try {
    if (typeof navigator.vibrate === 'function') { navigator.vibrate(25); return; }
    liftHapticPending = performance.now();
  } catch (_) {}
}
function liftHaptic() {
  if (!liftHapticPending) return;
  const due = performance.now() - liftHapticPending < 5000;
  liftHapticPending = 0;
  if (due) switchHaptic();
}
function switchHaptic() {
  try {
    const label = document.createElement('label');
    label.id = HOLD_HAPTIC_ID;
    label.setAttribute('aria-hidden','true');
    label.style.display = 'none';
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.tabIndex = -1;
    input.setAttribute('switch','');
    label.append(input);
    document.body.append(label);
    label.click();
    label.remove();
  } catch (_) {}
}

function cancelMessageHold() {
  if (messageHold) clearTimeout(messageHold.timer);
  messageHold = null;
  setMessageHolding(false);
}

// While a finger is on a message, the browser must not start selecting its text (Android
// would show Copy / Share instead of our menu). CSS can't know reliably: some Android setups
// report a mouse-type pointer (stylus, mouse, DeX, emulators), so this follows the touch itself.
let messageHoldingTimer = 0;
function setMessageHolding(on) {
  clearTimeout(messageHoldingTimer);
  document.body?.classList.toggle('message-holding',on);
  if (on) messageHoldingTimer = setTimeout(() => setMessageHolding(false),3000);
}

function openChatMessageActions(row,keyboard = false,point = null) {
  if (openMessageActions?.row !== row) toggleChatMessageActions(row,keyboard,point);
}

// A double-tap 👍 (touch): adds it, never takes it away (that is the chip or the menu).
function likeChatMessage(row,point) {
  const reaction = messageReactionFor(row);
  if (!reaction) return false;
  // The double-tap reaction you chose, where this chat can carry it; 👍 otherwise.
  const chosen = doubleTapEmoji();
  const emoji = reactionAllows(reaction.connId,chosen,reaction.encrypted) ? chosen : '👍';
  if (!reactionAllows(reaction.connId,emoji,reaction.encrypted)) return false;
  showReactionPop(row,emoji,point);
  if (!reaction.counts?.get(emoji)?.has('')) { rememberReaction(emoji); reactToMessage(row,emoji); }
  return true;
}

function showReactionPop(row,emoji,point) {
  if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return;
  const box = row.getBoundingClientRect();
  const pop = document.createElement('span');
  pop.className = 'reaction-pop';
  pop.setAttribute('aria-hidden','true');
  pop.textContent = emoji;
  pop.style.left = `${Math.max(0,Math.min(box.width-24,(point?.x ?? box.left+box.width/2)-box.left-12))}px`;
  pop.style.top = `${Math.max(0,(point?.y ?? box.top+box.height/2)-box.top-14)}px`;
  row.append(pop);
  const done = () => pop.remove();
  pop.addEventListener('animationend',done,{once:true});
  setTimeout(done,1000);
}

function mountChatMessageActions(row, message, conversation) {
  // (An archived copy of a shared-key message: its chips are shown, no actions — see
  // messageReactionFor.)
  const archive = message.encrypted === true && message._pskHistoryState === 'archive';
  if (!conversation || message.from === '*' || !['privmsg','action'].includes(message.kind) ||
      (message._dmHistoryState && message._dmHistoryState!=='ready') ||
      (!archive && message._pskHistoryState && message._pskHistoryState!=='ready')) return;
  row._chatReaction = {message, connId:conversation.conn_id||conversation.connId, target:message._tgt||conversation.target};
  if (archive) { renderReactionRow(row); return; }
  row.tabIndex = -1;
  row.setAttribute('aria-keyshortcuts','Enter Space');
  if (!row.querySelector(':scope > .message-more')) {
    const more = document.createElement('button');
    more.type = 'button';
    more.className = 'message-more';
    more.title = 'Message actions';
    more.setAttribute('aria-label','Message actions');
    more.onclick = event => {
      event.stopPropagation();
      if (openMessageActions?.row === row) closeChatMessageActions(event.detail === 0);
      else {
        const box = more.getBoundingClientRect();
        toggleChatMessageActions(row,event.detail === 0,{x:box.right,y:box.bottom + 4,alignEnd:true});
      }
    };
    row.append(more);
  }
  const control = target => target.closest(MESSAGE_CONTROLS);
  row.addEventListener('pointerdown',event=>{
    if (event.pointerType === 'mouse' || !event.isPrimary) return;
    lastMessageTouchAt = performance.now();
    liftHapticPending = 0;
    cancelMessageHold();
    if (control(event.target)) return;
    const hold = {row, id:event.pointerId, x:event.clientX, y:event.clientY, fired:false};
    setMessageHolding(true);
    hold.timer = setTimeout(()=>{
      if (messageHold !== hold || !row.isConnected) return;
      hold.fired = true;
      holdHaptic();
      openChatMessageActions(row,false,{x:hold.x,y:hold.y});
    },MESSAGE_HOLD_MS);
    messageHold = hold;
  });
  row.addEventListener('pointermove',event=>{
    if (messageHold?.id === event.pointerId && !messageHold.fired &&
        messagePointDistance(messageHold,{x:event.clientX,y:event.clientY}) > MESSAGE_TAP_SLOP) cancelMessageHold();
  });
  row.addEventListener('pointercancel',event=>{
    const hold = messageHold;
    if (hold?.id === event.pointerId) {
      // Some browsers cancel the pointer when they recognise the long press themselves.
      if (hold.fired) messageHoldRelease = {x:hold.x, y:hold.y, until:performance.now() + 400};
      cancelMessageHold();
    }
    lastMessageTap = null;
  });
  row.addEventListener('pointerup',event=>{
    const hold = messageHold;
    if (!hold || hold.id !== event.pointerId || hold.row !== row) return;
    cancelMessageHold();
    lastMessageTouchAt = performance.now();
    const point = {x:event.clientX, y:event.clientY};
    if (hold.fired) { liftHaptic(); messageHoldRelease = {...point, until:performance.now() + 400}; lastMessageTap = null; return; }
    if (messagePointDistance(hold,point) > MESSAGE_TAP_SLOP) { lastMessageTap = null; return; }
    const now = performance.now();
    const previous = lastMessageTap;
    if (previous?.row === row && now - previous.at <= MESSAGE_DOUBLE_TAP_MS && messagePointDistance(previous,point) <= 30) {
      lastMessageTap = null;
      likeChatMessage(row,point);
      return;
    }
    lastMessageTap = {row, at:now, x:point.x, y:point.y};
    // A tap elsewhere on a message closes its open menu (taps outside it already do).
    if (openMessageActions?.row === row) closeChatMessageActions();
  });
  row.addEventListener('contextmenu',event=>{
    // Right-click (or a long press the browser reports as one). Links, images and nicks keep
    // their own menus; a right-click on selected text keeps the browser's, for copying.
    if (control(event.target)) return;
    const selection = window.getSelection();
    if (selection && !selection.isCollapsed && row.contains(selection.anchorNode) &&
        performance.now() - lastMessageTouchAt > 1000) return;
    event.preventDefault();
    // A long press reported as a context menu (Android Chrome) is the same hold: let its
    // release be handled as one, so the click that may follow does not close the menu.
    if (messageHold?.row === row) {
      clearTimeout(messageHold.timer);
      if (!messageHold.fired) holdHaptic();
      messageHold.fired = true;
    } else cancelMessageHold();
    openChatMessageActions(row,false,{x:event.clientX,y:event.clientY});
  });
  row.addEventListener('dblclick',event=>{
    // A mouse double-click opens the message menu at the pointer (the same menu as ⋯ and
    // right-click). Touch has its own double-tap above, which gives the quick reaction; a
    // browser may also report that double-tap as a dblclick.
    if (event.button !== 0 || performance.now() - lastMessageTouchAt < 1000 ||
        event.sourceCapabilities?.firesTouchEvents || control(event.target)) return;
    const selection = window.getSelection();
    if (selection && row.contains(selection.anchorNode)) selection.removeAllRanges();
    openChatMessageActions(row,false,{x:event.clientX,y:event.clientY});
  });
  row.addEventListener('click',event=>{
    if (event.button !== 0 || event.defaultPrevented || control(event.target) ||
        window.getSelection()?.isCollapsed === false) return;
    // Keyboard and assistive-technology activation (detail 0) opens the menu.
    if (event.detail === 0) { toggleChatMessageActions(row,true); return; }
    if (performance.now() - lastMessageTouchAt < 1000) return;
    if (openMessageActions?.row === row) closeChatMessageActions();
  });
  row.addEventListener('keydown',event=>{
    if (event.target !== row || !['Enter',' '].includes(event.key) || event.repeat) return;
    event.preventDefault();
    toggleChatMessageActions(row,true);
  });
  renderReactionRow(row);
}

for (const id of ['chat-area','split-chat-area']) {
  const pane = document.getElementById(id);
  pane?.addEventListener('keydown',event=>{
    const focused = document.activeElement;
    if (focused!==pane && !focused._chatReaction) return;
    const key = event.key;
    if (!['ArrowUp','ArrowDown','Home','End','Enter',' '].includes(key) || event.altKey || event.ctrlKey || event.metaKey) return;
    const rows = [...pane.querySelectorAll('.msg-row[tabindex="-1"]')];
    if (!rows.length) return;
    const index = rows.indexOf(focused);
    if (index>=0 && (key==='Enter'||key===' ')) return; // The row handles activation.
    event.preventDefault();
    if (index<0 && (key==='Enter'||key===' ')) {
      toggleChatMessageActions(rows.at(-1),true);
      return;
    }
    const next = key==='Home'?0:key==='End'?rows.length-1:key==='ArrowDown'?index+1:index<0?rows.length-1:index-1;
    closeChatMessageActions();
    rows[Math.max(0,Math.min(rows.length-1,next))].focus();
  });
}

function refreshReactionRows(connId,target,reference,msgId) {
  // A message shown (or given its reference) just now may be one an encrypted reaction waits for.
  if (target && sealedWaiting(connId,target)) scheduleSealedWaiting(connId,target);
  if (target && reference) sealedRecordFill(connId,target,reference);
  const folded = target && reactionFold(connId,target);
  for (const row of document.querySelectorAll('#chat-area .msg-row, #split-chat-area .msg-row')) {
    const info = row._chatReaction;
    if (info?.connId !== connId || (msgId && info.message.id !== msgId) ||
        (folded && reactionFold(connId,info.target) !== folded)) continue;
    if (reference && messageReactionFor(row,true)?.reference !== reference) continue;
    renderReactionRow(row);
  }
}

// `view`: for drawing its chips only. An archived copy of a shared-key message (freshness not
// verified, app.js _pskOpenArchive) shows the reactions kept for it, but takes none.
function messageReactionFor(row,view = false) {
  const {message,connId,target} = row._chatReaction;
  if (target==='status' || !reactionEnabled(connId)) return null;
  const encrypted = message.encrypted === true;
  if (encrypted && !window.E2E?.keyReady) return null;
  const archive = encrypted && view && message._pskHistoryState === 'archive';
  if (encrypted && !archive && ((message._dmHistoryState && message._dmHistoryState !== 'ready') ||
                    (message._pskHistoryState && message._pskHistoryState !== 'ready'))) return null;
  const saved = message.id && storedReaction(connId,target,message.id,encrypted);
  const anchor = reactionAnchors.get(reactionAnchorKey(connId,message.id));
  if (anchor && reactionFold(connId,anchor.target) !== reactionFold(connId,target)) return null;
  // Sealed reactions address the authenticated ciphertext directly. A restored
  // message can have that reference even after its IRC anchor has left memory.
  // No msgid known: a plaintext message is still reacted to by its text reference.
  const textRef = !encrypted && !anchor && !saved && message.id ? textReactionRef(connId,message) : null;
  if (encrypted ? !message.reactionRef : (!anchor && !saved && !textRef)) return null;
  // (Encrypted: the reference computed from the message's own ciphertext only.)
  const reference = encrypted ? message.reactionRef : anchor?.reference || saved?.reference || textRef;
  if (!reference) return null;
  const state = chatReactions.get(reactionKey(connId,target,reference,encrypted));
  let counts = state?.entries || (saved?.reference === reference ? reactionEntryMap(saved.entries,connId) : undefined);
  // (An encrypted message at or below its chat's Clear History mark shows no chip, whatever this
  // page still holds of it, codex-rx20.)
  const kept = encrypted && message.id > 0 ? loadReactionHistory(true)?.records : null;
  if (kept && sealedClearedAt(kept,reactionHistoryKey(connId,target,message.id))) counts = undefined;
  for (const emoji of [...(counts?.keys() || [])]) {
    if (reactionAllows(connId,emoji,encrypted)) continue;
    if (counts === state?.entries) counts = new Map(counts);
    counts.delete(emoji);
  }
  return {connId,target,reference,encrypted,counts,readOnly:archive};
}

// A later message in this chat with the same author, kind and text as `message`, or null.
function newerCopyOf(connId,target,message) {
  const reference = textReactionRef(connId,message);
  if (!reference) return null;
  const rows = getBuf(connId,target), at = rows.indexOf(message);
  if (at < 0) return null;
  for (let i = rows.length - 1; i > at; i--) {
    const m = rows[i];
    if (m.id && m.id !== message.id && textReactionRef(connId,m) === reference) return m;
  }
  return null;
}

function reactToMessage(row,emoji) {
  emoji = canonicalReactionEmoji(emoji);
  const reaction = messageReactionFor(row);
  if (!reaction) return;
  const {connId,target,reference,encrypted,counts} = reaction;
  const message = row._chatReaction.message;
  // Every CryptIRC puts a reaction line on the NEWEST message by its author with those words,
  // so a reaction to an older copy of the very same line would show on the newer one.
  if (!encrypted && newerCopyOf(connId,target,message)) {
    showToast('The same words were sent again later. React to the newer message.');
    return;
  }
  // So our own echo (and the saved history) finds this message by its text reference.
  if (!encrypted && isTextReactionRef(reference) && !reactionAnchors.has(reactionAnchorKey(connId,message.id)))
    rememberReactionAnchor({conn_id:connId,target,msg_id:message.id,reference});
  void sendChatReaction(connId,target,reference,emoji,counts?.get(emoji)?.has('')===true,encrypted,message.id,
    encrypted ? '' : String(message.text || ''),encrypted ? '' : String(message.from || ''));
}


// A message's text as people read it: IRC formatting codes (bold, colours, …) and the
// invisible continuation marker of split encrypted lines removed.
function plainMessageText(text) {
  return String(text ?? '')
    .replace(/\x03(?:\d{1,2}(?:,\d{1,2})?)?/g,'')
    .replace(/\x04(?:[0-9a-fA-F]{6}(?:,[0-9a-fA-F]{6})?)?/g,'')
    .replace(/[\x02\x0f\x11\x16\x1d\x1e\x1f⁣]/g,'');
}

async function copyTextToClipboard(text) {
  try {
    if (navigator.clipboard?.writeText && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; }
  } catch (_) { /* fall back below */ }
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly','');
  area.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;';
  document.body.appendChild(area);
  const focused = document.activeElement;
  area.focus({preventScroll:true});
  area.select();
  area.setSelectionRange(0,area.value.length);
  let copied = false;
  try { copied = document.execCommand('copy'); } catch (_) { copied = false; }
  area.remove();
  focused?.focus?.({preventScroll:true});
  return copied;
}

async function copyChatMessage(row) {
  const message = row?._chatReaction?.message;
  if (!message) return;
  const copied = await copyTextToClipboard(plainMessageText(message.text));
  showToast(copied ? 'Message copied' : 'Could not copy — select the text and copy it instead');
}

// The message menu, like Discord's: a sheet that slides up from the bottom on phones (with a
// drag handle), a small panel beside the message with a mouse. A row of quick reactions (your
// most used emoji, then a button for the full emoji list), "Double-tap a message to 👍 · Edit",
// then the actions. It floats over the chat, so opening it never moves a message.
const MA_ICONS = {
  reply:'<path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/>',
  mention:'<circle cx="12" cy="12" r="4"/><path d="M16 8v5a3 3 0 0 0 6 0v-1a10 10 0 1 0-4 8"/>',
  query:'<path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z"/>',
  reactions:'<circle cx="12" cy="12" r="9"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><path d="M9 9h.01M15 9h.01"/>',
  copy:'<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/>',
  nick:'<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
  add:'<circle cx="11" cy="13" r="8"/><path d="M8 15s1.2 1.5 3 1.5 3-1.5 3-1.5"/><path d="M8.5 11h.01M13.5 11h.01"/><path d="M19 2v6M16 5h6"/>',
};
const maIcon = name => `<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">${MA_ICONS[name]}</svg>`;
const MESSAGE_QUICK_REACTIONS = 5;
const MESSAGE_QUICK_DEFAULT = ['👍','❤️','😂','👎','🖕'];
const messageActionsAsSheet = () => !!window.matchMedia?.('(pointer:coarse), (max-width:600px)').matches;
const isChannelName = target => /^[#&+!]/.test(String(target || ''));

// Your most used reactions this chat can carry, then 👍 ❤️ 😂 👎 🖕, then the rest it carries.
function quickReactionsFor(reaction) {
  if (!reaction) return [];
  const allowed = emoji => reactionAllows(reaction.connId,emoji,reaction.encrypted);
  return [...new Set([...usedReactions(), ...MESSAGE_QUICK_DEFAULT, ...CHAT_REACTION_EMOJI])]
    .filter(allowed).slice(0,MESSAGE_QUICK_REACTIONS);
}

// The Back button closes the sheet. Going from the sheet to the emoji list or the reactions
// list hands its history entry over instead of going back and forward again (those race).
function adoptOverlay(from,name,closeFn) {
  const index = typeof _overlayStack !== 'undefined' ? _overlayStack.findIndex(o => o.name === from) : -1;
  // (The entry keeps where focus goes back to when the window closes.)
  if (index >= 0) { Object.assign(_overlayStack[index],{name,closeFn,el:null,box:null}); return; }
  if (typeof _overlayOpen === 'function') _overlayOpen(name,closeFn);
}

function toggleChatMessageActions(row,keyboard,point = null) {
  const wasOpen = openMessageActions?.row === row;
  closeChatMessageActions(wasOpen && keyboard);
  if (wasOpen || !row?._chatReaction || !row.isConnected || row._chatReaction.message?._pskHistoryState === 'archive') return;
  const sheet = messageActionsAsSheet();
  const menu = document.createElement('div');
  menu.className = 'message-actions';
  menu.dataset.layout = sheet ? 'sheet' : 'popover';
  menu.setAttribute('role','dialog');
  menu.setAttribute('aria-label','Message actions');
  menu.setAttribute('aria-modal','true');
  menu.innerHTML = `${sheet ? '<div class="ma-backdrop"></div>' : ''}<div class="ma-panel">
    ${sheet ? '<div class="ma-grip"><div class="ma-handle" aria-hidden="true"></div><button type="button" class="ui-close ma-close" aria-label="Close"></button></div>' : ''}
    <div class="ma-quick" role="group" aria-label="Reactions"></div>
    <div class="ma-groups"></div></div>`;
  const state = {row,menu,sheet,point,overlay:sheet};
  openMessageActions = state;
  document.body.append(menu);
  row.classList.add('actions-open');
  syncMessageActions(row);
  menu.querySelector('.ma-backdrop')?.addEventListener('click',() => closeChatMessageActions());
  menu.querySelector('.ma-close')?.addEventListener('click',() => closeChatMessageActions(true));
  menu.addEventListener('contextmenu',event => event.preventDefault());
  if (sheet) {
    if (typeof _overlayOpen === 'function') _overlayOpen('message-actions',() => { if (openMessageActions === state) closeChatMessageActions(false,'back'); });
    mountSheetDrag(state);
  } else {
    placeMessageActions(state);
  }
  // A row the chat re-renders away takes its menu with it.
  const pane = row.closest('#chat-area, #split-chat-area') || document.body;
  state.observer = new MutationObserver(() => { if (!row.isConnected && openMessageActions === state) closeChatMessageActions(); });
  state.observer.observe(pane,{childList:true,subtree:true});
  if (keyboard) menu.querySelector('.ma-quick button, .ma-item')?.focus({preventScroll:true});
}

// The mouse panel opens at the click (or under the ⋯ button) and then moves with its message
// when the chat scrolls; it closes once the message has scrolled out of sight.
function placeMessageActions(state) {
  const {menu,row,point} = state;
  const panel = menu.querySelector('.ma-panel');
  const box = row.getBoundingClientRect();
  const width = panel.offsetWidth, height = panel.offsetHeight;
  if (state.dy === undefined) {
    let x = point ? (point.alignEnd ? point.x - width : point.x) : box.right - width - 8;
    let y = point ? point.y : box.top + 4;
    if (y + height > window.innerHeight - 8) y = (point ? point.y : box.bottom) - height;
    state.x = x; state.dy = y - box.top;
  }
  const x = Math.min(Math.max(8,state.x),window.innerWidth - width - 8);
  const y = Math.min(Math.max(8,box.top + state.dy),Math.max(8,window.innerHeight - height - 8));
  menu.style.left = `${Math.round(x)}px`;
  menu.style.top = `${Math.round(y)}px`;
}
document.addEventListener('scroll',event=>{
  const state = openMessageActions;
  if (!state || state.sheet || !(event.target instanceof Element) || !event.target.contains(state.row) || state.frame) return;
  state.frame = requestAnimationFrame(() => {
    state.frame = 0;
    if (openMessageActions !== state) return;
    const pane = state.row.closest('#chat-area, #split-chat-area');
    const box = state.row.getBoundingClientRect(), view = pane?.getBoundingClientRect();
    if (!state.row.isConnected || (view && (box.bottom < view.top || box.top > view.bottom))) { closeChatMessageActions(); return; }
    placeMessageActions(state);
  });
},true);

// Drag the sheet's handle down to close it, like Discord.
function mountSheetDrag(state) {
  const grip = state.menu.querySelector('.ma-grip'), panel = state.menu.querySelector('.ma-panel');
  let drag = null;
  grip.addEventListener('pointerdown',event => {
    if (event.target.closest?.('.ma-close')) return;   // its ✕ is a tap, not a drag
    drag = {id:event.pointerId, y:event.clientY, at:performance.now(), dy:0};
    grip.setPointerCapture?.(event.pointerId);
    panel.style.transition = 'none';
  });
  grip.addEventListener('pointermove',event => {
    if (drag?.id !== event.pointerId) return;
    drag.dy = Math.max(0,event.clientY - drag.y);
    panel.style.transform = `translateY(${drag.dy}px)`;
  });
  const end = event => {
    if (drag?.id !== event.pointerId) return;
    const {dy,at} = drag; drag = null;
    panel.style.transition = '';
    if (dy > 80 || dy / Math.max(1,performance.now() - at) > 0.6) closeChatMessageActions();
    else panel.style.transform = '';
  };
  grip.addEventListener('pointerup',end);
  grip.addEventListener('pointercancel',end);
}

function maItem(cls,icon,label,onclick) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = `ma-item ${cls}`;
  button.innerHTML = `${maIcon(icon)}<span class="ma-label"></span>`;
  button.querySelector('.ma-label').textContent = label;
  button.onclick = onclick;
  return button;
}

// Fills (and refreshes, while open) the menu of this row: quick reactions, the double-tap
// line and the actions.
function syncMessageActions(row) {
  const state = openMessageActions;
  if (state?.row !== row) return;
  if (!row.isConnected) { closeChatMessageActions(); return; }
  const {menu} = state;
  const reaction = messageReactionFor(row);
  const {message,connId,target} = row._chatReaction;
  const keyboardFocus = menu.contains(document.activeElement) ? document.activeElement : null;
  const focusKey = keyboardFocus?.dataset.emoji || keyboardFocus?.className;
  const quick = menu.querySelector('.ma-quick');
  quick.replaceChildren();
  quick.hidden = !reaction;
  if (reaction) {
    for (const emoji of quickReactionsFor(reaction)) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'reaction-choice';
      button.dataset.emoji = emoji;
      button.textContent = emoji;
      const label = CHAT_MESSAGE_REACTIONS.get(emoji) || reactionLabel(emoji);
      button.title = label;
      button.setAttribute('aria-label',label);
      button.setAttribute('aria-pressed',String(reaction.counts?.get(emoji)?.has('') === true));
      button.onclick = event => {
        const adding = button.getAttribute('aria-pressed') !== 'true';
        closeChatMessageActions(event.detail === 0);
        if (adding) rememberReaction(emoji);
        reactToMessage(row,emoji);
      };
      quick.append(button);
    }
    const more = document.createElement('button');
    more.type = 'button';
    more.className = 'reaction-more';
    more.innerHTML = maIcon('add');
    more.title = 'More emoji';
    more.setAttribute('aria-label','More emoji');
    more.setAttribute('aria-haspopup','dialog');
    more.onclick = event => {
      const handoff = closeChatMessageActions(false,'handoff');
      openReactionPicker({mode:'react',row,keyboard:event.detail === 0,handoff});
    };
    quick.append(more);
  }
  // The double-tap setting is for touch: a mouse double-click opens this menu instead.
  let doubleTap = menu.querySelector('.double-tap-setting');
  if (reaction && touchCanDoubleTap()) {
    if (!doubleTap) {
      doubleTap = document.createElement('button');
      doubleTap.type = 'button';
      doubleTap.className = 'double-tap-setting';
      doubleTap.onclick = event => {
        const handoff = closeChatMessageActions(false,'handoff');
        openReactionPicker({mode:'doubletap',row,keyboard:event.detail === 0,handoff});
      };
      quick.after(doubleTap);
    }
    const emoji = doubleTapEmoji();
    doubleTap.innerHTML = '<span class="dt-text"></span><span class="dt-edit">Edit</span>';
    doubleTap.querySelector('.dt-text').textContent = `Double-tap a message to ${emoji}`;
    doubleTap.setAttribute('aria-label',`Double-tap gives ${emoji}. Change it`);
  } else doubleTap?.remove();
  // The actions, in two groups.
  const own = typeof _isOwnMsg === 'function' && _isOwnMsg(connId,message);
  const channel = isChannelName(target);
  const nick = String(message.from || '');
  const done = event => closeChatMessageActions(event?.detail === 0);
  const first = [maItem('message-reply','reply','Reply',event => { done(); setReply(message.from,message.text,{conn_id:connId,target,encrypted:!!message.encrypted}); })];
  if (channel && !own && nick) {
    first.push(maItem('message-mention','mention','Mention',() => { done(); insertNick(nick); }));
    first.push(maItem('message-query','query','Private Message',() => {
      done();
      if (typeof setActive === 'function') setActive(connId,typeof _dmTarget === 'function' ? _dmTarget(nick) : nick);
      if (typeof closeSidebar === 'function') closeSidebar();
    }));
  }
  const second = [];
  const reacted = reaction ? [...(reaction.counts || [])].filter(([e,names]) => isReactionEmoji(e) && names.size) : [];
  if (reacted.length) {
    const item = maItem('message-reactions-view','reactions','Reactions',event => {
      const handoff = closeChatMessageActions(false,'handoff');
      openReactionsView(row,{keyboard:event.detail === 0,handoff});
    });
    const summary = document.createElement('span');
    summary.className = 'ma-summary';
    summary.textContent = reacted.slice(0,4).map(([e,names]) => `${e} ${names.size}`).join('  ');
    item.append(summary);
    item.setAttribute('aria-label',`Reactions: ${reacted.map(([e,names]) => `${reactionLabel(e)} ${names.size}`).join(', ')}`);
    second.push(item);
  }
  second.push(maItem('message-copy','copy','Copy Text',event => { done(event); void copyChatMessage(row); }));
  second[second.length-1].setAttribute('aria-label','Copy message');
  if (nick) second.push(maItem('message-copy-nick','nick','Copy Nick',async event => {
    done(event);
    const copied = await copyTextToClipboard(nick);
    showToast(copied ? `Copied ${nick}` : 'Could not copy the nick');
  }));
  const groups = menu.querySelector('.ma-groups');
  groups.replaceChildren(...[first,second].map(items => {
    const group = document.createElement('div');
    group.className = 'ma-group';
    group.append(...items);
    return group;
  }));
  if (focusKey) {
    const again = [...menu.querySelectorAll('button')].find(b => (b.dataset.emoji || b.className) === focusKey);
    again?.focus({preventScroll:true});
  }
  if (!state.sheet) placeMessageActions(state);
}

// Who reacted, like Discord's Reactions sheet: a tab per emoji with its count, the people below.
let reactionsView = null;
function closeReactionsView(restoreFocus = false, fromBack = false) {
  const view = reactionsView;
  if (!view) return;
  reactionsView = null;
  view.el.remove();
  if (!fromBack && typeof _overlayClose === 'function') _overlayClose('reactions-view');
  document.removeEventListener('keydown',view.onKey,true);
  if (restoreFocus && view.row?.isConnected) view.row.focus({preventScroll:true});
}

function openReactionsView(row,{keyboard = false, handoff = false} = {}) {
  closeReactionsView();
  const el = document.createElement('div');
  el.id = 'reactions-view';
  el.setAttribute('role','dialog');
  el.setAttribute('aria-modal','true');
  el.setAttribute('aria-label','Reactions');
  el.innerHTML = `<div class="rp-backdrop"></div><div class="rp-sheet">
    <div class="rv-head"><div class="rp-title">Reactions</div><button type="button" class="rp-close" aria-label="Close">✕</button></div>
    <div class="rv-tabs" role="tablist" aria-label="Emoji"></div><div class="rv-people" role="list"></div></div>`;
  document.body.append(el);
  const view = {el,row,selected:null,onKey:null};
  reactionsView = view;
  const closeFromBack = () => { if (reactionsView === view) closeReactionsView(true,true); };
  if (handoff) adoptOverlay('message-actions','reactions-view',closeFromBack);
  else if (typeof _overlayOpen === 'function') _overlayOpen('reactions-view',closeFromBack);
  view.onKey = event => {
    if (event.key === 'Escape' && reactionsView === view) { event.preventDefault(); event.stopImmediatePropagation(); closeReactionsView(true); }
  };
  document.addEventListener('keydown',view.onKey,true);
  el.querySelector('.rp-backdrop').onclick = () => closeReactionsView(true);
  el.querySelector('.rp-close').onclick = () => closeReactionsView(true);
  el.querySelector('.rv-tabs').addEventListener('click',event => {
    const tab = event.target.closest('[data-emoji]');
    if (tab) { view.selected = tab.dataset.emoji; view.render(); }
  });
  view.render = () => {
    const reaction = messageReactionFor(row);
    const entries = [...(reaction?.counts || [])].filter(([e,names]) => isReactionEmoji(e) && names.size);
    if (!row.isConnected || !entries.length) { closeReactionsView(); return; }
    if (!entries.some(([e]) => e === view.selected)) view.selected = entries[0][0];
    const tabs = el.querySelector('.rv-tabs');
    tabs.replaceChildren(...entries.map(([emoji,names]) => {
      const tab = document.createElement('button');
      tab.type = 'button';
      tab.setAttribute('role','tab');
      tab.dataset.emoji = emoji;
      tab.textContent = `${emoji} ${names.size}`;
      tab.setAttribute('aria-label',`${reactionLabel(emoji)}, ${names.size}`);
      tab.setAttribute('aria-selected',String(emoji === view.selected));
      return tab;
    }));
    const names = entries.find(([e]) => e === view.selected)[1];
    const people = [...names].map(([actor,sender]) => actor === '' ? 'You' : String(sender || actor))
      .sort((a,b) => (a === 'You' ? -1 : b === 'You' ? 1 : a.localeCompare(b)));
    el.querySelector('.rv-people').replaceChildren(...people.map(name => {
      const person = document.createElement('div');
      person.className = 'rv-person';
      person.setAttribute('role','listitem');
      const avatar = document.createElement('span');
      avatar.className = 'rv-avatar';
      avatar.setAttribute('aria-hidden','true');
      avatar.textContent = name.replace(/^[^\p{L}\p{N}]+/u,'').slice(0,1).toUpperCase() || '?';
      const label = document.createElement('span');
      label.textContent = name;
      person.append(avatar,label);
      return person;
    }));
  };
  view.render();
  if (keyboard) el.querySelector('.rv-tabs [aria-selected="true"]')?.focus({preventScroll:true});
}

// The chips a message shows ([emoji, names]): at most 20 different emoji — with more, the 20 that
// sort first by the emoji itself: one rule every browser of the account applies to the same
// state, whatever order its changes came in, live or from a catch-up (codex-rx35). Shown in the
// order they came here.
function reactionChipsShown(counts) {
  const all = [...(counts || [])].filter(([emoji])=>isReactionEmoji(emoji));
  if (all.length <= REACTION_KINDS_MAX) return all;
  const chosen = new Set(all.map(([emoji])=>emoji).sort().slice(0,REACTION_KINDS_MAX));
  return all.filter(([emoji])=>chosen.has(emoji));
}
function renderReactionRow(row) {
  const reaction = messageReactionFor(row,true);
  // (An encrypted message drawn: what the chat's record holds for it and this page has not yet
  // applied is applied — also for one ordinary history loading drew already readable, codex-rx9.)
  if (reaction?.encrypted && typeof sealedRecordFill === 'function') sealedRecordFill(reaction.connId,reaction.target,reaction.reference);
  if (openMessageActions?.row === row) syncMessageActions(row);
  if (reactionsView?.row === row) reactionsView.render();
  const old = row.querySelector('.message-reactions');
  const body = row.querySelector('.msg-body');
  if (!reaction?.counts?.size || !body) { old?.remove(); return; }
  const controls = document.createElement('span');
  controls.className = 'message-reactions';
  for (const [emoji,names] of reactionChipsShown(reaction.counts)) {
    // Tapping a chip adds (or takes back) the same reaction, as in Discord.
    const actionable = !reaction.readOnly && reactionAllows(reaction.connId,emoji,reaction.encrypted);
    const chip = document.createElement(actionable ? 'button' : 'span');
    chip.className = 'reaction-count';
    chip.textContent = `${emoji} ${names.size}`;
    const actors = [...names.values()].join(', ');
    chip.title = actors;
    chip.setAttribute('aria-label',`${reactionLabel(emoji)}, ${names.size}: ${actors}`);
    if (actionable) {
      chip.type = 'button';
      chip.setAttribute('aria-pressed',String(names.has('')));
      chip.onclick = ()=>{ closeChatMessageActions(); reactToMessage(row,emoji); };
    }
    controls.append(chip);
  }
  if (old) old.replaceWith(controls); else body.append(controls);
}

const CHAT_EFFECTS_PREF = 'cryptirc_chat_effects';
const CHAT_EFFECT_CUES = new Map([
  ['fireworks','fireworks'], ['congrats!','confetti'], ['confetti','confetti'],
  ['happy birthday!','balloons'], ['balloons','balloons'], ['hearts','hearts'],
]);
let lastChatEffect = -Infinity;
let chatEffectLayer = null;

function chatEffectsEnabled() {
  try { return localStorage.getItem(CHAT_EFFECTS_PREF) !== 'off'; } catch (_) { return true; }
}
function saveChatEffectsPreference(control) {
  try { localStorage.setItem(CHAT_EFFECTS_PREF,control.checked ? 'on' : 'off'); } catch (_) {}
  if (!control.checked) clearChatEffect();
}
function clearChatEffect() {
  chatEffectLayer?.remove();
  chatEffectLayer = null;
}

function playChatEffect(connId,target,text) {
  if (typeof text !== 'string' || !isActive(connId,target) || document.visibilityState !== 'visible' ||
      _historyView?.bk === bk(connId,target) || !chatEffectsEnabled() || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const effect = CHAT_EFFECT_CUES.get(text.trim().toLowerCase());
  const now = performance.now();
  if (!effect || now - lastChatEffect < 7000) return;
  const rect = document.getElementById('chat-area')?.getBoundingClientRect();
  if (!rect?.width || !rect.height) return;
  lastChatEffect = now;
  clearChatEffect();
  const layer = document.createElement('div');
  layer.className = 'chat-effect-layer';
  layer.setAttribute('aria-hidden','true');
  Object.assign(layer.style,{left:`${rect.left}px`,top:`${rect.top}px`,width:`${rect.width}px`,height:`${rect.height}px`});
  document.body.append(layer);
  chatEffectLayer = layer;
  const colors = ['#ffcb6b','#ff6eaa','#78e9ef','#b9a3ff','#acf071'];
  const count = {fireworks:36,confetti:32,balloons:9,hearts:12}[effect];
  for (let i=0; i<count; i++) {
    const particle = document.createElement('i');
    const fireworks = effect === 'fireworks';
    const rising = effect === 'balloons' || effect === 'hearts';
    const group = i % 3;
    const angle = i * 2.39996;
    const distance = 30 + Math.random() * Math.min(rect.width,rect.height) * .24;
    const x = fireworks ? (25 + group * 25) : 8 + Math.random()*84;
    const y = fireworks ? (38 + (group%2)*22) : rising ? 95 : -5;
    const dx = fireworks ? Math.cos(angle)*distance : Math.random()*100-50;
    const dy = fireworks ? Math.sin(angle)*distance : (rising ? -1 : 1)*rect.height*(.6+Math.random()*.5);
    Object.assign(particle.style,{left:`${x}%`,top:`${y}%`,color:colors[i%colors.length]});
    if (rising) particle.textContent = effect === 'hearts' ? '♥' : '🎈';
    else particle.className = fireworks ? 'effect-spark' : 'effect-paper';
    layer.append(particle);
    particle.animate([
      {transform:'translate(0,0) scale(.45)',opacity:.9},
      {transform:`translate(${dx*.7}px,${dy*.7}px) rotate(${i*18}deg)`,opacity:.8,offset:.6},
      {transform:`translate(${dx}px,${dy}px) rotate(${i*27}deg) scale(.65)`,opacity:0},
    ],{duration:fireworks?900:1900,delay:fireworks?group*280:i*32,easing:'cubic-bezier(.2,.6,.4,1)',fill:'both'});
  }
  setTimeout(()=>{ if (chatEffectLayer === layer) clearChatEffect(); },3000);
}


// ─── Emoji picker (➕ in the message menu, and the double-tap setting) ─────────────
// All standard emoji (Unicode 14.0, static/emoji-data.js, fetched the first time the picker
// opens), searchable by name, by category, with Frequently Used and a skin tone.
const DOUBLE_TAP_PREF = 'cryptirc_double_tap_emoji';
const REACTION_RECENT_PREF = 'cryptirc_reaction_recent';
const REACTION_TONE_PREF = 'cryptirc_reaction_tone';
const REACTION_TONES = ['', '\u{1F3FB}', '\u{1F3FC}', '\u{1F3FD}', '\u{1F3FE}', '\u{1F3FF}'];
const REACTION_RECENT_DEFAULT = ['👍','❤️','😂','🔥','🎉','👀','💯','🙏','😮','😢'];
let emojiDataPromise = null;
let emojiNames = null;
let reactionPicker = null;

function touchCanDoubleTap() {
  try { return messageActionsAsSheet() || matchMedia('(any-pointer: coarse)').matches || navigator.maxTouchPoints > 0; }
  catch (_) { return true; }
}
function doubleTapEmoji() {
  try { const e = localStorage.getItem(DOUBLE_TAP_PREF); if (isReactionEmoji(e)) return e; } catch (_) {}
  return '👍';
}
function setDoubleTapEmoji(emoji) {
  if (!isReactionEmoji(emoji)) return;
  try {
    localStorage.setItem(DOUBLE_TAP_PREF,emoji);
    if (typeof stampPreference === 'function') stampPreference(DOUBLE_TAP_PREF+'_ts');
  } catch (_) {}
  if (typeof savePrefsToServer === 'function') savePrefsToServer();
}

function loadEmojiData() {
  if (window.CRYPTIRC_EMOJI_DATA) return Promise.resolve(window.CRYPTIRC_EMOJI_DATA);
  emojiDataPromise ||= new Promise(resolve => {
    const script = document.createElement('script');
    script.src = '/cryptirc/emoji-data.js';   // base path is rewritten at serve time
    script.onload = () => resolve(window.CRYPTIRC_EMOJI_DATA || null);
    script.onerror = () => { emojiDataPromise = null; resolve(null); };
    document.head.appendChild(script);
  });
  return emojiDataPromise;
}
const emojiKey = emoji => String(emoji).replace(/[\u{FE0F}\u{1F3FB}-\u{1F3FF}]/gu,'');
function emojiPickerName(emoji) {
  const data = window.CRYPTIRC_EMOJI_DATA;
  if (!data) return '';
  if (!emojiNames) emojiNames = new Map(data.emoji.map(([e,name]) => [emojiKey(e),name]));
  return emojiNames.get(emojiKey(emoji)) || '';
}
function emojiWithTone(emoji,tone) {
  if (!tone) return emoji;
  const chars = [...emoji];
  const rest = chars.slice(1);
  if (rest[0] === '\u{FE0F}') rest.shift();
  return chars[0] + tone + rest.join('');
}
function reactionTone() {
  try { const t = localStorage.getItem(REACTION_TONE_PREF); return REACTION_TONES.includes(t) ? t : ''; } catch (_) { return ''; }
}
// Emoji you reacted with, most used first (ties: most recent).
function usedReactions() {
  let stats = {};
  try { stats = JSON.parse(localStorage.getItem(REACTION_RECENT_PREF) || '{}') || {}; } catch (_) {}
  return Object.entries(stats).filter(([e,v]) => isReactionEmoji(e) && Array.isArray(v))
    .sort((a,b) => (b[1][0]-a[1][0]) || (b[1][1]-a[1][1])).map(([e]) => e);
}
function recentReactions() {
  return [...new Set([...usedReactions(), ...REACTION_RECENT_DEFAULT])].slice(0,16);
}
function rememberReaction(emoji) {
  let stats = {};
  try { stats = JSON.parse(localStorage.getItem(REACTION_RECENT_PREF) || '{}') || {}; } catch (_) {}
  const [count] = stats[emoji] || [0];
  stats[emoji] = [count + 1, Date.now()];
  const keep = Object.entries(stats).sort((a,b) => (b[1][0]-a[1][0]) || (b[1][1]-a[1][1])).slice(0,40);
  try { localStorage.setItem(REACTION_RECENT_PREF,JSON.stringify(Object.fromEntries(keep))); } catch (_) {}
}

const pickerEsc = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);
function pickerButton(emoji,name) {
  return `<button type="button" class="rp-emoji" data-e="${pickerEsc(emoji)}" title="${pickerEsc(name)}" aria-label="${pickerEsc(name)}">${pickerEsc(emoji)}</button>`;
}

function closeReactionPicker(restoreFocus = false, fromBack = false) {
  const picker = reactionPicker;
  if (!picker) return;
  reactionPicker = null;
  picker.el.remove();
  // Android Back closes the picker (the app's overlay history stack), not the app.
  if (!fromBack && typeof _overlayClose === 'function') _overlayClose('reaction-picker');
  document.removeEventListener('keydown',picker.onKey,true);
  if (restoreFocus && picker.row?.isConnected) picker.row.focus({preventScroll:true});
  // (Dismissed: back to where it was opened from — the emoji button for a keyboard user, so the next
  // Enter opens it again instead of sending the message; else the message box, if it had the cursor.)
  else if (restoreFocus && picker.dismissTo?.isConnected && !picker.dismissTo.disabled) picker.dismissTo.focus({preventScroll:true});
  else if (restoreFocus && picker.returnTo?.isConnected && !picker.returnTo.disabled) picker.returnTo.focus({preventScroll:true});
}

async function openReactionPicker({mode,row = null,keyboard = false,handoff = false,returnTo = null,dismissTo = null}) {
  closeReactionPicker();
  const el = document.createElement('div');
  el.id = 'reaction-picker';
  el.setAttribute('role','dialog');
  el.setAttribute('aria-modal','true');
  // "React once | Set double-tap": the same emoji list either reacts to this message once or
  // sets the double-tap reaction. The switch shows where this message can take any emoji,
  // and starts on React once.
  const target = row && messageReactionFor(row);
  const canReact = !!target;
  if (mode === 'react' && !canReact) return;
  if (canReact) mode = 'react';   // the switch starts on React once, from the menu and from Edit alike
  el.innerHTML = `<div class="rp-backdrop"></div><div class="rp-sheet">
    <div class="rp-title"></div>
    ${canReact ? `<div class="rp-mode" role="radiogroup" aria-label="What the emoji does">
      <button type="button" role="radio" data-mode="react">React once</button>
      <button type="button" role="radio" data-mode="doubletap">Set double-tap</button></div>` : ''}
    <div class="rp-head"><input type="search" class="rp-search" placeholder="Find the perfect reaction" aria-label="Search emoji" autocomplete="off" enterkeyhint="search">
      <button type="button" class="rp-tone" aria-label="Skin tone" aria-expanded="false"></button>
      <button type="button" class="rp-close" aria-label="Close">✕</button></div>
    <div class="rp-tones" hidden></div>
    <div class="rp-tabs" role="tablist"></div>
    <div class="rp-body"><div class="rp-loading">Loading emoji…</div></div></div>`;
  document.body.append(el);
  const picker = {el,mode,row,returnTo,dismissTo,onKey:null};
  reactionPicker = picker;
  const setMode = next => {
    const changed = mode !== next;
    mode = picker.mode = next;
    if (changed) picker.render?.();
    el.setAttribute('aria-label',mode === 'doubletap' ? 'Choose the double-tap reaction' : 'Choose a reaction');
    el.querySelector('.rp-title').textContent = mode === 'doubletap' ? 'Choose your double-tap emoji' : 'Add a reaction';
    for (const b of el.querySelectorAll('.rp-mode [data-mode]')) b.setAttribute('aria-checked',String(b.dataset.mode === mode));
  };
  setMode(mode);
  // 'insert': the message box's emoji (same picker): the chosen emoji goes into the message.
  if (mode === 'insert') {
    el.setAttribute('aria-label','Choose an emoji');
    el.querySelector('.rp-title').textContent = 'Add an emoji';
    el.querySelector('.rp-search').placeholder = 'Find an emoji';
  }
  el.querySelector('.rp-mode')?.addEventListener('click',event => {
    const next = event.target.closest('[data-mode]')?.dataset.mode;
    if (next) setMode(next);
  });
  const closeFromBack = () => { if (reactionPicker === picker) closeReactionPicker(true,true); };
  if (handoff) adoptOverlay('message-actions','reaction-picker',closeFromBack);
  else if (typeof _overlayOpen === 'function') _overlayOpen('reaction-picker',closeFromBack);
  const body = el.querySelector('.rp-body'), search = el.querySelector('.rp-search');
  const toneButton = el.querySelector('.rp-tone'), tones = el.querySelector('.rp-tones'), tabs = el.querySelector('.rp-tabs');
  picker.onKey = event => {
    if (event.key === 'Escape' && reactionPicker === picker) { event.preventDefault(); event.stopImmediatePropagation(); closeReactionPicker(true); }
  };
  document.addEventListener('keydown',picker.onKey,true);
  el.querySelector('.rp-backdrop').onclick = () => closeReactionPicker(true);
  el.querySelector('.rp-close').onclick = () => closeReactionPicker(true);
  const choose = emoji => {
    if (!isReactionEmoji(emoji)) return;
    closeReactionPicker(false);
    if (mode === 'doubletap') {
      setDoubleTapEmoji(emoji);
      if (typeof showToast === 'function') showToast(`Double-tap now gives ${emoji}`);
      return;
    }
    // (An emoji put in a message counts towards Frequently Used too.)
    if (mode === 'insert') { rememberReaction(emoji); if (typeof insertEmoji === 'function') insertEmoji(emoji,{focus:!!picker.returnTo}); return; }
    if (!row?.isConnected) return;
    rememberReaction(emoji);
    reactToMessage(row,emoji);
  };
  body.addEventListener('click',event => {
    const button = event.target.closest('.rp-emoji');
    if (button) choose(button.dataset.e);
  });
  // Shift+Tab from the first emoji of a category goes straight back to that category's button
  // (not into the emoji of the category before it, many presses away from the categories).
  body.addEventListener('keydown',event => {
    if (event.key !== 'Tab' || !event.shiftKey || event.altKey || event.ctrlKey || event.metaKey || tabs.hidden) return;
    const button = event.target.closest?.('.rp-emoji'), section = button?.closest('section[data-group]');
    if (!section || section.querySelector('.rp-emoji') !== button) return;
    const tab = tabs.querySelector(`[data-go="${section.dataset.group}"]`);
    if (!tab) return;
    event.preventDefault();
    tab.focus();
  });
  // Focus is set once, now: a mouse or keyboard user can type straight away; on phones the
  // keyboard waits for a tap on the search box (it would cover half the emoji). Where focus
  // goes while the emoji are still loading (Tab to Close, say) is left alone when they arrive.
  if (keyboard || window.matchMedia?.('(hover:hover) and (pointer:fine)').matches) search.focus({preventScroll:true});
  const data = await loadEmojiData();
  if (reactionPicker !== picker) return;
  if (!data) { body.innerHTML = '<div class="rp-empty">Could not load emoji. Check your connection and try again.</div>'; return; }
  let tone = reactionTone();
  const render = () => {
    toneButton.textContent = emojiWithTone('✋',tone);
    const query = search.value.trim().toLowerCase();
    const shown = (e,t) => t ? emojiWithTone(e,tone) : e;
    if (query) {
      const words = query.split(/\s+/);
      const hits = data.emoji.filter(([e,name]) => e === query || words.every(w => name.includes(w))).slice(0,240);
      tabs.hidden = true;
      body.innerHTML = hits.length ? `<div class="rp-grid">${hits.map(([e,name,,t]) => pickerButton(shown(e,t),name)).join('')}</div>`
        : '<div class="rp-empty">No emoji found</div>';
      return;
    }
    tabs.hidden = false;
    const recent = recentReactions();
    body.innerHTML = `<section data-group="recent"><h3>Frequently Used</h3><div class="rp-grid">${
      recent.map(e => pickerButton(e,reactionLabel(e))).join('')}</div></section>` +
      data.groups.map(([label],g) => `<section data-group="${g}"><h3>${pickerEsc(label)}</h3><div class="rp-grid">${
        data.emoji.filter(item => item[2] === g).map(([e,name,,t]) => pickerButton(shown(e,t),name)).join('')}</div></section>`).join('');
  };
  picker.render = render;
  tabs.innerHTML = `<button type="button" role="tab" data-go="recent" aria-label="Frequently Used">🕘</button>` +
    data.groups.map(([label,icon],g) => `<button type="button" role="tab" data-go="${g}" aria-label="${pickerEsc(label)}">${pickerEsc(icon)}</button>`).join('');
  // A category goes to its emoji. From the keyboard (or a mouse) focus moves to its first emoji,
  // so Tab and Enter go on from there; after a touch tap focus stays put (a phone's keyboard stays down).
  tabs.addEventListener('pointerdown', event => { tabs._pointer = event.pointerType || ''; });
  tabs.onclick = event => {
    const go = event.target.closest('[data-go]')?.dataset.go;
    const section = body.querySelector(`section[data-group="${go}"]`);
    section?.scrollIntoView({block:'start'});
    const touch = event.detail > 0 && tabs._pointer !== 'mouse';
    if (!touch) section?.querySelector('.rp-emoji')?.focus({preventScroll:true});
  };
  tones.innerHTML = REACTION_TONES.map((t,i) => `<button type="button" data-tone="${i}" aria-label="${['Default','Light','Medium-light','Medium','Medium-dark','Dark'][i]} skin tone">${emojiWithTone('✋',t)}</button>`).join('');
  toneButton.onclick = () => { tones.hidden = !tones.hidden; toneButton.setAttribute('aria-expanded',String(!tones.hidden)); };
  tones.onclick = event => {
    const index = event.target.closest('[data-tone]')?.dataset.tone;
    if (index === undefined) return;
    tone = REACTION_TONES[+index];
    try { localStorage.setItem(REACTION_TONE_PREF,tone); } catch (_) {}
    tones.hidden = true; toneButton.setAttribute('aria-expanded','false');
    render();
  };
  search.addEventListener('input',render);
  search.addEventListener('keydown',event => {
    if (event.key === 'Enter') { const first = body.querySelector('.rp-emoji'); if (first) { event.preventDefault(); choose(first.dataset.e); } }
  });
  render();
}
