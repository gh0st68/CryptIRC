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
// At most this many different emoji on one message (like Discord's 20).
const REACTION_KINDS_MAX = 20;
// Longest message text sent with a plaintext reaction (characters): more than any IRC line holds.
const REACTION_TEXT_MAX = 1024;
// Every emoji the picker offers, on every network: a plaintext reaction is a readable line
// ("* gh0st hearted bob's "pizza""), an encrypted one ciphertext, so no IRC server module
// has a say in which emoji are allowed.
const reactionAllows = (id, emoji, encrypted = false) => isReactionEmoji(emoji);
// A reaction's name: the original set's labels, or the picker data's names once loaded.
const reactionLabel = emoji => CHAT_REACTIONS.get(emoji) || emojiPickerName(emoji) || emoji;
const reactionFold = (id, target) => _chanKeyFold(id)(target);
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
  cache.ready = readReactionHistory(slot,master).then(records=>{
    if (reactionHistory.get(encrypted) !== cache || currentUser !== cache.user) return;
    if (encrypted && (!E2E.keyReady || E2E.e2eEncKey !== master)) return;
    cache.records = records;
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
    if (clear || (encrypted && !master)) {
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

function forgetSavedReactions(connId,target) {
  if (!currentUser || typeof _e2eIdbOp !== 'function') return;
  const scope = connId ? JSON.stringify([connId,reactionFold(connId,target)]).slice(0,-1)+',' : '';
  for (const key of chatReactions.keys()) if (!scope || key.startsWith(scope)) chatReactions.delete(key);
  for (const encrypted of [false,true]) {
    const remove = records=>{
      for (const [key,entry] of records) {
        const row = reactionReceiptId(key) ? reactionHistoryKey(entry.connId,entry.target,entry.msgId) : key;
        if (!scope || row.startsWith(scope)) records.delete(key);
      }
    };
    const cache = reactionHistory.get(encrypted);
    if (cache) remove(cache.records);
    updateReactionHistory(reactionHistorySlot(encrypted),encrypted ? window.E2E?.e2eEncKey : null,remove,!scope);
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
  const {connId,target,reference,emoji,remove,msgId,body} = pending;
  return updateReactionHistory(reactionHistorySlot(pending.encrypted),cache.master,records=>{
    // Older open tabs prune entries without an until value on their next write.
    records.set(reactionReceiptKey(requestId),{connId,target,reference,emoji,remove,msgId,body,sender:getNick(connId),until:Number.MAX_SAFE_INTEGER});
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
    saveReactionChange(records,reactionHistoryKey(connId,target,msgId),encrypted ? null : reference,
      reference,emoji,remove,sender,'',receipt.expires_at,receipt.request_id);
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
  return true;
}

function saveReactionChange(records, historyKey, anchor, reference, emoji, remove, sender, actor, order, receiptId) {
  const prior = records.get(historyKey);
  const record = prior?.reference === reference ? prior : null;
  const ownOrder = record?.ownOrder || {};
  if (order && (ownOrder[emoji] || 0) >= order) return false;
  if (order) ownOrder[emoji] = order;
  const ownReceipts={...record?.ownReceipts};
  if (receiptId) ownReceipts[emoji]=receiptId;
  else if (order) delete ownReceipts[emoji];
  const entries = reactionEntryMap(record?.entries || []);
  updateReactionActors(entries,emoji,actor,sender,remove);
  records.delete(historyKey);
  if (entries.size || Object.keys(ownOrder).length) records.set(historyKey,{
    ...(anchor ? {anchor} : {}),reference,ownOrder,ownReceipts,entries:[...entries].map(([code,names])=>[code,[...names]])
  });
  return true;
}

function refreshCommittedReaction(cache,connId,target,msgId,reference,encrypted) {
  const key = reactionKey(connId,target,reference,encrypted);
  const state = chatReactions.get(key);
  if (state) {
    const row = cache.records.get(reactionHistoryKey(connId,target,msgId));
    state.entries = reactionEntryMap(row?.entries);
    state.ownOrder = {...row?.ownOrder};
  }
  refreshReactionRows(connId,target,reference);
}

function applyChatReaction(connId, target, reference, emoji, remove, sender, own, encrypted, order = 0, publicationCurrent = null) {
  emoji = canonicalReactionEmoji(emoji);
  if (!reactionEnabled(connId) || !reactionAllows(connId,emoji,encrypted) ||
      !(encrypted ? encryptedReactionReference(reference) : reactionReference(reference))) return;
  const key = reactionKey(connId,target,reference,encrypted);
  const group = reactionAnchorTargets.get(JSON.stringify([connId,reactionFold(connId,target)]));
  const message = (!encrypted && group?.ids.has(reference) ? {id:group.ids.get(reference)} : getBuf(connId,target).find(m=>
    m.id && (!encrypted || m.encrypted === true) &&
    ((encrypted && m.reactionRef === reference) || storedReaction(connId,target,m.id,encrypted)?.reference === reference)));
  const saved = message && storedReaction(connId,target,message.id,encrypted);
  const anchor = message && (reactionAnchors.get(reactionAnchorKey(connId,message.id))?.reference || saved?.anchor);
  const cache = message && (encrypted || anchor) && loadReactionHistory(encrypted);
  const actor = own ? '' : reactionFold(connId,sender);
  const display = () => {
    if (publicationCurrent && !publicationCurrent()) return;
    let state = chatReactions.get(key);
    if (!state) {
      if (chatReactions.size >= 2048) chatReactions.delete(chatReactions.keys().next().value);
      const row = saved?.reference === reference ? saved : null;
      state = {connId,encrypted,entries:reactionEntryMap(row?.entries),ownOrder:{...row?.ownOrder}};
      chatReactions.set(key,state);
    }
    if (state.encrypted !== encrypted || (order && (state.ownOrder?.[emoji] || 0) >= order)) return;
    if (order) (state.ownOrder ||= {})[emoji] = order;
    updateReactionActors(state.entries,emoji,actor,sender,remove);
    refreshReactionRows(connId,target,reference);
  };
  if (cache) {
    const historyKey = reactionHistoryKey(connId,target,message.id);
    let newer;
    const write = updateReactionHistory(reactionHistorySlot(encrypted),cache.master,records=>{
      const changed = saveReactionChange(records,historyKey,anchor,reference,emoji,remove,sender,actor,order);
      if (!changed && order) newer = records.get(historyKey);
      return changed;
    },false,publicationCurrent);
    if (order) {
      const socket = ws;
      void write.then(committed=>{
        if (currentUser !== cache.user || ws !== socket || (encrypted && E2E.e2eEncKey !== cache.master)) return;
        const current = reactionHistory.get(encrypted);
        if (current !== cache) { if (!current) display(); return; }
        if (newer) cache.records.set(historyKey,newer);
        if (committed || newer) refreshCommittedReaction(cache,connId,target,message.id,reference,encrypted);
        else display();
      });
      return;
    }
  }
  display();
}

function reactionEntryMap(entries) {
  const result = new Map();
  for (const entry of Array.isArray(entries) ? entries : []) {
    if (!Array.isArray(entry) || !isReactionEmoji(entry[0]) || !Array.isArray(entry[1])) continue;
    const emoji = canonicalReactionEmoji(entry[0]);
    if (!result.has(emoji) && result.size >= REACTION_KINDS_MAX) continue;
    const actors = entry[1].filter(actor=>Array.isArray(actor) && typeof actor[0] === 'string' && typeof actor[1] === 'string');
    // Saved before "❤" and "❤️" were one reaction: merged.
    if (actors.length) result.set(emoji,new Map([...(result.get(emoji) || []),...actors.slice(0,65)].slice(0,65)));
  }
  return result;
}

function updateReactionActors(entries,emoji,actor,sender,remove) {
  let names = entries.get(emoji);
  if (!names) {
    if (remove || entries.size >= REACTION_KINDS_MAX) return;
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
  if (!reactionEnabled(ev.conn_id) || !window.E2E?.keyReady || !/^[A-Za-z0-9_-]{12,900}$/.test(ev.body) ||
      ev.body.length % 4 === 1) return;
  const generation = E2E._lockGen, account = currentUser, socket = ws;
  // IRC supplies the wire nickname. Only buffer and receipt lookups use the query alias.
  const target = _dmTarget(ev.target);
  if (ev.own) {
    const matches = p => p.connId === ev.conn_id && p.body === ev.body &&
      reactionFold(ev.conn_id,p.target) === reactionFold(ev.conn_id,target);
    const pending = [...pendingChatReactions].find(([,p])=>p.encrypted && matches(p));
    const receipt = ev.receipt || (pending && {request_id:pending[0],expires_at:0});
    if (receipt && await settleReactionReceipt(ev.conn_id,receipt,true,matches)) return;
    if (currentUser !== account || ws !== socket || generation !== E2E._lockGen) return;
    if (pending) {
      const [id, p] = pending;
      pendingChatReactions.delete(id);
      if (p.generation === generation) applyChatReaction(p.connId,p.target,p.reference,p.emoji,p.remove,ev.from,true,true,receipt?.expires_at || 0);
      return;
    }
    // BUG5-A: made on another device of this account. Open it here too, or this browser
    // never shows it and a tap on that message would add the emoji again instead of taking
    // it back.
    receiveOwnSealedReaction(ev,target,receipt,generation,account,socket);
    return;
  }
  let wire;
  try { wire=atob(ev.body.replace(/-/g,'+').replace(/_/g,'/')); } catch (_) { return; }
  const resume=wire.startsWith(E2E_REACTION_DM_PREFIX) && !_e2eIsChan(ev.target) ? e2eLiveResumeCheck(ev.from,ev.conn_id) : null;
  const pin=resume && E2E.trustStore[resume.peer]?.fingerprint;
  if (resume && (!pin || E2E.trustStore[resume.peer].keyChanged || !_e2eAllowHeldDm(ev.conn_id,ev.from,ev.prefix))) return;
  const pskIngress=wire.startsWith(E2E_REACTION_PSK_PREFIX)?_e2eCapturePskIngress(ev.conn_id,ev.target,ev.from,wire):null;
  const pskAttempt=pskIngress?_e2eCapturePskAttempt(pskIngress):null;
  const options={conn_id:ev.conn_id,live:true,prefix:ev.prefix,kind:'Privmsg',reaction:true,resume,pskIngress,pskAttempt};
  const approved=()=>!resume || (resume.accepted?.pin===pin && _e2eAcceptedResumeCurrent(resume.peer,ev.from,options));
  const current = () => E2E.keyReady && E2E._lockGen === generation && ws === socket &&
    currentUser === account && reactionEnabled(ev.conn_id);
  // A new socket can deliver a sealed gesture before its authenticated chat
  // settings arrive. Bound the wait from receipt so a burst cannot hold the
  // conversation queue for another full timeout per gesture.
  const receivedAt=performance.now(), syncDeadline=receivedAt+30000;
  _e2eEnqueue(ev.conn_id,ev.target,async()=>{
    while (current() && E2E._resyncPending && performance.now() < syncDeadline) {
      _e2eKickResync();
      await _e2eResyncWait(Math.min(5000,syncDeadline-performance.now()));
    }
    if (!current() || E2E._resyncPending) return;
    if (resume && !(await _e2eWaitForResumeDecision(resume,receivedAt+10000-performance.now()))) return;
    if (!current() || !approved()) return;
    // The preceding ordinary message on this queue may establish the Signal session.
    const mode = reactionMode(ev.conn_id,ev.target,true);
    if ((mode !== 'dm' && mode !== 'psk') || (mode === 'psk' && isIgnored(ev.from,ev.prefix))) return;
    try {
      if (!wire.startsWith(mode === 'psk' ? E2E_REACTION_PSK_PREFIX : E2E_REACTION_DM_PREFIX)) return;
      const result = await e2eDecryptIncoming(ev.from,ev.target,wire,options);
      if (!result.encrypted || result.duplicate || typeof result.plaintext !== 'string' ||
          !current() || !approved() || isIgnored(ev.from,ev.prefix)) return;
      const publicationCurrent = () => current() && approved() &&
        reactionMode(ev.conn_id,ev.target,true)===mode && !isIgnored(ev.from,ev.prefix) &&
        (mode!=='psk' || result.pskCurrent?.());
      await loadReactionHistory(true)?.ready;
      if (!publicationCurrent()) return;
      const data = JSON.parse(result.plaintext);
      // emoji: an index into CHAT_REACTION_EMOJI, or -1 with the emoji itself in e (the picker).
      const emoji = data?.emoji === -1 ? (reactionEmojiValid(data.e) ? data.e : null) :
        Number.isInteger(data?.emoji) && data.emoji >= 0 ? CHAT_REACTION_EMOJI[data.emoji] : null;
      if (data?.v !== 1 || !encryptedReactionReference(data.ref) || !emoji ||
          (data.remove !== 0 && data.remove !== 1) || !getBuf(ev.conn_id,target).some(m=>m.reactionRef === data.ref ||
            storedReaction(ev.conn_id,target,m.id,true)?.reference === data.ref)) return;
      applyChatReaction(ev.conn_id,target,data.ref,emoji,data.remove===1,ev.from,false,true,0,publicationCurrent);
    } catch (_) { /* Ignore invalid reaction payloads. */ }
  });
}

// An encrypted reaction this account made on another of its devices (the echo every device of
// the account gets). A Signal one was sealed with our own sending chain (e2eReadOwnReactionEcho
// opens it with the keys the sending device's session update crossed); a shared-key one opens
// with the shared key, as the sender's own line ('echo': we are the sender, the chat is the
// recipient). Shown as our own reaction, in the order IRC confirmed it (the receipt).
function receiveOwnSealedReaction(ev,target,receipt,generation,account,socket) {
  if (!/^[A-Za-z0-9_-]{12,900}$/.test(ev.body) || ev.body.length % 4 === 1) return;
  let wire;
  try { wire=atob(ev.body.replace(/-/g,'+').replace(/_/g,'/')); } catch (_) { return; }
  const current = () => E2E.keyReady && E2E._lockGen === generation && ws === socket &&
    currentUser === account && reactionEnabled(ev.conn_id);
  _e2eEnqueue(ev.conn_id,ev.target,async()=>{
    if (!current()) return;
    const mode = reactionMode(ev.conn_id,ev.target,true);
    let plaintext, publicationCurrent = () => current() && reactionMode(ev.conn_id,ev.target,true) === mode;
    try {
      if (mode === 'dm' && wire.startsWith(E2E_REACTION_DM_PREFIX) && typeof e2eReadOwnReactionEcho === 'function') {
        plaintext = await e2eReadOwnReactionEcho(ev.conn_id,ev.target,ev.from,wire);
      } else if (mode === 'psk' && wire.startsWith(E2E_REACTION_PSK_PREFIX)) {
        const pskIngress = _e2eCapturePskIngress(ev.conn_id,ev.target,ev.from,wire,'echo');
        const result = await e2eDecryptIncoming(ev.from,ev.target,wire,{conn_id:ev.conn_id,live:true,prefix:ev.prefix,kind:'Privmsg',
          reaction:true,pskIngress,pskAttempt:_e2eCapturePskAttempt(pskIngress)});
        if (result?.encrypted && !result.duplicate) {
          plaintext = result.plaintext;
          const pskCurrent = result.pskCurrent;
          publicationCurrent = () => current() && reactionMode(ev.conn_id,ev.target,true) === mode && !!pskCurrent?.();
        }
      }
      if (typeof plaintext !== 'string' || !publicationCurrent()) return;
      await loadReactionHistory(true)?.ready;
      if (!publicationCurrent()) return;
      const data = JSON.parse(plaintext);
      const emoji = data?.emoji === -1 ? (reactionEmojiValid(data.e) ? data.e : null) :
        Number.isInteger(data?.emoji) && data.emoji >= 0 ? CHAT_REACTION_EMOJI[data.emoji] : null;
      if (data?.v !== 1 || !encryptedReactionReference(data.ref) || !emoji ||
          (data.remove !== 0 && data.remove !== 1) || !getBuf(ev.conn_id,target).some(m=>m.reactionRef === data.ref ||
            storedReaction(ev.conn_id,target,m.id,true)?.reference === data.ref)) return;
      applyChatReaction(ev.conn_id,target,data.ref,emoji,data.remove===1,ev.from,true,true,
        Number.isSafeInteger(receipt?.expires_at) ? receipt.expires_at : 0,publicationCurrent);
    } catch (_) { /* An echo this device cannot open stays unshown, as before. */ }
  });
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
      const index = CHAT_REACTION_EMOJI.indexOf(emoji);
      const wire = await e2eEncryptReaction(wireTarget,JSON.stringify({v:1,ref:reference,emoji:index,...(index < 0 ? {e:emoji} : {}),remove:remove?1:0}),connId,mode);
      if (!stillCurrent()) return;
      if (E2E._lockGen !== generation || reactionMode(connId,target) !== mode || !reactionEnabled(connId) || !reactionAllows(connId,emoji,true)) {
        showToast('Encrypted chat is unavailable.'); return;
      }
      const body = btoa(wire).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
      if (body.length > 900) { showToast('This reaction is too large to send.'); return; }
      reaction = {kind:'sealed',body,...(signalIdentity ? {e2e_identity_revision:_e2eIdentityRevisions.get(signalIdentity)} : {})};
      pending.body = body;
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
  if (!conversation || message.from === '*' || !['privmsg','action'].includes(message.kind) ||
      (message._dmHistoryState && message._dmHistoryState!=='ready') ||
      (message._pskHistoryState && message._pskHistoryState!=='ready')) return;
  row._chatReaction = {message, connId:conversation.conn_id||conversation.connId, target:message._tgt||conversation.target};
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
  const folded = target && reactionFold(connId,target);
  for (const row of document.querySelectorAll('#chat-area .msg-row, #split-chat-area .msg-row')) {
    const info = row._chatReaction;
    if (info?.connId !== connId || (msgId && info.message.id !== msgId) ||
        (folded && reactionFold(connId,info.target) !== folded)) continue;
    if (reference && messageReactionFor(row)?.reference !== reference) continue;
    renderReactionRow(row);
  }
}

function messageReactionFor(row) {
  const {message,connId,target} = row._chatReaction;
  if (target==='status' || !reactionEnabled(connId)) return null;
  const encrypted = message.encrypted === true;
  if (encrypted && !window.E2E?.keyReady) return null;
  if (encrypted && ((message._dmHistoryState && message._dmHistoryState !== 'ready') ||
                    (message._pskHistoryState && message._pskHistoryState !== 'ready'))) return null;
  const saved = message.id && storedReaction(connId,target,message.id,encrypted);
  const anchor = reactionAnchors.get(reactionAnchorKey(connId,message.id));
  if (anchor && reactionFold(connId,anchor.target) !== reactionFold(connId,target)) return null;
  // Sealed reactions address the authenticated ciphertext directly. A restored
  // message can have that reference even after its IRC anchor has left memory.
  // No msgid known: a plaintext message is still reacted to by its text reference.
  const textRef = !encrypted && !anchor && !saved && message.id ? textReactionRef(connId,message) : null;
  if (!anchor && !saved && !textRef && !(encrypted && message.reactionRef)) return null;
  const reference = encrypted ? message.reactionRef || saved?.reference : anchor?.reference || saved?.reference || textRef;
  if (!reference) return null;
  const state = chatReactions.get(reactionKey(connId,target,reference,encrypted));
  let counts = state?.entries || (saved?.reference === reference ? reactionEntryMap(saved.entries) : undefined);
  for (const emoji of [...(counts?.keys() || [])]) {
    if (reactionAllows(connId,emoji,encrypted)) continue;
    if (counts === state?.entries) counts = new Map(counts);
    counts.delete(emoji);
  }
  return {connId,target,reference,encrypted,counts};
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
  if (index >= 0) { _overlayStack[index] = {name,closeFn}; return; }
  if (typeof _overlayOpen === 'function') _overlayOpen(name,closeFn);
}

function toggleChatMessageActions(row,keyboard,point = null) {
  const wasOpen = openMessageActions?.row === row;
  closeChatMessageActions(wasOpen && keyboard);
  if (wasOpen || !row?._chatReaction || !row.isConnected) return;
  const sheet = messageActionsAsSheet();
  const menu = document.createElement('div');
  menu.className = 'message-actions';
  menu.dataset.layout = sheet ? 'sheet' : 'popover';
  menu.setAttribute('role','dialog');
  menu.setAttribute('aria-label','Message actions');
  if (sheet) menu.setAttribute('aria-modal','true');
  menu.innerHTML = `${sheet ? '<div class="ma-backdrop"></div>' : ''}<div class="ma-panel">
    ${sheet ? '<div class="ma-grip" aria-hidden="true"><div class="ma-handle"></div></div>' : ''}
    <div class="ma-quick" role="group" aria-label="Reactions"></div>
    <div class="ma-groups"></div></div>`;
  const state = {row,menu,sheet,point,overlay:sheet};
  openMessageActions = state;
  document.body.append(menu);
  row.classList.add('actions-open');
  syncMessageActions(row);
  menu.querySelector('.ma-backdrop')?.addEventListener('click',() => closeChatMessageActions());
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

function renderReactionRow(row) {
  const reaction = messageReactionFor(row);
  if (openMessageActions?.row === row) syncMessageActions(row);
  if (reactionsView?.row === row) reactionsView.render();
  const old = row.querySelector('.message-reactions');
  const body = row.querySelector('.msg-body');
  if (!reaction?.counts?.size || !body) { old?.remove(); return; }
  const controls = document.createElement('span');
  controls.className = 'message-reactions';
  for (const [emoji,names] of reaction.counts) {
    if (!isReactionEmoji(emoji)) continue;
    // Tapping a chip adds (or takes back) the same reaction, as in Discord.
    const actionable = reactionAllows(reaction.connId,emoji,reaction.encrypted);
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
}

async function openReactionPicker({mode,row = null,keyboard = false,handoff = false}) {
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
  const picker = {el,mode,row,onKey:null};
  reactionPicker = picker;
  const setMode = next => {
    const changed = mode !== next;
    mode = picker.mode = next;
    if (changed) picker.render?.();
    el.setAttribute('aria-label',mode === 'doubletap' ? 'Choose the double-tap reaction' : 'Choose a reaction');
    el.querySelector('.rp-title').textContent = mode === 'doubletap' ? 'Double-tap reaction' : 'Add a reaction';
    for (const b of el.querySelectorAll('.rp-mode [data-mode]')) b.setAttribute('aria-checked',String(b.dataset.mode === mode));
  };
  setMode(mode);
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
    if (!row?.isConnected) return;
    rememberReaction(emoji);
    reactToMessage(row,emoji);
  };
  body.addEventListener('click',event => {
    const button = event.target.closest('.rp-emoji');
    if (button) choose(button.dataset.e);
  });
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
  tabs.onclick = event => {
    const go = event.target.closest('[data-go]')?.dataset.go;
    body.querySelector(`section[data-group="${go}"]`)?.scrollIntoView({block:'start'});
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
  // A mouse or keyboard user can type straight away; on phones the keyboard waits for a tap
  // on the search box (it would cover half the emoji).
  if (keyboard || window.matchMedia?.('(hover:hover) and (pointer:fine)').matches) search.focus({preventScroll:true});
}
