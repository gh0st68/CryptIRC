// Defensive source invariant only: do not exercise rejected traffic or replay data.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const source = readFileSync(new URL('../static/e2e.js', import.meta.url), 'utf8');
const start = source.indexOf('async function channelDecryptEx(');
assert.notEqual(start, -1);
const body = source.slice(start, source.indexOf('\n}', start) + 2);

test('network-derived self labels never exempt live PSK admission', () => {
  assert.doesNotMatch(body, /opts\.self\b/);
  assert.match(body, /const account = live \? _e2eUser\(\) : '';/);
  assert.match(body, /await _e2ePskAdmitLive\(id,env\.t,liveCurrent,quotas\)/);
});

const app = readFileSync(new URL('../static/app.js', import.meta.url), 'utf8');
function appFunction(name) {
  const at = app.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
  assert.notEqual(at, -1, name);
  return app.slice(at, app.indexOf('\n}', at) + 2);
}

test('history checks the captured context after hashing and before plaintext and reactions', () => {
  const open = appFunction('_pskOpen');
  assert.match(open, /const current=\(\)=>/);
  assert.match(open, /return \{result,current\}/);
  const resolve = appFunction('_pskResolve');
  const hash = resolve.indexOf('await hashChatReactionReference');
  const checked = resolve.indexOf('!current()', hash);
  const publish = resolve.indexOf('pskHistoryRow(line,result.pt', hash);
  assert.ok(hash >= 0 && checked > hash && publish > checked);
  assert.match(resolve, /\{proof:result\?\.proof\|\|proof\}/, 'retain the accepted proof even when withholding the display');
});

test('async history consumers check pending PSK displays at their own publication boundary', () => {
  for (const name of ['_decryptLogLines','prependLogs','appendSyncLines','redecryptChannelHistory']) {
    const source = appFunction(name).replace(/^\s*\/\/.*$/gm, '');
    const awaits=source.replace(/await (?:psks|_pskScheduleOwners\([^;]+\));/g,'');
    assert.ok(awaits.lastIndexOf('_pskCheckPublication(') > awaits.lastIndexOf('await '), name);
  }
});

test('private search only reads proven PSK history and leaves normal admission available', () => {
  const pub = body.indexOf('await _e2ePskHistorySeen');
  const readOnly = body.indexOf('if (opts.readOnly) return null;');
  assert.ok(pub >= 0 && readOnly > pub && readOnly < body.indexOf('await _e2ePskAdmitLive'));
  assert.match(appFunction('_srchFurtherBack'), /_decryptLogLines\(L\.span\.target,ev\.lines,L\.span\.conn_id,\{searchSignal:signal\}\)/);
  assert.match(appFunction('_pskNetworkRow'), /readOnly:!!searchCurrent/);
  assert.match(appFunction('_pskOpen'), /readOnly:cap\.readOnly/);
  assert.match(appFunction('_decryptLogLines'), /if\(!searchCurrent\) _markPlainLogRows/);
});

test('live PSK publication rechecks the opening context after the reaction hash', () => {
  const start = app.indexOf("case 'irc_message':");
  const ingress = app.slice(start, app.indexOf("case '", start + 15));
  const hash = ingress.indexOf('await hashChatReactionReference');
  const check = ingress.indexOf('_dr.pskCurrent?.()', hash);
  const preview = ingress.indexOf('recordBlockedPm', hash);
  const mention = ingress.indexOf('checkMention(', hash);
  assert.ok(hash >= 0 && check > hash && preview > check && mention > check);
  assert.match(ingress, /\{\.\.\._dr,plaintext:PSK_HISTORY_LOCKED/,
    'mask rather than discarding accepted provenance');
});


test('lock repaints the inbox after clearing message buffers, without log fetches', () => {
  const lock = appFunction('lockCachedDmHistory');
  const scrub = lock.indexOf('message.text=ENCRYPTED_LOCKED_INCOMPLETE');
  assert.ok(scrub >= 0 && lock.indexOf('renderMessagesView({fetchPreviews:false})') > scrub);
  assert.match(appFunction('renderMessagesView'), /if\(fetchPreviews\) for\(const c of convs\)/);
});


test('batch recovery stages plaintext until the last opening has completed', () => {
  const reopen = appFunction('redecryptChannelHistory');
  const staged = reopen.indexOf('staged.push(');
  const consume = reopen.indexOf('of staged)',staged);
  const check = reopen.indexOf('_pskCheckPublication(row,true)',consume);
  assert.ok(staged > reopen.indexOf('await _e2eEnqueue(') && consume > staged && check > consume);
  assert.ok(reopen.indexOf('Object.assign(m,{text,kind,encrypted,_pskHistoryState,reactionRef})') > check);
});

test('received PSK reactions retain their opening guard through publication and storage', () => {
  const reactions = readFileSync(new URL('../static/reactions.js', import.meta.url), 'utf8');
  // (The live receive path of someone else's reaction: openLiveSealed.)
  const start = reactions.indexOf('function openLiveSealed(');
  const body = reactions.slice(start, reactions.indexOf('\n}',start));
  const load = body.indexOf('await loadReactionHistory(true)?.ready');
  const check = body.indexOf('!publicationCurrent()',load);
  // (Applied, also when the server kept it as a row, by applySealedOp, which hands the guard to
  // the store write.)
  assert.ok(load >= 0 && check > load && body.indexOf('sealedCommitOpened(ev.conn_id,target,0,ev.from,data,publicationCurrent,true)') > check);
  const apply = reactions.slice(reactions.indexOf('async function applySealedOps('));
  assert.match(apply.slice(0, apply.indexOf('\n}')), /const live = \(\) => \(!current \|\| current\(\)\)[^\n]*\n[\s\S]*updateReactionHistory\([\s\S]*\},false,live\);/);
  assert.match(body, /result\.pskCurrent\?\.\(\)/);
  assert.match(reactions,/store=>\s*current\(\) \? \(contents\.length \? store\.put/);
});


test('queued live PSK captures recipient and context together before enqueue', () => {
  const start=app.indexOf("case 'irc_message':");
  const live=app.slice(start,app.indexOf("case '",start+15));
  const capture=live.indexOf('?_e2eCapturePskIngress(ev.conn_id,_realTarget,ev.from,String(ev.text)):null');
  const attempt=live.indexOf('_e2eCapturePskAttempt(pskIngress)');
  assert.ok(capture>=0 && capture<attempt && attempt<live.indexOf('_e2eEnqueue('));
  assert.match(live,/ircRecipient=_isDMTarget\(_realTarget\)\?\(pskIngress\?pskIngress\.recipient:/);
  assert.match(live,/recipient:ircRecipient, pskIngress, pskAttempt:receiveAttempt, resume/);
  assert.match(source,/pskCurrent = \(\) => attempt\.origin===ingress && attempt\.current\(\)/);
});

test('completed history refusal is recorded before checking plaintext eligibility', () => {
  const resolve=appFunction('_pskResolve');
  const refused=resolve.indexOf('_pskSetMeta(row,wire,{refusal,');
  assert.ok(refused>0 && refused<resolve.indexOf('!current()'));
});

test('an overflow echo uses its original PSK route independent of display', () => {
  assert.match(app,/_pskNetworkRow\(_eCryptoTarget,\{text:_eText,from:_eFrom,irc_recipient:_eCryptoTarget,/);
  assert.match(app,/displayTarget:_eTarget,label:_ePre/);
  assert.match(app,/_pskScheduleOwners\(getBuf\(_eConn,_eTarget\),\[echoRow\]\)/);
  assert.match(appFunction('_pskNetworkRow'),/_pskSetContext\(base,\{cid,target,label:route\?\.label,ingress\}\)/);
});

test('overlapping folded-target reopen batches serialize through publication', () => {
  const reopen=appFunction('redecryptChannelHistory');
  assert.ok(reopen.indexOf('_pskReopenLanes.set(fc,turn)')>0);
  assert.ok(reopen.indexOf('await previous;')<reopen.indexOf('await _e2eEnqueue('));
  assert.ok(reopen.indexOf('release();')>reopen.indexOf('_pskCheckPublication(row,true)'));
});


test('committed receipts are not entered in the public-history proof cache', () => {
  assert.match(source,/if \(kind === 'local'\) _e2ePskRememberPublished\(wire,token\)/);
  assert.match(source,/binding\.origin === opts\.origin/);
  assert.match(app,/state:kept\?'refused':published\?'published':receipt\?'committed':'pending'/);
});
test('original context is checked inside the final admission write callback', () => {
  assert.match(source,/lastWrite\.onsuccess = \(\) => \{[^}]+if \(!current\(\)\)/);
  assert.match(body,/opts\.attemptCurrent/);
  assert.match(body,/_e2ePskIngressCurrent\(opts\.origin,opts\.conn_id\)/);
});
test('completed duplicates are classified before live eligibility fallbacks', () => {
  const begin=source.indexOf('let r = await channelDecryptEx(name, text, from, po)');
  const path=source.slice(begin,source.indexOf('if (r) {',begin));
  assert.match(path,/r\?\.replay[^\n]+duplicate: true/);
  assert.ok(path.indexOf('r?.replay')<path.indexOf('if (!E2E.keyReady'));
});


test('log and sync plan PSK rows without admission until the buffer chooses owners', () => {
  for (const name of ['prependLogs','appendSyncLines']) {
    const fn=appFunction(name);
    assert.match(fn, /_decryptLogLines\(target,lines,conn_id,\{deferPsk:true\}\)/);
    assert.match(fn, /_pskReconcileOwner\(conn_id,target,buf,/);
  }
  assert.match(appFunction('_pskNetworkRow'), /route\?\.defer/);
});
test('frozen history owns masked PSK rows separately from the displayed past window', () => {
  assert.match(appFunction('addMessage'), /_pskParkFrozenRow\(_historyView,msg\)/);
  assert.match(appFunction('_pskParkFrozenRow'), /_pskLockRow\(row\)/);
  assert.match(appFunction('_exitHistoryView'), /_pskRestorePresent\(history,/);
  assert.doesNotMatch(appFunction('_pskParkFrozenRow'), /e2ePskPublishProof/);
});


test('history owner slots are reserved before opening and both window exits use the same retirement boundary', () => {
  const reopen=appFunction('redecryptChannelHistory');
  assert.ok(reopen.indexOf('_pskReserveWindowOwner(')>=0 && reopen.indexOf('_pskReserveWindowOwner(')<reopen.indexOf('_pskReopenRow('));
  assert.match(appFunction('_exitHistoryView'),/_pskRetireHistoryRows\(history\.bk,buf\)/);
  assert.match(appFunction('_replaceHistoryWindow'),/_pskRetireHistoryRows\(key,buf\)/);
  assert.doesNotMatch(appFunction('_pskMatchingWindowOwner'),/e2ePskKnownProof|e2ePskPublishProof/);
});
