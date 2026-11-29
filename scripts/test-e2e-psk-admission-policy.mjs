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
  assert.match(body, /await _e2ePskAdmitLive\(id,env\.t,liveCurrent\)/);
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
  for (const name of ['_decryptLogLines','prependLogs','appendSyncLines','renderSearchResults','redecryptChannelHistory']) {
    const source = appFunction(name).replace(/^\s*\/\/.*$/gm, '');
    assert.ok(source.lastIndexOf('_pskCheckPublication(') > source.lastIndexOf('await '), name);
  }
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
  assert.ok(staged > reopen.indexOf('await _pskReopenRow') && consume > staged && check > consume);
  assert.ok(reopen.indexOf('Object.assign(m,row)') > check);
});

test('received PSK reactions retain their opening guard through publication and storage', () => {
  const reactions = readFileSync(new URL('../static/reactions.js', import.meta.url), 'utf8');
  const start = reactions.indexOf('async function receiveSealedReaction(');
  const body = reactions.slice(start, reactions.indexOf('\n}',start));
  const load = body.indexOf('await loadReactionHistory(true)?.ready');
  const check = body.indexOf('!publicationCurrent()',load);
  assert.ok(load >= 0 && check > load && body.indexOf('applyChatReaction(ev.conn_id,target,data.ref') > check);
  assert.match(body, /result\.pskCurrent\?\.\(\)/);
  assert.match(reactions,/store=>\s*current\(\) \? \(contents\.length \? store\.put/);
});


test('queued live PSK captures recipient and context together before enqueue', () => {
  const start=app.indexOf("case 'irc_message':");
  const live=app.slice(start,app.indexOf("case '",start+15));
  const capture=live.indexOf('?_e2eCapturePskIngress(ev.conn_id):null');
  assert.ok(capture>=0 && capture<live.indexOf('_e2eEnqueue('));
  assert.match(live,/ircRecipient=_isDMTarget\(_realTarget\)\?\(pskIngress\?pskIngress\.nick:/);
  assert.match(live,/recipient:ircRecipient, pskIngress, resume/);
  assert.match(source,/pskCurrent = \(\) =>[^;]+_e2ePskIngressCurrent\(ingress,cid\)/);
});

test('completed history refusal is recorded before checking plaintext eligibility', () => {
  const resolve=appFunction('_pskResolve');
  const refused=resolve.indexOf('_pskSetMeta(row,wire,{refusal,');
  assert.ok(refused>0 && refused<resolve.indexOf('!current()'));
});

test('an overflow echo uses its original PSK route independent of display', () => {
  assert.match(app,/_pskNetworkRow\(_eCryptoTarget,\{text:_eText,from:_eFrom,irc_recipient:_eCryptoTarget,/);
  assert.match(app,/displayTarget:_eTarget,label:_ePre/);
  assert.match(app,/redecryptChannelHistory\(_eCryptoTarget\)/);
  assert.match(appFunction('_pskNetworkRow'),/_pskSetContext\(base,\{cid,target,label:route\.label\}\)/);
});

test('overlapping folded-target reopen batches serialize through publication', () => {
  const reopen=appFunction('redecryptChannelHistory');
  assert.ok(reopen.indexOf('_pskReopenLanes.set(fc,turn)')>0);
  assert.ok(reopen.indexOf('await previous;')<reopen.indexOf('await _pskReopenRow'));
  assert.ok(reopen.indexOf('release();')>reopen.indexOf('_pskCheckPublication(row,true)'));
});
