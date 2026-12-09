// BUG5-B (P9), live: the renamed contact's NICK line reaches alice's reloaded page (they share
// a channel), but the rename is unproven there (no authenticated user@host since the reload).
// Alice's first message to the new nick must never go out in clear: it waits for bob's
// CryptIRC to answer the key request (his identity continues the chat) or is held with a
// clear line. Bob's next message proves him; the chat is encrypted both ways after that.
import {main, check, note, waitFor, settles, pause, q, stamp, IRC_PORT, IRC_PORT_B, installation, account, device, compose,
  encryptedPair, reload, liveNick, noPageErrors, buf, join, diag} from './lib.mjs';

main('nickseen', async () => {
  const A = await installation('a'), B = await installation('b');
  const alice = await account(A, 'sa' + stamp, true, IRC_PORT);
  const bob = await account(B, 'sb' + stamp, true, IRC_PORT_B);
  await device(alice, 'alice');
  await device(bob, 'bob');
  await encryptedPair(alice, bob);
  const chan = '#bs' + stamp;
  await join(alice, chan); await join(bob, chan);
  await pause(2000);
  const clearTo = (acct, text, at) => acct.obs.events.slice(at).some(e => e.type === 'irc_message' && String(e.text).includes(text));
  const anyRow = (acct, text) => acct.page.evaluate(`(()=>{const m=Object.values(buffers).flat().find(m=>m.text===${q(text)});return m?{encrypted:!!m.encrypted}:null;})()`);
  await reload(alice, bob.nick);
  const nick2 = 'sd' + stamp;
  await compose(bob.page, bob.id, 'status', '/nick ' + nick2);
  await waitFor(async () => (await liveNick(bob))?.toLowerCase() === nick2, 'bob renamed', 30000);
  check('alice\'s page saw the rename (shared channel)', await settles(() => alice.page.evaluate(
    `Object.values(buffers).flat().some(m=>String(m.text).includes(${q('is now known as ' + nick2)}))`), 20000));
  let at = bob.obs.events.length;
  const u1 = 'to the renamed contact, rename seen ' + stamp;
  await compose(alice.page, alice.id, nick2, u1);
  // Either bob's CryptIRC answers the key request (PQ bundle over CTCP: up to ~60 s) and u1 goes
  // out encrypted, or it is held: never in clear.
  const enc1 = await settles(async () => (await anyRow(bob, u1))?.encrypted === true, 120000);
  const draft = await alice.page.evaluate("document.getElementById('msg-input').value");
  note(`view: u1 encrypted at bob=${enc1}, in clear=${clearTo(bob, u1, at)}, draft kept=${draft === u1}, block=${q(await alice.page.evaluate('E2E.lastBlockReason||""'))}, alice lines ${q((await buf(alice, nick2)).slice(-4).map(m => m.text.slice(0, 160)))}`);
  check('rename seen: alice\'s first message to the new nick never goes out in clear', !clearTo(bob, u1, at));
  check('  … it is sent encrypted (his keys continue the chat) or held with the draft kept', enc1 || draft === u1);
  if (draft === u1) await alice.page.evaluate("document.getElementById('msg-input').value=''");
  const proof = 'proof after a seen rename ' + stamp;
  await compose(bob.page, bob.id, alice.nick, proof);
  check('bob\'s next message is read encrypted at alice', await settles(async () => (await anyRow(alice, proof))?.encrypted === true, 45000));
  at = bob.obs.events.length;
  const u2 = 'after the proof, rename seen ' + stamp;
  await compose(alice.page, alice.id, nick2, u2);
  const ok2 = await settles(async () => (await anyRow(bob, u2))?.encrypted === true, 60000);
  if (!ok2) { await diag(alice, nick2); await diag(bob, alice.nick); }
  check('after the proof alice → bob is encrypted (no /encrypt on needed)', ok2);
  check('  … nothing in clear', !clearTo(bob, u2, at));
  noPageErrors();
});
