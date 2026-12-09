// Matrix (G-FLOOD): bursts the IRC server's flood rules care about, on one IRC server type —
// bahamut paces 1 line / 2 s and kills at > 2560 bytes queued, Solanum silently drops more than
// 10 messages a second to one target from a new client, UnrealIRCd has fake lag and target
// limits, ratbox/Solanum target-change. The product must pace itself: nothing lost, nothing
// doubled, nobody disconnected. alice (installation A, IRC_PORT) and bob (B, IRC_PORT_B) in an
// encrypted chat and a channel; an ordinary client watches the channel.
//  (1) 15 short channel lines typed as fast as possible: all 15 reach bob and the ordinary
//      client, once each, in order;
//  (2) 15 short encrypted private messages as fast as possible: all decrypted, in order;
//  (3) 12 reactions in a few seconds on 12 channel messages (readable /me lines): every one shows
//      as a chip at bob and as a line at the ordinary client (or alice is told to slow down);
//  (4) 6 encrypted (sealed) reactions in the private chat: every chip arrives;
//  (5) nobody was disconnected or warned for flooding.
// Uses 3 IRC connections.
import {main, check, note, waitFor, settles, pause, q, stamp, IRC_PORT, IRC_PORT_B, installation, account, device, compose, hasMsg,
  encryptedPair, join, rawClient, said, reactionRow, reactionButton, chipShown, watchToasts, toasts, diag, ensureConnected, noPageErrors} from './lib.mjs';

main('flood', async () => {
  const A = await installation('a'), B = await installation('b');
  const alice = await account(A, 'fa' + stamp, true, IRC_PORT);
  const bob = await account(B, 'fb' + stamp, true, IRC_PORT_B);
  const plain = await rawClient('fp' + stamp, {port: IRC_PORT_B});
  await device(alice, 'alice');
  await device(bob, 'bob');
  await encryptedPair(alice, bob);
  const chan = '#fl' + stamp;
  await join(alice, chan);
  alice.obs.send({type: 'send', conn_id: alice.id, raw: `MODE ${chan} +F off`});   // UnrealIRCd channel flood profile
  await join(bob, chan);
  plain.send('JOIN ' + chan);
  await waitFor(() => plain.lines.some(l => l.includes(' 366 ') && l.includes(chan)), 'ordinary client joined');
  const marks = [alice, bob].map(a => a.obs.events.length);
  const inOrder = (texts, got) => { let i = -1; return texts.every(t => { const j = got.indexOf(t, i + 1); if (j < 0) return false; i = j; return true; }); };

  // (1) channel burst
  const lines = Array.from({length: 15}, (_, i) => `burst line ${i} ${stamp}`);
  const t0 = Date.now();
  for (const t of lines) await compose(alice.page, alice.id, chan, t);
  const okPlain = await settles(() => lines.every(t => said(plain, alice.nick, chan).includes(t)), 120000);
  note(`15 channel lines reached the ordinary client in ${Date.now() - t0} ms`);
  if (!check('channel burst: the ordinary client got all 15 lines', okPlain)) { note('got ' + said(plain, alice.nick, chan).length); await diag(alice, chan); }
  check('  … once each and in order', inOrder(lines, said(plain, alice.nick, chan)) && lines.every(t => said(plain, alice.nick, chan).filter(x => x === t).length === 1));
  check('  … bob shows all 15', await settles(() => bob.page.evaluate(`${q(lines)}.every(t=>getBuf(${q(bob.id)},${q(chan)}).filter(m=>m.text===t).length===1)`), 60000));

  // (2) encrypted DM burst
  const dms = Array.from({length: 15}, (_, i) => `secret burst ${i} ${stamp}`);
  for (const t of dms) await compose(alice.page, alice.id, bob.nick, t);
  const okDm = await settles(() => bob.page.evaluate(`${q(dms)}.every(t=>getBuf(${q(bob.id)},${q(alice.nick)}).some(m=>m.text===t&&m.encrypted))`), 180000);
  if (!check('encrypted burst: bob decrypts all 15', okDm)) { await diag(alice, bob.nick); await diag(bob, alice.nick);
    check('  … alice stayed connected', !(await ensureConnected(alice))); if (await ensureConnected(alice)) {} await join(alice, chan).catch(() => {}); }
  check('  … in order, once each', await bob.page.evaluate(`(()=>{const b=getBuf(${q(bob.id)},${q(alice.nick)}).map(m=>m.text);let i=-1;
    return ${q(dms)}.every(t=>{const j=b.indexOf(t,i+1);if(j<0||b.filter(x=>x===t).length!==1)return false;i=j;return true;});})()`));

  // (3) many plain reactions quickly
  const targets = Array.from({length: 12}, (_, i) => `react to me ${i} ${stamp}`);
  for (const t of targets) await compose(bob.page, bob.id, chan, t);
  await waitFor(() => alice.page.evaluate(`${q(targets)}.every(t=>getBuf(${q(alice.id)},${q(chan)}).some(m=>m.text===t))`), 'alice has bob\'s 12 lines', 180000);
  await alice.page.evaluate(`_sidebarActivate(${q(alice.id)},${q(chan)})`);
  await watchToasts(alice.page);
  const plainAt = plain.lines.length;
  let clicked = 0;
  for (const t of targets) {
    await waitFor(() => alice.page.evaluate(`(()=>{const r=${reactionRow(t)};return !!r&&!!messageReactionFor(r);})()`), 'can react', 20000).catch(() => {});
    if (await alice.page.evaluate(reactionButton(t, '👍'))) clicked++;
  }
  note(`alice clicked 👍 on ${clicked}/12 messages`);
  // What bob's page SHOWS (chipShown). Plain messages carry no reactionRef: the chip is found
  // through messageReactionFor (msgid anchor, or the text reference on servers without msgid).
  const chip = (acct, target, text, emoji) => chipShown(acct, target, text, emoji);
  const chipCount = async () => { let n = 0; for (const t of targets) if (await chip(bob, chan, t, '👍')) n++; return n; };
  const allChips = await settles(async () => (await chipCount()) === targets.length, 150000);
  // Told to slow down: CryptIRC's own reaction budget answers with a toast (never a chat line).
  const told = (await toasts(alice.page)).filter(t => /too many reactions|try again in a minute/i.test(t));
  const slowDown = told.length > 0;
  const reactLines = plain.lines.slice(plainAt).filter(l => l.includes(` PRIVMSG ${chan} :\u0001ACTION `) && l.toLowerCase().startsWith(`:${alice.nick.toLowerCase()}!`));
  if (!allChips) { note(`bob shows ${await chipCount()}/12 chips; alice's toasts ${q(told)}`); await diag(bob, chan); }
  check('  … alice shows her own 12 chips', await settles(async () => { for (const t of targets) if (!await chipShown(alice, chan, t, '👍', {own: true})) return false; return true; }, 30000));
  note(`reactions: bob shows all chips=${allChips}, ordinary client got ${reactLines.length} reaction lines, alice told to slow down=${slowDown}`);
  // Told to slow down only excuses the reactions that were refused (never sent as a line).
  check('12 quick reactions: every one reaches bob as a chip (or alice is told to slow down)', allChips || (slowDown && (await chipCount()) >= reactLines.length));
  check('  … the ordinary client got one readable line per reaction', reactLines.length === clicked || (slowDown && reactLines.length <= clicked));

  // (4) sealed reactions in the encrypted private chat
  const sealedOn = dms.slice(0, 6);
  for (const t of sealedOn) {
    await alice.page.evaluate(`_sidebarActivate(${q(alice.id)},${q(bob.nick)})`);
    await waitFor(() => alice.page.evaluate(`(()=>{const r=${reactionRow(t)};return !!r&&!!messageReactionFor(r);})()`), 'can react in DM', 20000).catch(() => {});
    await alice.page.evaluate(reactionButton(t, '❤️'));
    await pause(400);
  }
  const sealedChip = (t) => chipShown(bob, alice.nick, t, '❤️');
  check('6 quick encrypted reactions: every chip arrives at bob', await settles(async () => { for (const t of sealedOn) if (!await sealedChip(t)) return false; return true; }, 150000));

  // (5)
  const trouble = [alice, bob].flatMap((a, i) => a.obs.events.slice(marks[i]).filter(e => e.type === 'disconnected' ||
    /excess flood|max sendq|flooding|too fast/i.test(String(e.text || e.reason || ''))).map(e => `${a.nick}: ${e.type} ${String(e.text || e.reason || '').slice(0, 100)}`));
  check('nobody was disconnected or warned for flooding' + (trouble.length ? ' ' + q(trouble.slice(0, 4)) : ''), !trouble.length &&
    await alice.page.evaluate(`!!networks.find(n=>n.config.id===${q(alice.id)})?.connected`) && await bob.page.evaluate(`!!networks.find(n=>n.config.id===${q(bob.id)})?.connected`));
  check('the ordinary client was not disconnected', !plain.lines.some(l => /^ERROR/.test(l)));
  noPageErrors();
});
