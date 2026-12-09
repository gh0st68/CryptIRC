// Matrix (G-PUSH): push notifications decided by the server while the user is away, with REAL
// CryptIRC senders (no hand-made wires, so it works whatever the wire format), on one IRC
// server type. alice (installation A, IRC_PORT) has push on (no device subscribed: each push
// the server decides to send is logged at debug level as "Push for <user>: no subscriptions")
// and PM protection on with bob allowed; bob (installation B, IRC_PORT_B) has an encrypted chat
// with alice; eve and mal are ordinary IRC clients (strangers).
//  (1) one long encrypted message (several IRC lines) → exactly one push;
//  (2) a sealed (encrypted) reaction → no push;
//  (3) a burst of short encrypted messages → one push (coalesced); after the window, one more;
//  (4) PM protection: a stranger's first message → one push, the next ones → none;
//  (5) a message while alice is at the keyboard → no push.
// Uses 4 IRC connections. The counts rely on the server's debug log line above.
import {main, check, note, waitFor, settles, pause, q, stamp, IRC_PORT, IRC_PORT_B, installation, account, device, compose, hasMsg,
  encryptedPair, rawClient, closeChromium, reactionRow, reactionButton, request} from './lib.mjs';

main('push', async () => {
  const A = await installation('a', {env: {RUST_LOG: 'warn,cryptirc::notifications=debug'}});
  const B = await installation('b');
  const alice = await account(A, 'ua' + stamp, true, IRC_PORT);
  const bob = await account(B, 'ub' + stamp, true, IRC_PORT_B);
  // decided: pushes sent. handled: message lines that reached the push decision while alice is
  // away (pushed, coalesced or suppressed; one per message, so a long f1 message counts once,
  // and setup / sealed-reaction / later-piece skips do not count).
  let decided = 0, handled = 0;
  const hook = l => {
    if (/Push for \S+: no subscriptions/.test(l)) decided++;
    if (/Push for \S+: no subscriptions|Push for \S+ coalesced|Push suppressed for /.test(l)) handled++;
  };
  A.web.hooks.push(hook);
  await device(alice, 'alice');
  await device(bob, 'bob');
  await encryptedPair(alice, bob);
  const put = await fetch(A.base + '/push/settings', {method: 'PUT', headers: {'Content-Type': 'application/json', Authorization: 'Bearer ' + alice.token},
    body: JSON.stringify({enabled: true, trigger: 'mentions_and_dms', pm_protect: {enabled: true, cooldown_hours: 24, deliver_first: true, allow: [bob.nick.toLowerCase()]}})});
  check('push settings saved (push on, PM protection on, bob allowed)', put.status === 200);
  const eve = await rawClient('ue' + stamp), mal = await rawClient('uf' + stamp);
  // R4: the browser hands a long message's f1 fragments to its server at once, and the server
  // paces every chat line to the IRC server's flood limits (e2e_bridge::Pacer): on UnrealIRCd
  // (1 + bytes / 90 s a line) and Bahamut a 2248-char encrypted message takes about 30 s to reach
  // alice's server, and short lines behind it a few seconds each — long after bob's page has
  // emptied its own queue. So a step first waits until alice's server has decided on each of
  // the step's `lines` message lines (none for a step that pushes nothing countable), then
  // `settle` more for any extra push; a late push never falls into the next step's window.
  const step = async (name, expected, fn, {lines = expected, settle = 4000} = {}) => {
    const before = decided, seen = handled, t0 = Date.now();
    await fn();
    if (lines) {
      const ok = await settles(() => handled - seen >= lines, 150000);
      note(`${name}: ${handled - seen} line(s) reached alice's push decision after ${((Date.now() - t0) / 1000).toFixed(1)} s${ok ? '' : ' (timed out)'}`);
    }
    await pause(settle);
    const got = decided - before;
    check(`${name}: ${got} push(es), expected ${expected}`, got === expected);
  };
  // (5) while alice is at the keyboard
  await step('a stranger writes while alice is at the keyboard', 0, async () => {
    eve.send(`PRIVMSG ${alice.nick} :hi alice, are you there? ${stamp}`);
    await waitFor(() => hasMsg(alice, eve.nick, `hi alice, are you there? ${stamp}`), 'alice sees eve', 20000).catch(() => {});
  });
  const reactTo = 'pair hello ' + stamp + ' ' + alice.nick;   // alice's first message to bob (encryptedPair)
  // alice leaves: her browser and her observer socket close.
  await closeChromium(alice.page);
  try { alice.obs.socket.close(); } catch (_) {}
  await pause(3000);
  // (1) one long encrypted message
  const long = 'L' + stamp + ' ' + 'please read this whole long encrypted message carefully '.repeat(40);
  await step(`one long encrypted message (${long.length} chars)`, 1, async () => {
    await compose(bob.page, bob.id, alice.nick, long);
    // bob's page has handed everything to its server (its own queue is empty); see `step`
    await settles(() => bob.page.evaluate('!_rateQueue.length'), 120000);
  }, {lines: 1, settle: 6000});
  await pause(11000);
  // (2) a sealed reaction
  await step('an encrypted reaction from bob', 0, async () => {
    await bob.page.evaluate(`_sidebarActivate(${q(bob.id)},${q(alice.nick)})`);
    await waitFor(() => bob.page.evaluate(`(()=>{const r=${reactionRow(reactTo)};return !!r&&!!messageReactionFor(r);})()`), 'bob can react', 30000);
    check('bob reacted', await bob.page.evaluate(reactionButton(reactTo, '👍')));
  });
  // (3) burst, then one more after the window
  await step('three short encrypted messages in a burst', 1, async () => {
    for (let i = 0; i < 3; i++) { await compose(bob.page, bob.id, alice.nick, `burst ${i} ${stamp}`); await pause(500); }
    await settles(() => bob.page.evaluate('!_rateQueue.length'), 60000);
  }, {lines: 3, settle: 6000});
  await pause(11000);
  await step('one more encrypted message after the window', 1, async () => {
    await compose(bob.page, bob.id, alice.nick, 'one more ' + stamp);
    await settles(() => bob.page.evaluate('!_rateQueue.length'), 60000);
  }, {lines: 1});
  // (4) PM protection
  await step('a new stranger\'s first message while alice is away', 1, async () => { mal.send(`PRIVMSG ${alice.nick} :first message from mal ${stamp}`); });
  await pause(6000);
  await step('the same stranger again (blocked)', 0, async () => { mal.send(`PRIVMSG ${alice.nick} :second message from mal ${stamp}`); }, {lines: 1});
  await step('the stranger alice already talked to, while she is away (blocked)', 0, async () => { eve.send(`PRIVMSG ${alice.nick} :hello?? ${stamp}`); }, {lines: 1});
  const errors = A.web.logs.split('\n').filter(l => /ERROR|panicked/.test(l));
  check('no errors in the web server log', !errors.length || (note(q(errors.slice(0, 3))), false));
});
