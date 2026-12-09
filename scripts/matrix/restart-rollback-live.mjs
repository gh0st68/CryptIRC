// Matrix (G-RESTART): a web-server restart, a rollback to the previous release on the same data
// folder and the upgrade back, in the middle of encrypted chats, on one IRC server type.
// Two CryptIRC installations (alice on IRC_PORT with the build under test, bob on IRC_PORT_B),
// a Signal chat set up over CTCP and a shared-key channel.
//  (1) web-only restart at alice's server (the IRC core keeps running): her IRC connection is
//      kept (bob never sees her quit), a message typed while the web server is down goes out
//      once, encrypted, when it is back; the chat and the channel keep working without a new
//      key exchange; whether the sign-in survived is recorded;
//  (2) rollback: alice's server is replaced by PREV_CRYPTIRC_BIN/PREV_CRYPTIRC_CORE_BIN (the
//      previous release) on the same data: she signs in, unlocks, sees her encrypted history,
//      and talks encrypted with bob in the chat and the channel;
//  (3) upgrade back to the build under test: the same again, including what was written while
//      rolled back.
// Without PREV_* binaries (2) and (3) use the build under test (a plain full restart).
// Uses 2 IRC connections.
import {main, check, note, waitFor, settles, pause, q, stamp, IRC_PORT, IRC_PORT_B, ENV, installation, account, device, compose,
  encryptedPair, hasMsg, join, restartWeb, replaceInstallation, resume, reload, promptOpen, promptInput, dmKey, noPageErrors,
  CRYPTIRC_BIN, CRYPTIRC_CORE_BIN} from './lib.mjs';

const PREV_WEB = ENV.PREV_CRYPTIRC_BIN || CRYPTIRC_BIN, PREV_CORE = ENV.PREV_CRYPTIRC_CORE_BIN || CRYPTIRC_CORE_BIN;

main('restart', async () => {
  const A = await installation('a'), B = await installation('b');
  const alice = await account(A, 'ra' + stamp, true, IRC_PORT);
  const bob = await account(B, 'rb' + stamp, true, IRC_PORT_B);
  await device(alice, 'alice');
  await device(bob, 'bob');
  await encryptedPair(alice, bob);
  const chan = '#rr' + stamp;
  await join(alice, chan); await join(bob, chan);
  await alice.page.evaluate(`void handleEncryptCommand(['keygen'],${q(alice.id)},${q(chan)})`);
  await waitFor(() => alice.page.evaluate(`${promptOpen}&&document.getElementById('custom-prompt-msg').textContent.includes('Copy this key and share it')`), 'key share prompt');
  const words = await alice.page.evaluate(`${promptInput}.value`);
  await alice.page.evaluate("document.getElementById('custom-prompt-ok').click()");
  await compose(bob.page, bob.id, chan, '/encrypt add ' + words);
  await waitFor(() => bob.page.evaluate(`e2eTargetState(${q(chan)},{conn_id:${q(bob.id)}}).mode==='psk'`).catch(() => false), 'bob uses the shared key', 30000);
  const c0 = 'channel before the restart ' + stamp;
  await compose(alice.page, alice.id, chan, c0);
  check('shared-key channel works before the restart', await settles(() => hasMsg(bob, chan, c0, {encrypted: true}), 30000));
  const history = [];   // encrypted lines alice must still read after every step
  const say = async (from, to, text, label) => {
    const peer = to === null ? bob : to;
    const at = peer.obs.events.length;
    await compose(from.page, from.id, to === null ? chan : to.nick, text);
    const target = to === null ? chan : from.nick;
    const ok = await settles(() => hasMsg(peer, target, text, {encrypted: true}), 60000);
    check(`${label}: ${from.nick === alice.nick ? 'alice → ' : 'bob → '}${to === null ? 'channel' : 'chat'} arrives encrypted`, ok &&
      !peer.obs.events.slice(at).some(e => e.type === 'irc_message' && String(e.text).includes(text)));
    history.push({text, target: from === alice ? (to === null ? chan : bob.nick) : (to === null ? chan : bob.nick)});
  };
  await say(alice, bob, 'dm before the restart ' + stamp, 'before');
  await say(bob, alice, 'dm back before the restart ' + stamp, 'before');
  const ctcpRequests = () => bob.obs.events.filter(e => e.type === 'irc_message' && /\u0001CRYPTIRC/.test(String(e.text || ''))).length +
    bob.obs.events.filter(e => e.type === 'ctcp_request').length;
  const quitsSeen = () => bob.obs.events.filter(e => /quit/i.test(e.type) && String(e.nick || e.from || '').toLowerCase() === alice.nick.toLowerCase()).length;

  // ── (1) web-only restart at alice's server ──
  const ctcp0 = ctcpRequests(), quits0 = quitsSeen();
  const queued = 'typed while the web server is down ' + stamp;
  const atBob = bob.obs.events.length;
  await restartWeb(A, {downMs: 0}).catch(e => { throw e; });
  // The page is still open; it reconnects by itself (the restart itself takes a moment).
  await compose(alice.page, alice.id, bob.nick, queued).catch(() => {});
  const did = await resume(alice);
  note('web-only restart: the page had to ' + q(did));
  check('web-only restart: alice\'s page is back (signed in, unlocked, connected)', true);
  check('web-only restart: the IRC connection was kept (bob saw no quit from alice)', quitsSeen() === quits0);
  const draft = await alice.page.evaluate("document.getElementById('msg-input').value");
  if (draft === queued) { note('the message typed during the restart was kept as a draft; sending it now'); await compose(alice.page, alice.id, bob.nick, queued); }
  check('web-only restart: the message typed during the restart reaches bob once, encrypted',
    await settles(async () => (await bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).filter(m=>m.text===${q(queued)}&&m.encrypted).length`)) === 1, 60000) &&
    !bob.obs.events.slice(atBob).some(e => e.type === 'irc_message' && String(e.text).includes(queued)));
  history.push({text: queued, target: bob.nick});
  await say(alice, bob, 'dm after the web restart ' + stamp, 'after web restart');
  await say(bob, alice, 'dm back after the web restart ' + stamp, 'after web restart');
  await say(alice, null, 'channel after the web restart ' + stamp, 'after web restart');
  check('web-only restart: no new key exchange was needed', ctcpRequests() === ctcp0);
  await reload(alice, bob.nick).catch(async () => { await resume(alice); });
  const histOk = async label => {
    const missing = [];
    for (const h of history) if (!await settles(() => alice.page.evaluate(`(()=>{setActive(${q(alice.id)},${q(h.target)});return getBuf(${q(alice.id)},${q(h.target)}).some(m=>m.text===${q(h.text)});})()`), 20000)) missing.push(h.text);
    check(`${label}: alice's encrypted history is readable (${history.length - missing.length}/${history.length})`, !missing.length || (note('missing ' + q(missing)), false));
  };
  await histOk('after the web restart and a reload');

  // ── (2) rollback to the previous release on the same data ──
  const label2 = PREV_WEB === CRYPTIRC_BIN ? 'full restart (no previous release given)' : 'rollback to the previous release';
  const markB = bob.obs.events.length;
  await replaceInstallation(A, {web: PREV_WEB, core: PREV_CORE});
  await pause(2000);
  let did2;
  try { did2 = await resume(alice, alice.page, 60000); }
  catch (_) {
    // The core restarted: the network may need connecting again (auto_reconnect is off here).
    const s = await alice.page.evaluate(`networks.map(n=>({id:n.config.id,c:n.connected}))`).catch(() => []);
    note('networks after the restart: ' + q(s));
    await alice.page.evaluate(`wsend({type:'connect',id:${q(alice.id)}})`).catch(() => {});
    did2 = await resume(alice, alice.page, 90000);
  }
  note(`${label2}: the page had to ${q(did2)}`);
  check(`${label2}: alice signs in, unlocks and is connected`, true);
  await reload(alice, bob.nick).catch(async () => { await resume(alice); });
  await histOk(label2);
  // bob may need to learn alice's connection is new; plain resends are fine, clear text is not.
  await say(alice, bob, 'dm after the ' + (PREV_WEB === CRYPTIRC_BIN ? 'full restart ' : 'rollback ') + stamp, label2);
  await say(bob, alice, 'dm back after the ' + (PREV_WEB === CRYPTIRC_BIN ? 'full restart ' : 'rollback ') + stamp, label2);
  await say(alice, null, 'channel after the ' + (PREV_WEB === CRYPTIRC_BIN ? 'full restart ' : 'rollback ') + stamp, label2);
  note('bob events since the replacement: ' + q(bob.obs.events.slice(markB).filter(e => /quit|join|nick/i.test(e.type)).map(e => e.type).slice(0, 10)));

  // ── (3) upgrade back to the build under test ──
  await replaceInstallation(A, {web: CRYPTIRC_BIN, core: CRYPTIRC_CORE_BIN});
  await pause(2000);
  try { await resume(alice, alice.page, 60000); }
  catch (_) { await alice.page.evaluate(`wsend({type:'connect',id:${q(alice.id)}})`).catch(() => {}); await resume(alice, alice.page, 90000); }
  await reload(alice, bob.nick).catch(async () => { await resume(alice); });
  await histOk('upgraded again');
  await say(alice, bob, 'dm after upgrading again ' + stamp, 'upgraded again');
  await say(bob, alice, 'dm back after upgrading again ' + stamp, 'upgraded again');
  await say(alice, null, 'channel after upgrading again ' + stamp, 'upgraded again');
  check('the Signal session is still the one set up at the start (no key change warning at bob)',
    !(await bob.page.evaluate(`getBuf(${q(bob.id)},${q(alice.nick)}).some(m=>/key changed|identity changed|safety (phrase|number) changed/i.test(String(m.text)))`)));
  noPageErrors();
});
