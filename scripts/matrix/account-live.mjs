// Matrix (G-ACCOUNT): sign-up to first encrypted chat on ONE CryptIRC server, on one IRC server
// type: the first-run encryption question (both answers), recovery set-up, same-server private
// chats (automatically encrypted when both have it on; ordinary when one has it off, with no
// dialog for the one who said no), a second browser with the recovery code, and a re-key
// (/encrypt reset-identity).
// Accounts (one installation, all on IRC_PORT): q1 answers "Turn on", q2 answers "Keep it off",
// s has encryption on (set over the API). Uses 3 IRC connections.
import {main, check, note, waitFor, settles, pause, q, stamp, IRC_PORT, password, installation, account, chromium, device, login,
  setUpRecovery, compose, hasMsg, buf, dmKey, reload, noPageErrors, accounts, diag} from './lib.mjs';

main('account', async () => {
  const S = await installation('s');
  const q1 = await account(S, 'qa' + stamp, null);
  const q2 = await account(S, 'qb' + stamp, null);
  const s = await account(S, 'qs' + stamp, true);
  const question = page => page.evaluate("!!document.querySelector('#e2e-dm-question [data-choice]')");
  // First run: the question appears by itself after sign-in.
  const firstRun = async (acct, profile) => {
    const page = await chromium(profile, S.base);
    await login(page, acct.nick, password, waitFor, {encryption: null});
    await waitFor(() => page.evaluate('!!window.E2E && E2E._vaultUp && E2E._krReceived && networks.some(n=>n.connected)').catch(() => false), acct.nick + ' ready', 60000);
    acct.page = page;
    return settles(() => question(page), 20000);
  };
  check('first run: q1 is asked "Encrypt your private messages?"', await firstRun(q1, 'q1'));
  await q1.page.evaluate(`document.querySelector('#e2e-dm-question [data-choice="on"]').click()`);
  check('"Turn on encryption": the setting is on', await settles(() => q1.page.evaluate('E2E.dmPolicy?.enabled===true&&E2E.dmPolicy.asked'), 20000));
  // Turning on leads to the recovery code set-up (or the user starts it).
  if (!await settles(() => q1.page.evaluate("document.getElementById('custom-prompt-overlay').classList.contains('open')"), 8000))
    await q1.page.evaluate('void e2ePromptDeviceUnlock()');
  q1.code = await setUpRecovery(q1.page, waitFor, check);
  q1.remember = true;
  check('first run: q2 is asked too', await firstRun(q2, 'q2'));
  await q2.page.evaluate(`document.querySelector('#e2e-dm-question [data-choice="off"]').click()`);
  check('"Keep it off": the setting is off and not asked again', await settles(() => q2.page.evaluate('E2E.dmPolicy?.enabled===false&&E2E.dmPolicy.asked'), 20000));
  { const old = await q2.page.evaluate('performance.timeOrigin'); await q2.page.send('Page.reload');
    await waitFor(() => q2.page.evaluate(`performance.timeOrigin!==${old}&&!!window._appShown&&!!window.E2E&&E2E._krReceived&&!!E2E.dmPolicy`).catch(() => false), 'q2 reopened', 60000); }
  await pause(3000);
  check('  … after a reload q2 is not asked again', !(await question(q2.page)));
  await device(s, 's');
  check('an account with the setting answered over the API is not asked', !(await question(s.page)));

  // Same server, both on: encrypted automatically, no /encrypt on, post-quantum.
  const a1 = 'same server hello ' + stamp, a2 = 'same server reply ' + stamp;
  const atS = s.obs.events.length;
  await compose(q1.page, q1.id, s.nick, a1);
  check('same server, both on: the first message is encrypted automatically', await settles(() => hasMsg(s, q1.nick, a1, {encrypted: true}), 90000));
  check('  … post-quantum session', await settles(() => q1.page.evaluate(`E2E.dmSessions[${dmKey(q1, s.nick)}]?.pqxdh===1`), 20000));
  await compose(s.page, s.id, q1.nick, a2);
  check('  … the reply is encrypted', await settles(() => hasMsg(q1, s.nick, a2, {encrypted: true}), 60000));
  check('  … nothing in clear', !s.obs.events.slice(atS).some(e => e.type === 'irc_message' && [a1, a2].some(t => String(e.text).includes(t))) &&
    !q1.obs.events.some(e => e.type === 'irc_message' && String(e.text).includes(a2)));

  // Same server, one off: ordinary messages both ways; q2 never sees a dialog or encryption line.
  const b1 = 'to the user who said no ' + stamp, b2 = 'from the user who said no ' + stamp;
  await compose(s.page, s.id, q2.nick, b1);
  check('same server, recipient off: the message arrives as an ordinary message', await settles(() => hasMsg(q2, s.nick, b1, {encrypted: false}), 60000));
  await compose(q2.page, q2.id, s.nick, b2);
  check('  … and the reply', await settles(() => hasMsg(s, q2.nick, b2, {encrypted: false}), 60000));
  await pause(3000);
  const q2lines = (await buf(q2, s.nick)).map(m => m.text);
  check('  … q2 (off) sees no dialog, banner or encryption line', !q2lines.some(t => /🔐|encrypt/i.test(t)) &&
    !(await q2.page.evaluate("!!document.querySelector('#e2e-id-dialog,#e2e-dm-question,.modal-overlay.open')")) || (note('q2 sees ' + q(q2lines)), false));
  note('view s (on) in the chat with q2: ' + q((await buf(s, q2.nick)).map(m => m.text.slice(0, 100))));

  // A second browser of q1 opens with the recovery code and reads the history.
  const second = await device(q1, 'q1-second', {code: q1.code});
  q1.page2 = second;
  await second.evaluate(`setActive(${q(q1.id)},${q(s.nick)})`);   // open the chat, as a user does
  check('second browser: the encrypted history is readable', await settles(() => hasMsg(q1, s.nick, a2, {encrypted: true, page: second}), 45000) ||
    await settles(() => second.evaluate(`getBuf(${q(q1.id)},${q(s.nick)}).some(m=>m.text===${q(a2)})`), 5000));
  const c1 = 'from the second browser ' + stamp;
  await compose(second, q1.id, s.nick, c1);
  check('second browser: sends encrypted', await settles(() => hasMsg(s, q1.nick, c1, {encrypted: true}), 60000));

  // Re-key: s creates a new identity. q1 must never fall back to clear text.
  await s.page.evaluate('window.confirm=()=>true');
  await compose(s.page, s.id, 'status', '/encrypt reset-identity');
  await settles(() => s.page.evaluate(`Object.values(buffers).flat().some(m=>/identity/i.test(String(m.text))&&/new|created|reset/i.test(String(m.text)))`), 30000);
  await pause(3000);
  const atS2 = s.obs.events.length;
  const k1 = 'after the re-key from q1 ' + stamp;
  await compose(q1.page, q1.id, s.nick, k1);
  await pause(8000);
  const k1row = await s.page.evaluate(`getBuf(${q(s.id)},${q(q1.nick)}).find(m=>m.text===${q(k1)})`);
  note(`view re-key: q1 → s after s reset: s row ${q(k1row && {enc: k1row.encrypted})}, q1 lines ${q((await buf(q1, s.nick)).slice(-3).map(m => m.text.slice(0, 140)))}`);
  // What a user does next, as the lines tell them: accept the new key ("/encrypt accept s"
  // after verifying) and restart the chat ("/encrypt restart s"), then write again. Up to 3 rounds.
  const told = await settles(() => q1.page.evaluate(`getBuf(${q(q1.id)},${q(s.nick)}).some(m=>/encrypt restart|key changed|identity/i.test(String(m.text)))`), 30000);
  note('re-key: q1 was told to restart / about the new identity: ' + told);
  const warned = () => q1.page.evaluate(`getBuf(${q(q1.id)},${q(s.nick)}).filter(m=>/identity key changed|DIFFERENT identity key|KEY CHANGED/i.test(String(m.text))).length`);
  let accepted = 0, k2 = null, okBoth = false;
  for (let round = 1; round <= 3 && !okBoth; round++) {
    const w = await warned();
    if (w > accepted) {
      accepted = w;
      await compose(q1.page, q1.id, s.nick, '/encrypt accept ' + s.nick);
      if (await settles(() => q1.page.evaluate("!!document.querySelector('#e2e-id-accept:not(:disabled)')"), 5000))
        await q1.page.evaluate("document.getElementById('e2e-id-accept').click()");
      await pause(2000);
    }
    await compose(q1.page, q1.id, s.nick, '/encrypt restart ' + s.nick);
    await settles(() => q1.page.evaluate(`!!E2E.dmSessions[_e2eDmKey(${q(s.nick)},${q(q1.id)})]&&!E2E._pendingOn?.[_e2eDmKey(${q(s.nick)},${q(q1.id)})]`), 60000);
    const a = `after the re-key from q1 round ${round} ${stamp}`, b = `after the re-key from s round ${round} ${stamp}`;
    if (await q1.page.evaluate(`document.getElementById('msg-input').value!==''`)) await q1.page.evaluate("document.getElementById('msg-input').value=''");
    await compose(q1.page, q1.id, s.nick, a);
    await compose(s.page, s.id, q1.nick, b);
    okBoth = await settles(async () => (await hasMsg(s, q1.nick, a, {encrypted: true})) && (await hasMsg(q1, s.nick, b, {encrypted: true})), 60000);
    note(`re-key round ${round}: both ways encrypted=${okBoth}; q1 lines ${q((await buf(q1, s.nick)).slice(-3).map(m => m.text.slice(0, 110)))}`);
    k2 = b;
  }
  check('re-key: after the user accepts the new key and restarts, the chat is encrypted both ways again', okBoth);
  if (!okBoth) await diag(q1, s.nick);
  check('re-key: nothing went in clear at any point', !s.obs.events.slice(atS2).some(e => e.type === 'irc_message' && String(e.text).includes(k1)) &&
    !q1.obs.events.some(e => e.type === 'irc_message' && /after the re-key from s/.test(String(e.text))));
  noPageErrors();
});
