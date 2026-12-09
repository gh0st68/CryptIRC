// Matrix (G-MULTI): two browsers on the same account (desktop + phone) in an encrypted chat, on
// one IRC server type. alice (installation A, IRC_PORT) has both; bob (installation B,
// IRC_PORT_B) is the contact; the Signal chat is set up over CTCP.
//  (1) the phone (opened with the recovery code) reads the encrypted history and new messages;
//      what one browser sends shows on the other;
//  (2) reactions sync (encrypted private chat and plain channel): a reaction made on the desktop
//      shows on the desktop, the phone and at bob; taking it back on the phone removes it everywhere;
//  (3) device lock on the phone: its encrypted text is gone from the page at once and new
//      messages are not shown while locked; the desktop keeps working; unlocking brings them back;
//  (4) revoking a remembered browser: the phone remembers encryption, the desktop runs
//      "/encrypt forget-device all"; the open phone locks encryption at once and after a reload
//      does not open by itself; with the recovery code it works again.
// Uses 2 IRC connections.
import {main, check, note, waitFor, settles, pause, q, stamp, IRC_PORT, IRC_PORT_B, installation, account, device, compose, hasMsg,
  encryptedPair, reactionRow, reactionButton, chipShown, rememberDevice, resume, promptOpen, promptInput, noPageErrors, join, diag} from './lib.mjs';

main('multidevice', async () => {
  const A = await installation('a'), B = await installation('b');
  const alice = await account(A, 'ma' + stamp, true, IRC_PORT);
  const bob = await account(B, 'mb' + stamp, true, IRC_PORT_B);
  const desktop = await device(alice, 'desktop');
  await device(bob, 'bob');
  await encryptedPair(alice, bob);
  const early = 'before the phone opened ' + stamp;
  await compose(bob.page, bob.id, alice.nick, early);
  await waitFor(() => hasMsg(alice, bob.nick, early, {encrypted: true}), 'desktop reads bob', 60000);
  const phone = await device(alice, 'phone', {code: alice.code, mobile: true});
  alice.page2 = phone;
  // As a user would: open the chat with bob on that browser, then look.
  const on = async (page, text, enc = true) => {
    await page.evaluate(`(()=>{try{if(!(typeof activeTarget!=='undefined'&&activeTarget===${q(bob.nick)}))setActive(${q(alice.id)},${q(bob.nick)});}catch(_){}return 1;})()`);
    return hasMsg(alice, bob.nick, text, {encrypted: enc, page});
  };

  // (1)
  check('phone: the encrypted history from before it opened is readable', await settles(() => on(phone, early), 45000));
  const live = 'live to both browsers ' + stamp;
  await compose(bob.page, bob.id, alice.nick, live);
  check('a new message from bob shows decrypted on desktop and phone', await settles(() => on(desktop, live), 60000) && await settles(() => on(phone, live), 60000));
  const fromPhone = 'sent from the phone ' + stamp;
  await compose(phone, alice.id, bob.nick, fromPhone);
  check('phone → bob: encrypted', await settles(() => hasMsg(bob, alice.nick, fromPhone, {encrypted: true}), 60000));
  check('  … and the desktop shows it too', await settles(() => desktop.evaluate(`getBuf(${q(alice.id)},${q(bob.nick)}).some(m=>m.text===${q(fromPhone)})`), 45000));

  // (2) reactions. A chip counts when the page SHOWS it (chipShown: messageReactionFor, what the
  // row renders); own = it is alice's own (pressed) reaction, so a tap on it takes it back.
  const react = async (page, acct, peer, text, emoji) => {
    await page.evaluate(`_sidebarActivate(${q(acct.id)},${q(peer)})`);
    await waitFor(() => page.evaluate(`(()=>{const r=${reactionRow(text)};return !!r&&!!messageReactionFor(r);})()`), 'can react', 30000);
    return page.evaluate(reactionButton(text, emoji));
  };
  // Gone and STAYS gone (a tap that added instead of taking back shows the chip a moment later).
  const staysGone = async fn => await settles(fn, 45000) && (await pause(5000), await fn().catch(() => false));
  const reactFrames = page => page.frames.filter(f => /"type":"react"/.test(f)).map(f => f.slice(0, 200));
  const dmFrames = desktop.frames.length;
  check('encrypted chat: desktop reacts ❤️ to bob\'s message', await react(desktop, alice, bob.nick, live, '❤️'));
  check('  … the desktop shows its own reaction', await settles(() => chipShown(alice, bob.nick, live, '❤️', {page: desktop, own: true}), 45000));
  if (!check('  … the phone shows alice\'s own reaction', await settles(() => chipShown(alice, bob.nick, live, '❤️', {page: phone, own: true}), 45000)))
    note('desktop react frames ' + q(reactFrames({frames: desktop.frames.slice(dmFrames)})));
  check('  … bob shows it', await settles(() => chipShown(bob, alice.nick, live, '❤️'), 45000));
  await pause(2500);   // reactions have their own rate budget
  check('phone takes the ❤️ back', await react(phone, alice, bob.nick, live, '❤️'));
  check('  … gone on the phone', await staysGone(() => chipShown(alice, bob.nick, live, '❤️', {page: phone, gone: true})));
  check('  … gone on the desktop', await staysGone(() => chipShown(alice, bob.nick, live, '❤️', {page: desktop, gone: true})));
  check('  … gone at bob', await staysGone(() => chipShown(bob, alice.nick, live, '❤️', {gone: true})));

  // The same in a plain channel (readable reaction lines, the server's reaction log).
  const chan = '#md' + stamp;
  await join(alice, chan);
  await phone.evaluate(`_sidebarActivate(${q(alice.id)},${q(chan)})`).catch(() => {});
  await join(bob, chan);
  const inChan = 'react to this in the channel ' + stamp;
  await compose(bob.page, bob.id, chan, inChan);
  await waitFor(() => desktop.evaluate(`getBuf(${q(alice.id)},${q(chan)}).some(m=>m.text===${q(inChan)})`), 'desktop sees the channel line', 60000);
  await waitFor(() => phone.evaluate(`getBuf(${q(alice.id)},${q(chan)}).some(m=>m.text===${q(inChan)})`), 'phone sees the channel line', 60000);
  await pause(2500);
  const chanFrames = desktop.frames.length;
  check('channel: desktop reacts 👍', await react(desktop, alice, chan, inChan, '👍'));
  check('  … the desktop sent it (one react frame)', await settles(() => reactFrames({frames: desktop.frames.slice(chanFrames)}).length === 1, 15000));
  const phoneChan = await settles(() => chipShown(alice, chan, inChan, '👍', {page: phone, own: true}), 45000);
  const bobChan = await settles(() => chipShown(bob, chan, inChan, '👍'), 45000);
  check('channel: the desktop shows its own reaction', await chipShown(alice, chan, inChan, '👍', {page: desktop, own: true}));
  check('channel: the phone shows alice\'s own reaction', phoneChan);
  check('channel: bob shows it', bobChan);
  if (!phoneChan || !bobChan) {
    await diag(alice, chan); await diag(alice, chan, phone); await diag(bob, chan);
    note('desktop react frames: ' + q(reactFrames({frames: desktop.frames.slice(chanFrames)})));
  }
  await pause(2500);
  check('channel: the phone takes the 👍 back', await react(phone, alice, chan, inChan, '👍'));
  check('  … gone on the phone', await staysGone(() => chipShown(alice, chan, inChan, '👍', {page: phone, gone: true})));
  check('  … gone on the desktop', await staysGone(() => chipShown(alice, chan, inChan, '👍', {page: desktop, gone: true})));
  check('  … gone at bob', await staysGone(() => chipShown(bob, chan, inChan, '👍', {gone: true})));

  // (3) device lock on the phone
  await phone.evaluate('_deviceLockNow(false)');
  check('device lock: the phone shows no encrypted text any more', await settles(() => phone.evaluate(`encryptionDeviceLocked()&&
    !document.body.textContent.includes(${q(live)})&&!document.body.textContent.includes(${q(early)})`), 15000));
  const whileLocked = 'while the phone is locked ' + stamp;
  await compose(bob.page, bob.id, alice.nick, whileLocked);
  check('device lock: the desktop keeps working', await settles(() => on(desktop, whileLocked), 60000));
  await pause(3000);
  check('device lock: the locked phone does not show the new message', !(await phone.evaluate(`document.body.textContent.includes(${q(whileLocked)})`)));
  const unlocked = await resume(alice, phone).then(d => (note('unlock needed ' + q(d)), true), () => false);
  check('device lock: unlocking brings the messages back', unlocked && await settles(() => on(phone, whileLocked), 45000));

  // (4) revoke the phone's remembered key from the desktop
  check('the phone remembers encryption', await rememberDevice(phone, waitFor, alice.code));
  // Reopen it: it must open from the remembered key by itself (no recovery code).
  { const t = await phone.evaluate('performance.timeOrigin'); await phone.send('Page.reload');
    check('the remembered phone reopens encryption by itself after a reload', await settles(() => phone.evaluate(`performance.timeOrigin!==${t}&&
      !!window._appShown&&!!window.E2E&&E2E.keyReady&&E2E._bootPhase==='ready'&&!document.getElementById('custom-prompt-overlay').classList.contains('open')`), 60000));
    await phone.evaluate("document.getElementById('e2e-dm-question')?.remove()"); }
  await compose(desktop, alice.id, bob.nick, '/encrypt devices');
  await settles(() => desktop.evaluate(`Object.values(buffers).flat().some(m=>/Browsers that remember encrypted chats/.test(String(m.text)))`), 15000);
  await compose(desktop, alice.id, bob.nick, '/encrypt forget-device all');
  check('desktop: "/encrypt forget-device all" confirms', await settles(() => desktop.evaluate(`Object.values(buffers).flat().some(m=>/no longer remember/.test(String(m.text)))`), 30000));
  const lockedNow = await settles(() => phone.evaluate('!E2E.keyReady||encryptionDeviceLocked()'), 30000);
  note('phone after the revocation: ' + q(await phone.evaluate('({key:E2E.keyReady,locked:encryptionDeviceLocked(),phase:E2E._bootPhase})')));
  check('revocation: the open phone locks encryption at once', lockedNow);
  const old = await phone.evaluate('performance.timeOrigin');
  await phone.send('Page.reload');
  await waitFor(() => phone.evaluate(`performance.timeOrigin!==${old}&&document.readyState==='complete'&&!!window._appShown`).catch(() => false), 'phone reloaded', 60000).catch(() => {});
  await pause(6000);
  check('revocation: after a reload the phone does not open encryption by itself', !(await phone.evaluate('!!window.E2E&&E2E.keyReady').catch(() => false)));
  const back = await resume(alice, phone).then(() => true, () => false);
  const after = 'after the revocation ' + stamp;
  await compose(bob.page, bob.id, alice.nick, after);
  check('revocation: with the recovery code the phone works again', back && await settles(() => on(phone, after), 60000));
  noPageErrors();
});
