// Matrix (G-BLOCK): encryption requests and messages to someone whose private messages are
// blocked, on one IRC server type. Two CryptIRC installations (alice on IRC_PORT, bob on
// IRC_PORT_B) and one ordinary client used to learn which user modes the server has.
//  (1) CryptIRC PM protection at bob (alice is a stranger). 0.5.49 (owner's decision): bob's
//      CryptIRC leaves her key request wholly unanswered, as a plain IRC user would: alice gets
//      no keys and bob's IRC connection sends her no NOTICE at all; alice is told within the
//      request's timeout that bob didn't answer (nothing says he refused), her typed message is
//      held with the draft kept (never sent in clear), bob gets no prompt and no line in clear;
//      once bob allows alice (allow list) the chat can be encrypted both ways; and bob starting
//      encryption with alice (a stranger again) works both ways too;
//  (2) server-side caller-ID (+g, where the server advertises CALLERID): the request is
//      refused by the server; alice is told, nothing goes in clear; after bob ACCEPTs alice the
//      chat is encrypted both ways;
//  (3) registered-only private messages (+R where the server has it; nobody here is
//      registered): alice is told, nothing in clear. Modes the server lacks are SKIPped.
// "# view" lines record what alice was shown. Uses 3 IRC connections.
import {main, check, note, skip, waitFor, settles, pause, q, stamp, IRC_PORT, IRC_PORT_B, BUNDLE_WAIT, installation, account, device,
  compose, hasMsg, rawClient, buf, dmKey, noPageErrors, diag} from './lib.mjs';

main('blocked', async () => {
  // Debug logs: every NOTICE that reaches alice's CryptIRC (irc.rs logs sender and target, never
  // the text), and bob's CryptIRC's decision on each CTCP key request (e2e_bridge).
  const A = await installation('a', {env: {RUST_LOG: 'warn,cryptirc::irc=debug,cryptirc::e2e_bridge=debug'}});
  const B = await installation('b', {env: {RUST_LOG: 'warn,cryptirc::e2e_bridge=debug,cryptirc::irc=debug'}});
  const plainLog = l => l.replace(/\x1b\[[0-9;]*m/g, '');
  const noticesAtAlice = [], bobKeyLog = [];
  A.web.hooks.push(l => { const m = / NOTICE: from=(\S+) target=(\S+)/.exec(plainLog(l)); if (m) noticesAtAlice.push({from: m[1], target: m[2]}); });
  B.web.hooks.push(l => { if (/CTCP (key request|ready|status)/.test(l)) bobKeyLog.push(plainLog(l)); });
  // (Diagnostics: every NOTICE that reaches bob's CryptIRC, sender and target only.)
  const noticesAtBob = [], aliceBridgeLog = [];
  A.web.hooks.push(l => { if (/e2e_bridge/.test(l)) aliceBridgeLog.push(plainLog(l).slice(0, 300)); });
  B.web.hooks.push(l => { const m = / NOTICE: from=(\S+) target=(\S+)/.exec(plainLog(l)); if (m) noticesAtBob.push({from: m[1], target: m[2], t: Date.now()}); });
  const alice = await account(A, 'ba' + stamp, true, IRC_PORT);
  const bob = await account(B, 'bb' + stamp, true, IRC_PORT_B);
  const probe = await rawClient('bp' + stamp, {port: IRC_PORT_B});
  await device(alice, 'alice');
  await device(bob, 'bob');
  const key = dmKey(alice, bob.nick);
  const session = () => alice.page.evaluate(`!!E2E.dmSessions[${key}] && !E2E._pendingOn?.[${key}]`);
  const lines = async () => (await buf(alice, bob.nick)).map(m => m.text);
  const clearAtBob = (text, at) => bob.obs.events.slice(at).some(e => ['irc_message', 'irc_notice'].includes(e.type) && String(e.text).includes(text));
  const shownAtBob = text => bob.page.evaluate(`Object.values(buffers).flat().some(m=>String(m.text).includes(${q(text)}))`);
  // alice asks for encryption and types a message; returns what she was told.
  // `until`: wait for a line matching it (the request's fate), not just the first line about it.
  const askAndType = async (label, text, {until = null} = {}) => {
    const before = (await lines()).length, at = bob.obs.events.length;
    const t0 = Date.now();
    await compose(alice.page, alice.id, bob.nick, '/encrypt on ' + bob.nick);
    const told = await waitFor(async () => {
      // A line about bob or about the request's fate (not unrelated set-up notices).
      const l = (await lines()).slice(before).filter(t => !/^\/encrypt|recovery code/i.test(t) &&
        (t.includes(bob.nick) || /didn't answer|doesn't seem|refus|blocked|not accept|registered|caller|\+g|asked/i.test(t)));
      if (until) return l.some(t => until.test(t)) ? l : null;
      return l.length && l.some(t => !/^🔐 (Asking|Checking|Fetching|Requesting)/i.test(t)) ? l : null;
    }, label + ': alice is told', BUNDLE_WAIT).catch(() => null);
    const set = await session(), ms = Date.now() - t0;
    note(`view ${label}: after ${Date.now() - t0} ms alice was told ${q((told || (await lines()).slice(before)).map(t => t.slice(0, 160)))}; session set up: ${set}`);
    // Either the request is refused/unanswered and alice is told so, or (bob has encryption on and
    // his CryptIRC answers anyway) the chat is encrypted. Never an endless wait.
    check(`${label}: alice gets a clear line about it or an encrypted chat (no endless wait)`, !!told || set);
    await compose(alice.page, alice.id, bob.nick, text);
    await pause(5000);
    const draft = await alice.page.evaluate("document.getElementById('msg-input').value");
    const block = await alice.page.evaluate('E2E.lastBlockReason||""');
    const atBob = await shownAtBob(text);
    note(`view ${label}: typed message held=${draft === text}, reason ${q(block.slice(0, 160))}, shown at bob=${atBob}`);
    // (BUG5-B: a message typed while the answered keys are being saved waits and goes out
    // encrypted by itself.) The first message of a new session carries the PQXDH header: 7-8
    // IRC lines, which a strictly paced server (Bahamut: 3 s + 1 s per 120 bytes a line) takes
    // about 40 s to pass on, so allow 90 s (the earlier 30 s failed whenever `set` was sampled
    // a moment before the session was saved).
    const sentEnc = !set && draft !== text && await settles(() => hasMsg(bob, alice.nick, text, {encrypted: true}), 90000);
    check(`${label}: the typed message never goes in clear (${set || sentEnc ? 'sent encrypted' : 'held, draft kept'})`,
      !clearAtBob(text, at) && (set || draft === text || sentEnc));
    await alice.page.evaluate("document.getElementById('msg-input').value=''");
    // Clear alice's pending/off state so the next request starts fresh.
    await compose(alice.page, alice.id, bob.nick, '/encrypt off ' + bob.nick);
    await pause(1500);
    if (await alice.page.evaluate("document.getElementById('custom-prompt-overlay').classList.contains('open')")) await alice.page.evaluate("document.getElementById('custom-prompt-ok').click()");
    return {told, set, held: draft === text, ms, inClear: clearAtBob(text, at)};
  };
  // Click whatever a user would click to let a chat setup go on: "confirm identity" (first
  // contact is trust-on-first-use, made visible) and the "wants to encrypt this chat" prompt.
  const turnOnBtn = "[...document.querySelectorAll('#chat-area [data-e2e-encrypt-request]')].find(b=>b.textContent==='Turn on'&&!b.disabled)";
  const goAhead = async (who, other) => {
    await who.page.evaluate("(()=>{const b=document.querySelector('#e2e-id-accept:not(:disabled)');if(b)b.click();return 1;})()").catch(() => {});
    await who.page.evaluate(`(()=>{if(getBuf(${q(who.id)},${q(other.nick)}).some(m=>m.e2eSetupAction==='encrypt-request')){setActive(${q(who.id)},${q(other.nick)});
      const b=${turnOnBtn};if(b){b.click();return true;}}return false;})()`).catch(() => false);
  };
  const establish = async label => {
    await compose(alice.page, alice.id, bob.nick, '/encrypt on ' + bob.nick);
    // alice turned the chat off before: bob is asked again ("wants to encrypt this chat") and accepts.
    const turnOn = "[...document.querySelectorAll('#chat-area [data-e2e-encrypt-request]')].find(b=>b.textContent==='Turn on'&&!b.disabled)";
    const ok = await settles(async () => {
      if (await session()) return true;
      // "confirm bob's identity first": the user confirms (first contact is trust-on-first-use, made visible).
      await alice.page.evaluate("(()=>{const b=document.querySelector('#e2e-id-accept:not(:disabled)');if(b)b.click();return 1;})()").catch(() => {});
      await bob.page.evaluate(`(()=>{if(getBuf(${q(bob.id)},${q(alice.nick)}).some(m=>m.e2eSetupAction==='encrypt-request')){setActive(${q(bob.id)},${q(alice.nick)});
        const b=${turnOn};if(b){b.click();return true;}}return false;})()`).catch(() => false);
      return false;
    }, BUNDLE_WAIT);
    check(`${label}: the encryption request now succeeds`, ok);
    if (!ok) {
      note('alice lines ' + q((await lines()).slice(-8).map(t => t.slice(0, 200))));
      note('bob lines ' + q((await buf(bob, alice.nick)).slice(-8).map(m => (m.e2eSetupAction ? '[' + m.e2eSetupAction + '] ' : '') + m.text.slice(0, 200))));
      note('bob web log ' + q(String(B.web.logs).split('\n').filter(l => /CTCP key request|e2e/i.test(l)).slice(-15)));
      note('alice state ' + q(await alice.page.evaluate(`(()=>{const k=${key};const p=E2E._pendingOn?.[k];return {pend:p?Object.keys(p):null,st:E2E.state?.dm?.[k]||null,block:E2E.lastBlockReason}})()`)));
      return;
    }
    const m1 = `${label} from alice ${stamp}`, m2 = `${label} from bob ${stamp}`, at = bob.obs.events.length;
    await compose(alice.page, alice.id, bob.nick, m1);
    if (!check(`${label}: bob reads alice encrypted`, await settles(() => hasMsg(bob, alice.nick, m1, {encrypted: true}), 45000) && !clearAtBob(m1, at))) {
      await diag(alice, bob.nick); await diag(bob, alice.nick);
      note('bob events ' + q(bob.obs.events.slice(at).filter(e => /irc_message|irc_notice|warning|missing/.test(e.type)).map(e => e.type + ' ' + String(e.from || '') + ' ' + String(e.text || '').slice(0, 100)).slice(-12)));
      note('alice events ' + q(alice.obs.events.filter(e => /warning|missing|irc_notice/.test(e.type) || /^7[0-9][0-9]|486|477/.test(String(e.text||''))).map(e => e.type + ' ' + String(e.text || e.reason || '').slice(0, 120)).slice(-12)));
    }
    await compose(bob.page, bob.id, alice.nick, '/encrypt on ' + alice.nick);
    await settles(() => bob.page.evaluate(`!!E2E.dmSessions[${dmKey(bob, alice.nick)}]`), 60000);
    await compose(bob.page, bob.id, alice.nick, m2);
    check(`${label}: alice reads bob encrypted`, await settles(() => hasMsg(alice, bob.nick, m2, {encrypted: true}), 45000));
    // Back to a fresh state for the next case: both sides turn the chat off.
    for (const [a, b] of [[alice, bob], [bob, alice]]) {
      await compose(a.page, a.id, b.nick, '/encrypt off ' + b.nick);
      await pause(1000);
      if (await a.page.evaluate("document.getElementById('custom-prompt-overlay').classList.contains('open')")) await a.page.evaluate("document.getElementById('custom-prompt-ok').click()");
    }
    await pause(1500);
  };

  // ── (1) CryptIRC PM protection at bob ──
  // As the settings toggle does it (stamped, so the server's merge takes it; saved at once).
  await bob.page.evaluate(`(()=>{localStorage.setItem('cryptirc_block_pms','true');localStorage.setItem('cryptirc_pm_cooldown','24');
    stampPreference('cryptirc_pm_settings_ts');try{savePrefsToServer('now')}catch(_){}try{_syncPushFiltersToServer(true)}catch(_){}return true;})()`);
  await settles(() => bob.page.evaluate('_prefsPendingSince===0'), 15000);
  await pause(1500);
  const bobPromptsBefore = await bob.page.evaluate(`Object.values(buffers).flat().filter(m=>m.e2eSetupAction==='encrypt-request').length`);
  const fromBob = n => n.from.toLowerCase() === bob.nick.toLowerCase() && n.target.toLowerCase() === alice.nick.toLowerCase();
  const noticeAt = noticesAtAlice.length, logAt = bobKeyLog.length, aliceAt = alice.obs.events.length;
  const pmCase = await askAndType('PM protection', 'held while bob blocks strangers ' + stamp, {until: /didn't answer|hasn't delivered|didn't arrive/});
  const told = pmCase.told || [];
  note(`view PM protection: bob's CryptIRC logged ${q(bobKeyLog.slice(logAt).map(l => l.replace(/^.*CTCP key request/, 'CTCP key request')))}`);
  check('PM protection: alice got no keys from bob', !pmCase.set &&
    !alice.obs.events.slice(aliceAt).some(e => e.type === 'e2e_bundle' && String(e.username).toLowerCase() === bob.nick.toLowerCase()));
  check(`PM protection: bob's IRC connection sent alice no NOTICE (${noticesAtAlice.slice(noticeAt).filter(fromBob).length} seen)`,
    !noticesAtAlice.slice(noticeAt).some(fromBob));
  check('PM protection: bob\'s CryptIRC refused the request (answer=RefusedPmProtect, never served)',
    bobKeyLog.slice(logAt).some(l => /answer=RefusedPmProtect/.test(l)) && !bobKeyLog.slice(logAt).some(l => /answer=(Serve|Busy)/.test(l)));
  check(`PM protection: alice is told bob didn't answer, within the request's timeout (${(pmCase.ms / 1000).toFixed(0)} s), nothing says he refused`,
    told.some(t => /didn't answer/.test(t)) && pmCase.ms < 90000 && !told.some(t => /refus|blocked|turned off|keeps? encryption off|protect|allow/i.test(t)));
  check('PM protection: alice\'s typed message held, draft kept, never in clear', pmCase.held && !pmCase.inClear);
  check('PM protection: bob got no encryption prompt from the stranger',
    await bob.page.evaluate(`Object.values(buffers).flat().filter(m=>m.e2eSetupAction==='encrypt-request').length`) === bobPromptsBefore);
  check('PM protection: the key request did not use up alice\'s first message (deliver-first)',
    await bob.page.evaluate(`localStorage.getItem(${q('bp:' + bob.id + ':' + alice.nick.toLowerCase())})===null`));
  await bob.page.evaluate(`(()=>{addPmAllow(${q(alice.nick)},${q(bob.id)});try{_syncPushFiltersToServer(true)}catch(_){}return true;})()`);
  await settles(() => bob.page.evaluate('_prefsPendingSince===0'), 15000);
  await pause(1500);
  await establish('PM protection, alice on the allow list');
  // bob (protection still on) starts encryption with alice, a stranger to him again.
  await bob.page.evaluate(`(()=>{removePmAllow(${q(alice.nick)},${q(bob.id)});try{_syncPushFiltersToServer(true)}catch(_){}return true;})()`);
  await settles(() => bob.page.evaluate('_prefsPendingSince===0'), 15000);
  await pause(1500);
  {
    const label = 'PM protection, bob starts encryption with a stranger';
    check(`${label}: alice is not on bob's allow list`, !await bob.page.evaluate(`isPmAllowedFor(${q(bob.id)},${q(alice.nick)})`));
    const bobLines = (await buf(bob, alice.nick)).length;
    await compose(bob.page, bob.id, alice.nick, '/encrypt on ' + alice.nick);
    const bobSession = () => bob.page.evaluate(`!!E2E.dmSessions[${dmKey(bob, alice.nick)}] && !E2E._pendingOn?.[${dmKey(bob, alice.nick)}]`);
    const ok = await settles(async () => {
      if (await bobSession()) return true;
      await goAhead(bob, alice); await goAhead(alice, bob);
      return false;
    }, BUNDLE_WAIT);
    check(`${label}: bob's encrypted chat is set up`, ok);
    const shown = (await buf(bob, alice.nick)).slice(bobLines).map(m => m.text);
    note(`view ${label}: bob was shown ${q(shown.map(t => t.slice(0, 160)))}`);
    check(`${label}: alice is now on bob's allow list, and bob was told`,
      await bob.page.evaluate(`isPmAllowedFor(${q(bob.id)},${q(alice.nick)})`) && shown.some(t => /allow list/.test(t)));
    if (ok) {
      const m3 = `${label} from bob ${stamp}`, m4 = `${label} reply 1 from alice ${stamp}`, m5 = `${label} reply 2 from alice ${stamp}`;
      const at = bob.obs.events.length;
      await compose(bob.page, bob.id, alice.nick, m3);
      check(`${label}: alice reads bob encrypted`, await settles(async () => {
        await goAhead(alice, bob);
        return hasMsg(alice, bob.nick, m3, {encrypted: true});
      }, 60000));
      // alice answers twice (deliver-first would let only one through to a stranger).
      await compose(alice.page, alice.id, bob.nick, '/encrypt on ' + bob.nick);
      await settles(() => alice.page.evaluate(`!!E2E.dmSessions[${key}] && !E2E._pendingOn?.[${key}]`), 60000);
      await compose(alice.page, alice.id, bob.nick, m4);
      await pause(2000);
      await compose(alice.page, alice.id, bob.nick, m5);
      check(`${label}: bob reads both of alice's replies encrypted`,
        await settles(async () => await hasMsg(bob, alice.nick, m4, {encrypted: true}) && await hasMsg(bob, alice.nick, m5, {encrypted: true}), 60000)
        && !clearAtBob(m4, at) && !clearAtBob(m5, at));
      for (const [a, b] of [[alice, bob], [bob, alice]]) {
        await compose(a.page, a.id, b.nick, '/encrypt off ' + b.nick);
        await pause(1000);
        if (await a.page.evaluate("document.getElementById('custom-prompt-overlay').classList.contains('open')")) await a.page.evaluate("document.getElementById('custom-prompt-ok').click()");
      }
      await pause(1500);
    } else {
      note('bob web log ' + q(bobKeyLog.slice(-10)));
      note('alice web log ' + q(aliceBridgeLog.slice(-10)));
      note('NOTICEs from alice at bob\'s CryptIRC ' + q(noticesAtBob.filter(n => n.from.toLowerCase() === alice.nick.toLowerCase()).slice(-8)));
      note('bob events ' + q(bob.obs.events.filter(e => /^e2e_(peer_ready|bundle|encrypt_request)/.test(e.type))
        .map(e => e.type + ' ' + String(e.reason || e.req || e.nick || e.username || '')).slice(-12)));
      note('bob state ' + q(await bob.page.evaluate(`(()=>{const k=${dmKey(bob, alice.nick)};return {pend:E2E._pendingOn?.[k]?Object.keys(E2E._pendingOn[k]):null,
        asked:[..._e2eAskedReqs.entries()],ready:[..._e2ePeerReadyAt.entries()],sess:!!E2E.dmSessions[k],st:E2E.state?.dm?.[k]||null,onPurpose:_e2eDmOnPurpose(k)}})()`).catch(e => String(e))));
      await diag(bob, alice.nick); await diag(alice, bob.nick);
    }
  }
  await bob.page.evaluate(`(()=>{localStorage.setItem('cryptirc_block_pms','false');stampPreference('cryptirc_pm_settings_ts');removePmAllow(${q(alice.nick)},${q(bob.id)});
    try{savePrefsToServer('now')}catch(_){}try{_syncPushFiltersToServer(true)}catch(_){}return true;})()`);
  await settles(() => bob.page.evaluate('_prefsPendingSince===0'), 15000);
  await pause(1500);

  // Which user modes does bob's server have? Ask with the ordinary client.
  const modeOk = async letter => {
    const at = probe.lines.length;
    probe.send(`MODE ${probe.nick} +${letter}`);
    await pause(1500);
    const ok = probe.lines.slice(at).some(l => new RegExp(` MODE ${probe.nick} :?\\+[A-Za-z]*${letter}`, 'i').test(l));
    if (ok) probe.send(`MODE ${probe.nick} -${letter}`);
    return ok;
  };
  const bobMode = async (mode) => {
    const at = bob.obs.events.length;
    bob.obs.send({type: 'send', conn_id: bob.id, raw: `MODE ${bob.nick} ${mode}`});
    await pause(1500);
    return at;
  };
  const callerid = probe.isupport.CALLERID || probe.isupport.ACCEPT;
  // ── (2) caller-ID ──
  if (callerid && await modeOk(typeof callerid === 'string' ? callerid : 'g')) {
    const g = typeof callerid === 'string' ? callerid : 'g';
    await bobMode('+' + g);
    await askAndType(`caller-ID (+${g})`, 'held while bob is +' + g + ' ' + stamp);
    bob.obs.send({type: 'send', conn_id: bob.id, raw: `ACCEPT ${alice.nick}`});
    await pause(1500);
    await establish(`caller-ID, bob ACCEPTed alice`);
    await bobMode('-' + g);
    bob.obs.send({type: 'send', conn_id: bob.id, raw: `ACCEPT -${alice.nick}`});
  } else skip('caller-ID (+g)', 'the server does not advertise CALLERID or refuses +g');

  // ── (3) registered-only private messages ──
  if (await modeOk('R')) {
    await bobMode('+R');
    await askAndType('registered-only PMs (+R)', 'held while bob is +R ' + stamp);
    const plainAt = bob.obs.events.length, plainText = 'plain line while bob is +R ' + stamp;
    // An ordinary (unencrypted) message: the server refuses it; alice must not be told it was delivered.
    await compose(alice.page, alice.id, bob.nick, plainText);
    await pause(5000);
    note('view +R plain message: alice sees ' + q((await lines()).slice(-3).map(t => t.slice(0, 140))) + ', bob got it: ' + clearAtBob(plainText, plainAt));
    await bobMode('-R');
  } else skip('registered-only PMs (+R)', 'the server has no +R user mode');
  noPageErrors();
});
