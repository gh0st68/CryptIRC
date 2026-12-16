// Matrix (0.5.49): a new encrypted chat between two CryptIRC installations, timed, with the
// size of the key-exchange offer on the wire and the setup progress the sender sees.
//  (1) bob runs /encrypt on alice (CTCP key request; alice's CryptIRC answers in paced pieces),
//      then sends his first message; alice must read it decrypted. Measured: the time from
//      /encrypt on to bob's session, from bob's Send to alice's decrypted message, and from
//      /encrypt on to that message; the offer's IRC lines and bytes (what bob's page handed to
//      its server: an f1 group counts its fragments) and its form (compact f1 / legacy).
//  (2) with a build that has it (#e2e-setup-progress): bob's composer showed
//      "🔐 Setting up encryption… ~N s" with a bar that filled, then "Encrypted ✓", and nothing
//      is left on screen afterwards; never shown for a setup that finished within 1.5 s.
//  (3) the reverse direction on the same chat (alice → bob) still works.
// With PEER_CRYPTIRC_BIN (an older web binary, e.g. 0.5.48; PEER_CRYPTIRC_CORE_BIN optional),
// alice runs that release: bob's offer must then go in the legacy form (alice's CryptIRC did
// not say it reads f1) and still set the chat up.
// OFFER_EXPECT=f1|legacy|any (default: f1 unless PEER_CRYPTIRC_BIN is set): the expected form.
// Uses 2 IRC connections.
import {main, check, note, waitFor, settles, pause, q, stamp, IRC_PORT, IRC_PORT_B, ENV, installation, account, device, compose, hasMsg,
  dmKey, BUNDLE_WAIT, noPageErrors, diag, CRYPTIRC_CORE_BIN} from './lib.mjs';

main('offer-setup', async () => {
  const peerWeb = ENV.PEER_CRYPTIRC_BIN || null;
  const expect = ENV.OFFER_EXPECT || (peerWeb ? 'legacy' : 'f1');
  const A = await installation('a', peerWeb ? {web: peerWeb, core: ENV.PEER_CRYPTIRC_CORE_BIN || CRYPTIRC_CORE_BIN} : {});
  const B = await installation('b');
  const alice = await account(A, 'oa' + stamp, true, IRC_PORT);
  const bob = await account(B, 'ob' + stamp, true, IRC_PORT_B);
  await device(alice, 'alice');
  const page = await device(bob, 'bob');
  const hasUi = await page.evaluate("!!document.getElementById('e2e-setup-progress')");
  // Sample bob's setup line every 200 ms (texts seen, the bar, when it showed / hid).
  await page.evaluate(`(()=>{window.__prog=[];const box=document.getElementById('e2e-setup-progress');if(!box)return;
    const t0=Date.now();setInterval(()=>{const bar=document.getElementById('e2e-setup-bar');
      window.__prog.push({t:Date.now(),shown:box.classList.contains('show'),text:document.getElementById('e2e-setup-progress-text').textContent,
        now:+bar.getAttribute('aria-valuenow'),done:box.classList.contains('done')});if(window.__prog.length>3000)window.__prog.shift();},200);})()`);
  const framesAt = page.frames.length;

  // (1) keys
  const t0 = Date.now();
  await compose(page, bob.id, alice.nick, '/encrypt on ' + alice.nick);
  const key = dmKey(bob, alice.nick);
  await waitFor(() => page.evaluate(`!!E2E.dmSessions[${key}] && !E2E._pendingOn?.[${key}]`).catch(() => false), 'bob gets alice\'s keys', BUNDLE_WAIT);
  const tKeys = Date.now();
  const readsF1 = await page.evaluate(`!!E2E._offerF1 && typeof _e2eOfferReadsF1==='function' && _e2eOfferReadsF1(${key},E2E.dmSessions[${key}])`).catch(() => false);
  const firstMsg = 'first encrypted hello ' + stamp;
  const t1 = Date.now();
  await compose(page, bob.id, alice.nick, firstMsg);
  if (!check('alice reads bob\'s first message, decrypted', await settles(() => hasMsg(alice, bob.nick, firstMsg, {encrypted: true}), 240000))) {
    await diag(alice, bob.nick); await diag(bob, alice.nick, page);
    const got = alice.obs.events.filter(e => e.from === bob.nick && typeof e.text === 'string' && e.text.startsWith('[e2e'))
      .map(e => ({type: e.type, len: e.text.length, head: e.text.slice(0, 40), parts: e.text.split(' ').length}));
    note('alice got from bob: ' + q(got));
    for (const e of alice.obs.events.filter(e => e.from === bob.nick && typeof e.text === 'string' && e.text.startsWith('[e2ex3dh]~f1.'))) {
      alice.page.__t = e.text;
      note('decode at alice: ' + q(await alice.page.evaluate(`(async()=>{const g=e2eFragGroupOf(${q(e.text)});const env=_e2eFragEnvelope(g,'hdr');
        return {bad:!!g?.bad,complete:!!g?.complete,n:g?.n,have:g?.have,v:g?.bytes?.[0],env:!!env,verify:env?await _e2eVerifyOffer(env):null};})()`).catch(x => String(x))));
    }
  }
  const t2 = Date.now();
  // The offer as bob's page handed it to its server.
  const sends = page.frames.slice(framesAt).map(f => { try { return JSON.parse(f); } catch (_) { return null; } })
    .filter(m => m?.type === 'send' && typeof m.raw === 'string' && m.raw.startsWith(`PRIVMSG ${alice.nick} :`));
  const offerTexts = sends.map(m => m.raw.slice(`PRIVMSG ${alice.nick} :`.length)).filter(t => t.startsWith('[e2ex3dh]'));
  const lines = offerTexts.flatMap(t => t.startsWith('[e2ex3dh]~f1.') ? t.split(' ') : [t]);
  const bytes = lines.reduce((n, t) => n + `PRIVMSG ${alice.nick} :${t}\r\n`.length, 0);
  const form = offerTexts.length && offerTexts.every(t => t.startsWith('[e2ex3dh]~f1.')) ? 'f1' : offerTexts.length ? 'legacy' : 'none';
  const msgLine = sends.map(m => m.raw.slice(`PRIVMSG ${alice.nick} :`.length)).find(t => t.startsWith('[e2edm2]'));
  note(`RESULT port=${IRC_PORT}${IRC_PORT_B !== IRC_PORT ? '/' + IRC_PORT_B : ''} peer=${peerWeb ? 'older' : 'same'} form=${form} readsF1=${readsF1} ` +
    `offer_lines=${lines.length} offer_bytes=${bytes} msg_bytes=${msgLine ? msgLine.length + `PRIVMSG ${alice.nick} :\r\n`.length : 0} ` +
    `keys_s=${((tKeys - t0) / 1000).toFixed(1)} send_to_decrypted_s=${((t2 - t1) / 1000).toFixed(1)} total_s=${((t2 - t0) / 1000).toFixed(1)}`);
  if (expect !== 'any') check(`the offer went in the ${expect} form (${form}, ${lines.length} lines, ${bytes} bytes)`, form === expect);
  check('the offer went over IRC once (no legacy copy after an f1 one)', offerTexts.length >= 1 && (form !== 'f1' || offerTexts.length === 1));

  // (2) the setup progress on bob's composer
  if (hasUi) {
    // "Encrypted ✓" stays 3 s once the last line left; then the line goes (or never showed).
    await settles(() => page.evaluate("!document.getElementById('e2e-setup-progress').classList.contains('show')"), 15000);
    await pause(500);
    const prog = await page.evaluate('window.__prog');
    const shown = prog.filter(p => p.shown);
    const texts = [...new Set(shown.map(p => p.text))];
    note('setup line texts: ' + q(texts.slice(0, 12)) + (texts.length > 12 ? ` (+${texts.length - 12})` : ''));
    // The timeline (seconds from /encrypt on; a row per change of what was shown).
    const rows = [];
    for (const p of prog) {
      const kind = !p.shown ? '-' : p.done ? 'done' : /~\d+ s$/.test(p.text) ? 'eta' : 'wait';
      const last = rows.at(-1);
      if (!last || last.kind !== kind) rows.push({kind, from: ((p.t - t0) / 1000).toFixed(1), now: p.now, text: p.text});
      else { last.to = ((p.t - t0) / 1000).toFixed(1); last.nowTo = p.now; }
    }
    note(`timeline (s from /encrypt on; keys done ${((tKeys - t0) / 1000).toFixed(1)}, sent ${((t1 - t0) / 1000).toFixed(1)}, read ${((t2 - t0) / 1000).toFixed(1)}): ` +
      rows.map(r => `${r.kind}@${r.from}${r.to ? '–' + r.to : ''}[${r.now}${r.nowTo !== undefined ? '→' + r.nowTo : ''}]`).join(' '));
    const slow = t2 - t1 > 1500;
    if (slow) {
      check('setup progress: "Setting up encryption… ~N s" was shown while the offer went out', shown.some(p => /^🔐 (Starting|Finishing) encryption: [a-z ]+… ~\d+ s$/.test(p.text)));
      // Per step (the key answer after /encrypt on, then the offer with the first message): the
      // bar fills and never goes back within a step (a step ends with "Encrypted ✓").
      const steps = [[]];
      for (const p of shown) { if (p.done) { if (steps.at(-1).length) steps.push([]); } else steps.at(-1).push(p.now); }
      const filled = steps.filter(st => st.length > 1);
      check('setup progress: the bar filled (and never went back within a step)', filled.length > 0 &&
        filled.every(st => st.at(-1) > st[0] && st.every((v, i) => !i || v >= st[i - 1])));
      check('setup progress: then "Encrypted ✓"', shown.some(p => p.text === '🔐 Encrypted ✓' && p.done && p.now === 100));
    } else note('the offer went out within 1.5 s: nothing to show');
    const firstShown = prog.find(p => p.shown);
    if (firstShown) check('setup progress: not shown in the first 1.5 s', firstShown.t - t0 >= 1400);
    check('setup progress: gone afterwards', !prog.at(-1)?.shown);
    // A chat that is already set up shows nothing for a new message.
    const again = 'second message ' + stamp;
    const at = (await page.evaluate('window.__prog.length'));
    await compose(page, bob.id, alice.nick, again);
    await settles(() => hasMsg(alice, bob.nick, again, {encrypted: true}), 120000);
    const later = await page.evaluate(`window.__prog.slice(${at})`);
    check('setup progress: an established chat shows none', !later.some(p => p.shown && /Setting up/.test(p.text)));
  } else note('this build has no setup progress line');

  // (3) the other direction.
  await compose(alice.page, alice.id, bob.nick, '/encrypt on ' + bob.nick);
  await waitFor(() => alice.page.evaluate(`!!E2E.dmSessions[${dmKey(alice, bob.nick)}] && !E2E._pendingOn?.[${dmKey(alice, bob.nick)}]`).catch(() => false),
    'alice\'s session', BUNDLE_WAIT);
  const back = 'reply from alice ' + stamp;
  await compose(alice.page, alice.id, bob.nick, back);
  check('bob reads alice\'s reply, decrypted', await settles(() => hasMsg(bob, alice.nick, back, {encrypted: true}), 240000));
  await pause(500);
  noPageErrors();
});
