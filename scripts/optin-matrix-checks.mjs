// Opt-in encryption for private messages, end to end (v0.5.44): real browsers on two
// CryptIRC servers, two linked IRC servers, every on/off combination, messages both ways.
// The IRC wire (what the recipient's server received) proves what was encrypted; the
// browsers prove what people read and that someone with encryption off never sees a
// dialog, banner, pop-up or encryption line.
import {compose, login, setUpRecovery, unlockVault} from './e2e-chat-checks.mjs';

const q = JSON.stringify;

export async function checkOptInMatrix(h) {
  const {request, connectWebsocket, chromium, waitFor, pause, check, start, env, allocatePort, fs, path, tmp,
    base, IRC_HOST, IRC_PORT, IRC_LEAF_PORT, password, vault, stamp} = h;
  const leaf = Number(IRC_LEAF_PORT || IRC_PORT), hub = Number(IRC_PORT);

  // A second CryptIRC server (its own IRC core, data and accounts).
  const remotePort = await allocatePort();
  const remoteBase = `http://localhost:${remotePort}/cryptirc`;
  const remoteData = await fs.mkdtemp(path.join(tmp, 'optin-remote-'));
  const remoteEnv = {...env, CRYPTIRC_DATA: remoteData, CRYPTIRC_PORT: String(remotePort), CRYPTIRC_BASE_URL: remoteBase};
  await fs.writeFile(path.join(remoteData, 'admin_settings.json'), JSON.stringify({registration_open: true, captcha_enabled: false}));
  start(process.env.CRYPTIRC_PEER_CORE_BIN || process.env.CRYPTIRC_CORE_BIN, [], remoteEnv);
  await waitFor(() => fs.stat(path.join(remoteData, 'irc-core.sock')).catch(() => null), 'second CryptIRC server IRC core');
  start(process.env.CRYPTIRC_PEER_BIN || process.env.CRYPTIRC_BIN, [], remoteEnv);
  await waitFor(() => fetch(remoteBase + '/auth/status').then(r => r.ok).catch(() => false), 'second CryptIRC server');

  // Many test accounts sign in from one address: wait out the per-address login limit once.
  const signIn = async (page, nick, encryption) => {
    try { await login(page, nick, password, waitFor, {encryption}); }
    catch (error) {
      if (await page.evaluate('!!sessionToken').catch(() => false)) throw error;
      await pause(65000);
      await login(page, nick, password, waitFor, {encryption});
    }
  };
  const account = async (name, endpoint, port, mode) => {
    const nick = name + stamp;
    check(`${nick} registers`, (await request('/auth/register', {method: 'POST', endpoint, body: {username: nick, password}})).status === 200);
    const token = (await request('/auth/login', {method: 'POST', endpoint, body: {username: nick, password}})).data.token;
    const ws = await connectWebsocket(token, endpoint, false);
    ws.send({type: 'unlock_vault', passphrase: vault});
    await ws.wait(e => e.type === 'vault_unlocked', nick + ' vault');
    const label = 'Matrix ' + port;
    ws.send({type: 'add_network', network: {id: crypto.randomUUID(), label, server: IRC_HOST, port, tls: false,
      tls_accept_invalid_certs: false, nick, username: nick, realname: 'opt-in matrix', auto_join: [], sasl_external: false, auto_reconnect: false}});
    const state = await ws.wait(e => e.type === 'state' && e.networks.some(n => n.config.label === label), nick + ' network');
    const cid = state.networks.find(n => n.config.label === label).config.id;
    ws.send({type: 'connect', id: cid});
    await ws.wait(e => e.type === 'connected' && e.conn_id === cid, nick + ' IRC registration');
    const page = await chromium('optin-' + nick, endpoint);
    await signIn(page, nick, mode === 'on' ? true : mode === 'off' ? false : null);
    await unlockVault(page, vault);
    await waitFor(() => page.evaluate('E2E._vaultUp===true&&E2E._krReceived&&!!E2E.dmPolicy'), nick + ' encryption state');
    const user = {name, nick, endpoint, token, ws, cid, page, mode};
    if (mode === 'on') {
      await page.evaluate('void e2ePromptDeviceUnlock()');
      await setUpRecovery(page, waitFor, check);
    }
    return user;
  };

  // Wait until `to` reads `text` from `from`; return what crossed IRC.
  const deliver = async (from, to, text) => {
    const before = to.ws.events.length;
    await waitFor(() => from.page.evaluate('!_sendLock'), 'composer free');
    await compose(from.page, from.cid, to.nick, text);
    await waitFor(() => to.page.evaluate(`getBuf(${q(to.cid)},_dmTarget(${q(from.nick)})).some(m=>m.from===${q(from.nick)}&&m.text===${q(text)})`),
      `${to.name} reads "${text}"`, 60000).catch(async error => {
      console.log('MATRIX-DELIVER', JSON.stringify(await from.page.evaluate(`({status:document.getElementById('composer-encryption-status-text')?.textContent,
        shown:document.getElementById('composer-encryption-status')?.classList.contains('show'),input:document.getElementById('msg-input').value,
        block:E2E.lastBlockReason,keyReady:E2E.keyReady,policy:E2E.dmPolicy,pending:E2E._dmPolicyPending&&E2E._dmPolicyPending.change,
        mode:e2eTargetState(${q(to.nick)},{conn_id:${q(from.cid)}}),gated:_e2eDmGated(_e2eDmKey(${q(to.nick)},${q(from.cid)})),
        fix:document.querySelector('#e2e-fix-dialog .modal-title')?.textContent||null,
        rows:getBuf(${q(from.cid)},_dmTarget(${q(to.nick)})).slice(-4).map(m=>[m.from,m.text,m.sendState||''])})`).catch(e => String(e))),
        JSON.stringify(to.ws.events.filter(e => e.type === 'irc_message' && e.from === from.nick).slice(-3).map(e => e.text.slice(0, 60))));
      throw error;
    });
    await pause(300);
    return to.ws.events.slice(before).filter(e => e.type === 'irc_message' && e.from === from.nick).map(e => String(e.text));
  };
  const encrypted = wires => wires.length > 0 && wires.every(w => w.startsWith('[e2edm2]') || w.startsWith('[e2ex3dh]'));
  const plainly = (wires, text) => wires.length === 1 && wires[0] === text;
  const say = async (from, to, text, want) => {
    const wires = await deliver(from, to, text);
    const ok = want === 'encrypted' ? encrypted(wires) : plainly(wires, text);
    if (!ok) console.log('MATRIX-WIRE', JSON.stringify({from: from.name, to: to.name, text, want, wires: wires.map(w => w.slice(0, 40))}));
    check(`${from.name} → ${to.name}: ${want}${from.endpoint !== to.endpoint ? ' (across CryptIRC servers)' : ''}`, ok);
  };
  // Nothing about encryption for someone who keeps it off (in this chat).
  const quiet = async (user, peer) => {
    await user.page.evaluate(`setActive(${q(user.cid)},_dmTarget(${q(peer.nick)}));try{updateE2EIndicator(active.target)}catch(_){}`);
    await pause(300);
    const seen = await user.page.evaluate(`(()=>{
      const open=[...document.querySelectorAll('.modal-overlay.open,#e2e-fix-dialog,#e2e-id-dialog,#e2e-dm-question')].map(e=>e.id||e.className);
      if(document.getElementById('custom-prompt-overlay')?.classList.contains('open'))open.push('prompt');
      const banner=!document.getElementById('e2e-unlock-banner').hidden||!document.getElementById('e2e-setup-offer').hidden;
      const status=document.getElementById('composer-encryption-status')?.classList.contains('show');
      const lines=getBuf(${q(user.cid)},_dmTarget(${q(peer.nick)})).filter(m=>(m.from==='*'||m.kind==='system'||m.kind==='error')&&/encrypt|signal|unlock|recovery|🔐|🔧/i.test(m.text)).map(m=>m.text);
      const flags=getBuf(${q(user.cid)},_dmTarget(${q(peer.nick)})).filter(m=>/NOT ENCRYPTED/.test(m.text)).length;
      return {open,banner,status,lines,flags};})()`);
    const ok = !seen.open.length && !seen.banner && !seen.status && !seen.lines.length && !seen.flags;
    if (!ok) console.log('MATRIX-QUIET', user.name, peer.name, JSON.stringify(seen));
    return ok;
  };
  const noFlags = (user, peer) => user.page.evaluate(`!getBuf(${q(user.cid)},_dmTarget(${q(peer.nick)})).some(m=>/NOT ENCRYPTED/.test(m.text))`);
  const policyOf = user => user.page.evaluate('JSON.stringify({enabled:E2E.dmPolicy.enabled,plain:E2E.dmPolicy.plain,explicit:E2E.dmPolicy.explicit})');
  const toggle = async (user, on) => {
    await user.page.evaluate(`void e2eSetDmEncryption(${on})`);
    await waitFor(() => user.page.evaluate(`E2E.dmPolicy.enabled===${on}&&!E2E._dmPolicyPending`), `${user.name} encryption ${on ? 'on' : 'off'} saved`);
  };

  const alice = await account('ma', base, hub, 'on');
  const bob = await account('mb', base, leaf, 'on');
  const carol = await account('mc', base, hub, 'off');
  const erin = await account('me', remoteBase, leaf, 'on');
  const frank = await account('mf', remoteBase, hub, 'off');

  // 1. The one-time question: shown once, closing it means off, never again on another device.
  const dave = await account('md', base, hub, null);
  await waitFor(() => dave.page.evaluate("!!document.getElementById('e2e-dm-question')"), 'the one-time question');
  check('the first login asks once: "Encrypt your private messages?" with Keep it off focused',
    await dave.page.evaluate("document.querySelector('#e2e-dm-question .modal-title').textContent==='🔐 Encrypt your private messages?'&&document.activeElement?.dataset.choice==='off'"));
  await dave.page.evaluate("document.querySelector('#e2e-dm-question').dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}))");
  await waitFor(() => dave.page.evaluate("!document.getElementById('e2e-dm-question')&&E2E.dmPolicy.enabled===false&&E2E.dmPolicy.asked&&!E2E._dmPolicyPending"), 'closing the question means off');
  const dave2 = await chromium('optin-' + dave.nick + '-second', base);
  await signIn(dave2, dave.nick, null);
  await pause(2500);
  check('closing it saves "off" for the account: another device is not asked again',
    await dave2.evaluate("!document.getElementById('e2e-dm-question')&&E2E.dmPolicy.enabled===false&&E2E.dmPolicy.asked"));

  // 2. Both on: encrypted automatically, no identity dialog (trust on first use), both ways,
  // across the two linked IRC servers and across two CryptIRC servers.
  await say(alice, bob, 'hello bob ' + stamp, 'encrypted');
  await say(bob, alice, 'hi alice ' + stamp, 'encrypted');
  check('first contact between two people with encryption on needs no dialog on either side',
    !await alice.page.evaluate("!!document.getElementById('e2e-id-dialog')") && !await bob.page.evaluate("!!document.getElementById('e2e-id-dialog')"));
  check('they are told once, in plain words, that the chat is encrypted',
    await bob.page.evaluate(`getBuf(${q(bob.cid)},_dmTarget(${q(alice.nick)})).some(m=>m.text===${q(`🔐 Messages with ${alice.nick} are now end-to-end encrypted.`)})`));
  await say(alice, erin, 'hello erin ' + stamp, 'encrypted');
  await say(erin, alice, 'hi from server two ' + stamp, 'encrypted');

  // 3. One side off: ordinary IRC both ways, and the person who keeps it off sees nothing.
  await say(alice, carol, 'hello carol ' + stamp, 'plain');
  await say(carol, alice, 'hi alice, plain ' + stamp, 'plain');
  check('someone who keeps encryption off never sees anything about it (no dialog, banner, pop-up or line)', await quiet(carol, alice));
  check('the person with encryption on sees no "not encrypted" warnings for them', await noFlags(alice, carol));
  check('the server remembered that carol keeps encryption off (for every device of alice)',
    JSON.parse(await policyOf(alice)).plain.some(k => k.endsWith(':' + carol.nick.toLowerCase())));
  await say(alice, frank, 'hello frank ' + stamp, 'plain');
  await say(frank, alice, 'hi alice from two ' + stamp, 'plain');
  check('across CryptIRC servers too', await quiet(frank, alice) && await noFlags(alice, frank));
  await say(carol, frank, 'both off ' + stamp, 'plain');
  await say(frank, carol, 'both off back ' + stamp, 'plain');
  check('two people with encryption off chat like any IRC client', await quiet(carol, frank) && await quiet(frank, carol));

  // 4. An encrypted chat, then one person turns encryption off (same CryptIRC server): the
  // other's next encrypted message is stopped by the server and resent normally by itself.
  await toggle(bob, false);
  const resentText = 'after bob turned it off ' + stamp;
  await say(alice, bob, resentText, 'plain');
  check('the stopped encrypted message was resent normally once, not left failed or duplicated',
    await alice.page.evaluate(`getBuf(${q(alice.cid)},_dmTarget(${q(bob.nick)})).filter(m=>m.text===${q(resentText)}).length===1&&
      !getBuf(${q(alice.cid)},_dmTarget(${q(bob.nick)})).some(m=>m.text===${q(resentText)}&&m.sendState==='failed')`));
  check('alice is told once why: bob keeps encryption off',
    await alice.page.evaluate(`getBuf(${q(alice.cid)},_dmTarget(${q(bob.nick)})).filter(m=>m.text===${q(`${bob.nick} keeps encryption off, so your messages to ${bob.nick} are sent normally.`)}).length===1`));
  await say(bob, alice, 'bob replies plainly ' + stamp, 'plain');
  check('bob, who turned it off, sees nothing about encryption in new messages', await bob.page.evaluate(`!document.querySelector('.modal-overlay.open,#e2e-fix-dialog,#e2e-id-dialog')`));
  check('alice sees no "not encrypted" warning for bob now', await noFlags(alice, bob));

  // 5. He turns it back on: his next message is encrypted, and alice's follow automatically.
  await toggle(bob, true);
  await say(bob, alice, 'bob is back on ' + stamp, 'encrypted');
  await waitFor(async () => !JSON.parse(await policyOf(alice)).plain.some(k => k.endsWith(':' + bob.nick.toLowerCase())), 'alice learns bob encrypts again');
  await say(alice, bob, 'encrypted again ' + stamp, 'encrypted');

  // 6. Across CryptIRC servers: erin turns encryption off. Her CryptIRC asks alice's to send
  // normally, but a notice can't prove it came from erin, so alice's verified chat stays
  // encrypted until alice chooses: one pop-up, Run "/encrypt off erin" (confirmed). Erin
  // still reads alice's message and is never asked anything.
  await toggle(erin, false);
  await alice.page.evaluate("document.getElementById('e2e-fix-dialog')?.remove()");
  await say(alice, erin, 'erin turned it off ' + stamp, 'encrypted');
  await waitFor(() => alice.page.evaluate("document.querySelector('#e2e-fix-dialog .modal-title')?.textContent||''"), 'alice is asked', 30000)
    .catch(async error => { console.log('MATRIX-SIGNAL', JSON.stringify({erinSent: erin.page.frames.filter(f => f.includes('e2e_peer_plain_signal')).length,
      aliceEvents: alice.ws.events.filter(e => e.type === 'e2e_peer_plain').slice(-2)})); throw error; });
  check('a "send normally" request from another CryptIRC server can\'t downgrade a verified chat by itself: alice is asked',
    await alice.page.evaluate(`document.querySelector('#e2e-fix-dialog .modal-title').textContent===${q(`🔧 ${erin.nick} may have turned encryption off`)}`));
  await alice.page.evaluate("document.querySelector('#e2e-fix-dialog .e2e-fix-run').click()");
  await waitFor(() => alice.page.evaluate("[...document.querySelectorAll('button')].some(b=>b.textContent==='Continue'&&b.offsetWidth)"), 'confirm sending normally');
  await alice.page.evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Continue'&&b.offsetWidth).click()");
  await waitFor(() => alice.page.evaluate(`E2E.state?.dm?.[_e2eDmKey(${q(erin.nick)},${q(alice.cid)})]?.on===0&&!_sendLock`), 'encryption with erin turned off');
  await say(alice, erin, 'now plain to erin ' + stamp, 'plain');
  await say(erin, alice, 'erin replies plainly ' + stamp, 'plain');
  check('erin is never asked about encryption', await erin.page.evaluate(`!document.querySelector('.modal-overlay.open,#e2e-fix-dialog,#e2e-id-dialog')`));
  check('alice sees no warnings for erin', await noFlags(alice, erin));

  // 7. Encrypting a chat on purpose with someone who keeps it off: the message is held,
  // the pop-up explains both sides with the commands, frank gets his steps automatically,
  // and Run "/encrypt off frank" (after confirming) lets it go out normally.
  const frankNotices = frank.ws.events.length;
  await compose(alice.page, alice.cid, frank.nick, '/encrypt on ' + frank.nick);
  await waitFor(() => alice.page.evaluate(`E2E.dmPolicy.explicit.some(k=>k.endsWith(':'+${q(frank.nick.toLowerCase())})||k===${q(frank.nick.toLowerCase())})`), 'chat with frank encrypted on purpose');
  await pause(1500);
  await alice.page.evaluate("document.getElementById('e2e-fix-dialog')?.remove()");
  const held = 'on purpose to frank ' + stamp;
  await compose(alice.page, alice.cid, frank.nick, held);
  await waitFor(() => alice.page.evaluate("!!document.getElementById('e2e-fix-dialog')"), 'the fix pop-up', 30000);
  const popup = await alice.page.evaluate(`({title:document.querySelector('#e2e-fix-dialog .modal-title').textContent,
    cmds:[...document.querySelectorAll('#e2e-fix-dialog .e2e-fix-cmd code')].map(e=>e.textContent)})`);
  console.log('MATRIX-POPUP', JSON.stringify(popup));
  check('the pop-up says frank can\'t receive encrypted messages yet and shows both people\'s commands',
    popup.title === `🔧 ${frank.nick} can't receive encrypted messages yet` && popup.cmds.includes('/encrypt off ' + frank.nick) && popup.cmds.includes('/encrypt enable'));
  check('the held message did not go out', !frank.ws.events.slice(frankNotices).some(e => e.type === 'irc_message' && e.text === held));
  await waitFor(() => frank.ws.events.slice(frankNotices).some(e => e.type === 'irc_message' && e.from === alice.nick &&
    /^CryptIRC: I want to send you encrypted private messages/.test(e.text)), 'frank gets his steps automatically');
  check('frank got his steps automatically', true);
  await alice.page.evaluate("document.querySelector('#e2e-fix-dialog .e2e-fix-run').click()");
  await waitFor(() => alice.page.evaluate("document.getElementById('custom-prompt-overlay')?.classList.contains('open')||!!document.querySelector('[data-confirm-ok],.confirm-ok')||[...document.querySelectorAll('button')].some(b=>b.textContent==='Continue'&&b.offsetWidth)"), 'confirm turning it off');
  await alice.page.evaluate("[...document.querySelectorAll('button')].find(b=>b.textContent==='Continue'&&b.offsetWidth).click()");
  await waitFor(() => alice.page.evaluate(`!E2E.dmPolicy.explicit.some(k=>k.endsWith(':'+${q(frank.nick.toLowerCase())})||k===${q(frank.nick.toLowerCase())})&&
    !E2E._pendingOn?.[_e2eDmKey(${q(frank.nick)},${q(alice.cid)})]&&!E2E._dmPolicyPending&&!_sendLock`), 'encrypting frank on purpose undone and settled');
  await say(alice, frank, 'normal to frank again ' + stamp, 'plain');

  // 8. A second device of alice that has not unlocked encryption: messages to people who keep
  // it off go out normally without asking her to unlock; to people with it on she is asked.
  const gina = await account('mg', base, hub, 'off');
  const alice2 = {...alice, page: await chromium('optin-' + alice.nick + '-second', base)};
  await signIn(alice2.page, alice.nick, null);
  await waitFor(() => alice2.page.evaluate('E2E._vaultUp===true&&E2E._krReceived&&!!E2E.dmPolicy&&!E2E.keyReady'), 'alice\'s locked device');
  await say(alice2, gina, 'from a locked device ' + stamp, 'plain');
  check('no unlock was asked for that', !await alice2.page.evaluate("document.getElementById('composer-encryption-status')?.classList.contains('show')||!!document.querySelector('#custom-prompt-overlay.open')"));
  await alice2.page.evaluate("document.getElementById('e2e-fix-dialog')?.remove()");
  await compose(alice2.page, alice2.cid, bob.nick, 'needs unlock ' + stamp);
  await waitFor(() => alice2.page.evaluate("document.getElementById('composer-encryption-status')?.classList.contains('show')||!!document.getElementById('e2e-fix-dialog')"), 'unlock asked for bob');
  check('to someone with encryption on, the locked device asks to unlock (Run /encrypt unlock)',
    await alice2.page.evaluate("!!document.getElementById('e2e-fix-dialog')&&[...document.querySelectorAll('#e2e-fix-dialog code')].some(c=>c.textContent==='/encrypt unlock')"));

  // 10. Sharing a file in a plain channel right after the web connection dropped and came
  // back (phones do this all the time): it uploads, whether encryption is off, on but
  // locked on this device, or on and unlocked. Nothing says the chat is encrypted.
  const channel = '#mfiles' + stamp.toLowerCase();
  for (const user of [carol, alice2, alice]) {
    await user.page.evaluate(`wsend({type:'join_channel',conn_id:${q(user.cid)},channel:${q(channel)},key:null})`);
    await pause(1500);
    await user.page.evaluate(`setActive(${q(user.cid)},${q(channel)})`);
    await user.page.evaluate('ws.close()');
    await waitFor(() => user.page.evaluate('_wsAuthed===true&&ws.readyState===1'), `${user.name} reconnected`, 90000);
    const result = await user.page.evaluate(`(async()=>{
      const toasts=[]; const realToast=showToast; showToast=m=>{toasts.push(String(m));};
      let posts=0; const realFetch=window.fetch;
      window.fetch=(url,opts)=>{ if(String(url).endsWith('/upload/init')&&opts?.method==='POST'){posts++;return Promise.resolve(new Response('{"error":"test"}',{status:403}));} return realFetch(url,opts); };
      const knownBefore=!!E2E._krReceived&&!E2E._resyncPending;
      try{ await uploadFile(new File(['hello'],'plain-after-reconnect.txt',{type:'text/plain'})); }
      finally{ window.fetch=realFetch; showToast=realToast; }
      return {posts,knownBefore,toasts};})()`);
    if (result.posts !== 1) console.log('MATRIX-UPLOAD', user.name, JSON.stringify(result));
    check(`${user.name} (${user === alice2 ? 'locked device' : user.mode}) can upload a file to a plain channel right after reconnecting`,
      result.posts === 1 && !result.toasts.some(t => /encrypt/i.test(t)));
  }

  // 9. Nothing above left a dialog or pop-up on anyone who keeps encryption off.
  for (const [u, p] of [[carol, alice], [frank, alice], [gina, alice], [dave, alice]])
    check(`${u.name} (encryption off) stayed free of encryption prompts`, await quiet(u, p));
  for (const u of [alice, bob, carol, erin, frank, gina, dave])
    check(`${u.name}'s page had no errors`, !(u.page.errors || []).length || (console.log('MATRIX-ERRORS', u.name, u.page.errors), false));
}
