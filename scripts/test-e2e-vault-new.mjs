// First sign-in: an account without a vault gets "Create your vault passphrase" (typed twice,
// with the rule for a new one) instead of "Unlock Vault", because its first unlock creates the
// vault with whatever passphrase it is given. Loads the real app.js functions into a vm; no servers.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const APP = readFileSync(new URL('../static/app.js', import.meta.url), 'utf8');
const HTML = readFileSync(new URL('../static/index.html', import.meta.url), 'utf8');
const RUST = readFileSync(new URL('../src/main.rs', import.meta.url), 'utf8');
function fn(name) {
  const m = new RegExp('\\n((?:async )?function ' + name + '\\([^]*?\\n\\})\\n').exec(APP);
  assert.ok(m, 'app.js has ' + name);
  return m[1];
}
const line = re => { const m = re.exec(APP); assert.ok(m, String(re)); return m[0]; };
function el(props = {}) {
  return { value: '', textContent: '', innerHTML: '', placeholder: '', autocomplete: '', hidden: false, ...props,
    querySelector(sel) { return this.children?.[sel] || null; } };
}
function page() {
  const els = {
    'vault-title': el({ textContent: '🔐 Unlock Vault' }), 'vault-sub': el({ innerHTML: 'Enter your vault passphrase …' }),
    'vault-pass-label': el({ textContent: 'Passphrase' }), 'vault-pass': el({ placeholder: 'Enter passphrase…', autocomplete: 'current-password' }),
    'vault-pass2-field': el({ hidden: true }), 'vault-pass2': el(), 'vault-err': el(), 'vault-submit': el({ textContent: 'Unlock' }),
    'vault-unlock-banner': el({ children: { span: el({ textContent: 'Unlock the vault to use saved connections and history.' }), button: el({ textContent: 'Unlock vault' }) } }),
  };
  const sent = [], http = { insecure: false, acked: true };
  const ctx = vm.createContext({
    document: { getElementById: id => els[id] || null }, location: { host: 'chat.example.org' },
    _httpAcked: () => http.acked, insecureTransport: () => http.insecure, _noteHttpAck: () => { http.acked = true; },
    e2eNotePassphrase() {}, e2eOnVaultError() {},
    wsend: m => { sent.push(JSON.parse(JSON.stringify(m))); return true; }, window: {}, Date,
    _vaultUnlockForEncryption: false, _deviceLocked: false, _devLockFlag: () => false,
  });
  vm.runInContext([line(/^const VAULT_PASSPHRASE_MIN=.*$/m), line(/^const _VAULT_COMMON_PASSPHRASES=.*$/m),
    line(/^let _vaultIsNew=false, _vaultUnlockTexts=null;$/m), fn('vaultPassphraseProblem'), fn('_applyVaultMode'), fn('doUnlock'),
    fn('_onVaultNewEvent'), fn('_vaultModeExists'), fn('_vaultErrorText'),
    'var _devUnlockPending = 0, _httpUnlockWarned = false, _vaultWeakTyped = "", currentUser = "alice";'].join('\n'), ctx);
  return { ctx, els, sent, http, set: v => vm.runInContext('_vaultIsNew=' + v + ';_applyVaultMode();', ctx),
    isNew: () => vm.runInContext('_vaultIsNew', ctx) };
}

test('the page has the confirm field and names the parts the create mode changes', () => {
  for (const id of ['vault-title', 'vault-sub', 'vault-pass-label', 'vault-pass2-field', 'vault-pass2', 'vault-submit'])
    assert.match(HTML, new RegExp('id="' + id + '"'), id);
  assert.match(HTML, /<div class="auth-field" id="vault-pass2-field" hidden>/, 'hidden unless the vault is new');
});

test('the server says at every locked sign-in whether the vault exists, and after a failed unlock whether it still does not', () => {
  assert.match(RUST, /VaultNew\s+\{ new: bool \}/);
  assert.match(RUST, /if !vault_unlocked \{\n\s+let new = state\.crypto\.vault_is_new\(&username\)\.await;[\s\S]{0,120}ServerEvent::VaultNew \{ new \}/);
  assert.match(RUST, /Err\(e\) => send_self\(ServerEvent::VaultError \{ message: unlock_error_message\(&e\), vault_new: state\.crypto\.vault_is_new\(username\)\.await \}\)/);
  assert.match(RUST, /VaultError \{ message: "Too many unlock attempts — try again shortly"\.into\(\), vault_new: state\.crypto\.vault_is_new\(username\)\.await \}/);
  // The page: the mode comes from the server's word, not from a reset on auth_ok (no gap
  // in which one unconfirmed passphrase could be sent), and every "the vault exists" path
  // leaves create mode.
  assert.match(APP, /case 'vault_new': if\(typeof _onVaultNewEvent==='function'\) _onVaultNewEvent\(ev\); break;/);
  const authOk = APP.slice(APP.indexOf("    case 'auth_ok':"), APP.indexOf("    case 'auth_ok':") + 2500);
  assert.doesNotMatch(authOk.slice(0, authOk.indexOf('\n    case ', 10)), /_vaultIsNew|_vaultModeExists/);
  const exists = "if(typeof _vaultModeExists==='function') _vaultModeExists();";
  assert.ok(APP.slice(APP.indexOf("    case 'vault_unlocked': {"), APP.indexOf("    case 'vault_unlocked': {") + 200).includes(exists), 'vault_unlocked');
  assert.ok(/const _wasLocked=_vaultNeedsUnlock\|\|_vo\.classList\.contains\('show'\);\n\s+if\(typeof _vaultModeExists==='function'\) _vaultModeExists\(\);/.test(APP), 'state: unlocked elsewhere');
  assert.ok(fn('_onVaultLocked').includes(exists), 'locked');
  // The confirm field is emptied wherever the passphrase field is.
  assert.match(fn('_showVaultLockedUi'), /const vp2=document\.getElementById\('vault-pass2'\); if\(vp2\) vp2\.value='';/);
  assert.match(fn('deferVaultUnlock'), /const vp2=document\.getElementById\('vault-pass2'\); if\(vp2\) vp2\.value='';/);
});

test('mode events: vault_new {new}, a refused create, a vault created elsewhere', () => {
  const p = page();
  p.ctx._onVaultNewEvent({ new: true });
  assert.equal(p.isNew(), true); assert.equal(p.els['vault-submit'].textContent, 'Create vault');
  p.ctx._onVaultNewEvent({ new: false });
  assert.equal(p.isNew(), false); assert.equal(p.els['vault-submit'].textContent, 'Unlock');
  // A create that failed for another reason (disk, weak, rate limit): the server says the
  // account still has no vault, so the screen stays on create and shows the error itself.
  p.ctx._onVaultNewEvent({ new: true });
  for (const message of ['Incorrect passphrase', 'Too many unlock attempts — try again shortly', 'The vault passphrase is too short'])
    assert.equal(p.ctx._vaultErrorText({ message, vault_new: true }), message);
  assert.equal(p.isNew(), true); assert.equal(p.els['vault-pass2-field'].hidden, false);
  // Without vault_new the vault exists by now (created in another tab or on another device).
  assert.match(p.ctx._vaultErrorText({ message: 'Incorrect passphrase' }), /already created, perhaps in another tab or on another device/);
  assert.equal(p.isNew(), false); assert.equal(p.els['vault-pass2-field'].hidden, true);
  // In unlock mode errors are shown as they are.
  assert.equal(p.ctx._vaultErrorText({ message: 'Incorrect passphrase' }), 'Incorrect passphrase');
  // Opened or locked elsewhere: "Unlock".
  p.ctx._onVaultNewEvent({ new: true }); p.ctx._vaultModeExists();
  assert.equal(p.isNew(), false); assert.equal(p.els['vault-title'].textContent, '🔐 Unlock Vault');
});

test('plain http://: the second press after the warning still sends the confirmed passphrase', async () => {
  const p = page();
  p.set(true); p.http.insecure = true; p.http.acked = false;
  p.els['vault-pass'].value = p.els['vault-pass2'].value = 'blue table forty seven';
  await p.ctx.doUnlock();
  assert.deepEqual(p.sent, []);
  assert.match(p.els['vault-err'].textContent, /not encrypted/);
  assert.equal(p.els['vault-pass2'].value, 'blue table forty seven', 'the confirmation was emptied by the warning');
  await p.ctx.doUnlock();
  assert.deepEqual(p.sent, [{ type: 'unlock_vault', passphrase: 'blue table forty seven' }]);
  assert.equal(p.els['vault-pass'].value + p.els['vault-pass2'].value, '');
});

test('create mode: says what the passphrase is for, asks for it twice, and goes back to "unlock" afterwards', () => {
  const p = page();
  p.set(true);
  assert.equal(p.els['vault-title'].textContent, '🔐 Create your vault passphrase');
  assert.match(p.els['vault-sub'].innerHTML, /first sign-in/);
  assert.match(p.els['vault-sub'].innerHTML, /can be the same as your login password, but a different one is safer/);
  assert.match(p.els['vault-sub'].innerHTML, /stays the same when your login password is changed or reset/);
  assert.match(p.els['vault-sub'].innerHTML, /can’t recover it/);
  assert.match(p.els['vault-sub'].innerHTML, /at least 10 characters/);
  assert.equal(p.els['vault-pass2-field'].hidden, false);
  assert.equal(p.els['vault-submit'].textContent, 'Create vault');
  assert.equal(p.els['vault-pass'].autocomplete, 'new-password');
  assert.equal(p.els['vault-unlock-banner'].children.button.textContent, 'Set up vault');
  p.set(false);
  assert.equal(p.els['vault-title'].textContent, '🔐 Unlock Vault');
  assert.equal(p.els['vault-sub'].innerHTML, 'Enter your vault passphrase …');
  assert.equal(p.els['vault-pass2-field'].hidden, true);
  assert.equal(p.els['vault-submit'].textContent, 'Unlock');
  assert.equal(p.els['vault-pass'].autocomplete, 'current-password');
  assert.equal(p.els['vault-unlock-banner'].children.button.textContent, 'Unlock vault');
});

test('create mode: a typo or a weak passphrase never reaches the server; the same strong one twice does', async () => {
  const p = page();
  p.set(true);
  p.els['vault-pass'].value = 'blue table forty seven'; p.els['vault-pass2'].value = 'blue table forty seveb';
  await p.ctx.doUnlock();
  assert.deepEqual(p.sent, [], 'a mistyped confirmation was sent');
  assert.match(p.els['vault-err'].textContent, /don’t match/);
  p.els['vault-pass'].value = 'short'; p.els['vault-pass2'].value = 'short';
  await p.ctx.doUnlock();
  assert.deepEqual(p.sent, [], 'a weak new passphrase was sent');
  assert.match(p.els['vault-err'].textContent, /at least 10 characters/);
  p.els['vault-pass'].value = 'blue table forty seven'; p.els['vault-pass2'].value = 'blue table forty seven';
  await p.ctx.doUnlock();
  assert.deepEqual(p.sent, [{ type: 'unlock_vault', passphrase: 'blue table forty seven' }]);
  assert.equal(p.els['vault-pass'].value, '', 'the passphrase stays in no field');
  assert.equal(p.els['vault-pass2'].value, '');
});

test('unlock mode: an existing vault opens as before (no confirmation, even a weak old passphrase)', async () => {
  const p = page();
  p.els['vault-pass'].value = 'pw';
  await p.ctx.doUnlock();
  assert.deepEqual(p.sent, [{ type: 'unlock_vault', passphrase: 'pw' }]);
});
