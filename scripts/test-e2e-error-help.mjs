// UI copy and the real legacy-live refusal branch; disposable data, no IRC.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';
const source = readFileSync(new URL('../static/e2e.js', import.meta.url), 'utf8');
const app = readFileSync(new URL('../static/app.js', import.meta.url), 'utf8');
const ctx = vm.createContext({atob, btoa, Uint8Array, E2E:{_lockGen:0,_chanKeyGen:{},channelKeys:{room:{}}},
  _e2eDmNick:s=>s, _e2eDmScope:()=>null, _e2eUser:()=>'', base64ToBytes:s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0))});
// R4: channelDecryptEx recognises f1 fragment groups (e2eIsFragText) before parsing.
for (const name of ['channelDecryptEx','_e2ePskTrusted','_e2ePskShown','e2eIsFragText']) {
  const start = source.search(new RegExp(`^(?:async )?function ${name}\\(`,'m'));
  assert.notEqual(start,-1,name);
  vm.runInContext(source.slice(start,source.indexOf('\n}',start)+2),ctx);
}
vm.runInContext(source.match(/^const E2E_CHAN_PREFIX\s*=.*$/m)[0],ctx);
vm.runInContext(source.match(/^const E2E_REACTION_PSK_PREFIX\s*=.*$/m)[0],ctx);
test('live v1 is withheld with sender-specific upgrade steps, not a password diagnosis', async()=>{
  const wire = vm.runInContext('E2E_CHAN_PREFIX',ctx)+btoa(JSON.stringify({v:1,n:btoa('n'.repeat(12)),c:btoa('c'.repeat(16))}));
  const result = await ctx.channelDecryptEx('room',wire,'alice',{live:true,conn_id:'lab'});
  assert.equal(result.oldFormat,true);
  assert.equal(result.pt,undefined);
  const text = ctx._e2ePskShown(result,'alice');
  assert.match(text,/older format/);
  assert.match(text,/sender of this message/);
  assert.match(text,/both.*compatible/i);
  assert.match(text,/original.*new encrypted message/i);
  assert.match(text,/Encryption.*Troubleshooting/);
  assert.match(text,/When a compatible release is published/);
  assert.match(text,/displayed sender is unverified/);
  assert.doesNotMatch(text,/wrong passphrase|incorrect password/i);
});
test('authentication refusal is not presented as proof of impersonation or wrong password',()=>{
  assert.match(ctx._e2ePskShown({authFailed:true},'alice'),/authentication failed/i);
  // Preserve both message fragments used by the live/history integration checks.
  assert.match(ctx._e2ePskShown({authFailed:true},'alice'),/Shared-key message could not be opened/);
  assert.match(ctx._e2ePskShown({authFailed:true},'alice'),/Check the shared key and IRC conversation/);
  assert.match(ctx._e2ePskShown({bad:true},'alice'),/could not be authenticated/i);
  assert.doesNotMatch(ctx._e2ePskShown({bad:true},'alice'),/not sent by|re-sent under/i);
  assert.equal(ctx._e2ePskShown({pt:'disposable plaintext'},'alice'),'disposable plaintext');
  assert.match(ctx._e2ePskShown({pending:true},'alice'),/Waiting for the IRC network/);
});
test('troubleshooting is available from locked and unlocked panels with safe actionable steps',()=>{
  const start = source.indexOf('function e2eAppendTroubleshooting(');
  assert.notEqual(start,-1,'help renderer exists');
  const element = tag=>({tag,children:[],appendChild(child){this.children.push(child);},textContent:''});
  ctx.document={createElement:element};
  vm.runInContext(source.slice(start,source.indexOf('\n}',start)+2),ctx);
  const body=element('div');
  ctx.e2eAppendTroubleshooting(body);
  const help=body.children[0];
  assert.equal(help.tag,'details');
  assert.equal(help.children[0].tag,'summary');
  assert.equal(help.children[0].textContent,'Troubleshooting');
  const text=help.children.map(el=>el.textContent).join('\n');
  for(const expected of [/Locked on this device/,/Missing or incorrect passphrase/,/Older message format/,/Identity or trust warning/,/Delivery or connection failure/,
    /sender of the unreadable message/,/server operator/,/documented web-only deployment/i,/embedded web assets/,/iPhone.*Safari/,
    /published compatible release/,/public fetch.*does not make.*candidate available/i,/CryptIRC IRC core.*irc_core/,
    /do not stop or restart it/i,/If this served build offers Unlock encrypted chats/,
    /Electron.*server/i,/both.*compatible/i,/original text.*new encrypted message/i,/does not guarantee.*history/i,
    /lock icon.*not.*decrypted/i,/Never share.*passphrase/i,/Do not.*wipe/i]) assert.match(text,expected);
  const panelStart=app.indexOf('function showEncryptPanel(){');
  const panel=app.slice(panelStart,app.indexOf('\nfunction closeEncryptPanel',panelStart));
  // Execute the real locked and unlocked status-window paths. No key/network operations.
  for(const ready of [false,true]) {
    const b=element('div');
    Object.assign(ctx,{window:{E2E:{keyReady:ready}},E2E:{keyReady:ready,identityReady:true},active:null,
      _bindEncryptDelegation:()=>{},_overlayOpen:()=>{},closeEncryptPanel:()=>{}});
    ctx.document={createElement:element,getElementById:id=>id==='encrypt-panel-body'?b:{classList:{add(){}},textContent:''}};
    vm.runInContext(panel,ctx);
    ctx.showEncryptPanel();
    assert.equal(b.children.filter(el=>el.tag==='details').length,1,`help visible when keyReady=${ready}`);
  }
});
