import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import os from 'node:os';
import {spawn} from 'node:child_process';

// R4FX-B: the browser's send queue and rows for long (f1) messages, in the real frontend in
// an isolated headless Chromium. No login, no IRC, no live data: the web socket is a stub
// that records frames, and server events are fed to handleEvent.
// Usage: node scripts/test-r4fx-B.mjs   (CRYPTIRC_TEST_STATIC=<dir> tests another static/)
const root=path.dirname(new URL(import.meta.url).pathname);
const staticRoot=process.env.CRYPTIRC_TEST_STATIC||path.resolve(root,'../static');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'cryptirc-r4fx-b-'));
const server=http.createServer(async(req,res)=>{
 try{
  const u=new URL(req.url,'http://localhost');
  if(u.pathname.endsWith('/auth/status')){res.setHeader('Content-Type','application/json');res.end(JSON.stringify({registration:'closed',captcha_enabled:false}));return;}
  const file=path.resolve(staticRoot,u.pathname.replace(/^\/cryptirc\//,'')||'index.html');
  if(!file.startsWith(staticRoot+'/')){res.writeHead(403).end();return;}
  let data=await fs.readFile(file);
  if(file.endsWith('/app.js')){
   const controls=await fs.readFile(path.join(staticRoot,'page-controls.js'),'utf8');
   const reactions=await fs.readFile(path.join(staticRoot,'reactions.js'),'utf8');
   data=Buffer.from((controls+'\n'+reactions+'\n'+data.toString()).replaceAll('__CRYPTIRC_VERSION__','test').replaceAll('__CRYPTIRC_BUILD__','test'));
  }
  res.setHeader('Content-Type',({'.html':'text/html','.js':'application/javascript','.svg':'image/svg+xml','.json':'application/json'})[path.extname(file)]||'application/octet-stream');res.end(data);
 }catch{res.writeHead(404).end();}
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const port=server.address().port;
const chrome=spawn(process.env.CHROMIUM||'/usr/bin/chromium',['--headless=new','--no-sandbox','--disable-gpu','--remote-debugging-port=0','--user-data-dir='+temp+'/profile','--no-first-run','about:blank'],{stdio:'ignore'});
chrome.on('error',e=>console.error('Chromium:',e.message));
const checks=[];const ok=(name,value)=>{checks.push({name,pass:!!value});console.log((value?'ok   ':'FAIL ')+name);};
try{
 let cdpPort;
 for(let n=0;n<100;n++){
  try{cdpPort=Number((await fs.readFile(temp+'/profile/DevToolsActivePort','utf8')).split('\n')[0]);break;}catch{await new Promise(r=>setTimeout(r,100));}
 }
 if(!cdpPort)throw new Error('Chromium did not start; set CHROMIUM to its executable path.');
 const targets=await (await fetch('http://127.0.0.1:'+cdpPort+'/json')).json();
 const socket=new WebSocket(targets.find(x=>x.type==='page').webSocketDebuggerUrl);
 await new Promise(r=>socket.onopen=r);
 let id=0;const pending=new Map(),errors=[];
 socket.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(m.error):p.resolve(m.result);}if(m.method==='Runtime.exceptionThrown') errors.push(m.params.exceptionDetails);};
 const send=(method,params={})=>new Promise((resolve,reject)=>{const n=++id;pending.set(n,{resolve,reject});socket.send(JSON.stringify({id:n,method,params}));});
 const ev=async(expression)=>{const r=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw new Error(JSON.stringify(r.exceptionDetails).slice(0,600));return r.result.value;};
 const sleep=ms=>new Promise(r=>setTimeout(r,ms));
 await send('Runtime.enable');await send('Page.enable');await send('Network.enable');
 await send('Network.setBypassServiceWorker',{bypass:true});
 await send('Network.setBlockedURLs',{urls:['https://*','wss://*']});
 // Two networks; the socket records frames; the E2E engine and the plaintext re-check are
 // stubbed (they are not what is tested here: the queue order and the rows are).
 const fixture=`(()=>{
  document.getElementById('auth-screen').style.display='none';
  ['boot-splash','vault-overlay'].forEach(id=>{const e=document.getElementById(id);if(e)e.remove();});
  document.getElementById('app').style.display='flex';
  currentUser='demo';
  networks.length=0;
  networks.push({config:{id:'dalnet',label:'DALnet',host:'irc.dal.test',port:6697,nickname:'ghost'},nick:'ghost',connected:true,registered:true,channels:[{name:'#slow',names:['ghost','bob'],topic:''}]});
  networks.push({config:{id:'libera',label:'Libera',host:'irc.libera.test',port:6697,nickname:'ghost'},nick:'ghost',connected:true,registered:true,channels:[{name:'#fast',names:['ghost','amy'],topic:''}]});
  setActive('dalnet','#slow');
  window.frames_=[];
  ws={readyState:1,send:s=>frames_.push(JSON.parse(s)),close(){}};
  _wsAuthed=true;
  _e2eEngineOk=()=>true; _queuedPlainVerdict=()=>'send'; e2eSignalOptOutKey=()=>null;
  window.sentRaw=()=>frames_.filter(f=>f.type==='send').map(f=>f.conn_id+' '+f.raw);
  window.row=(conn,target,text,extra)=>{const m={ts:Date.now()/1000|0,from:'ghost',text,kind:'privmsg',...(extra||{})};return m;};
  window.q=(conn,target,text,extra,wire)=>{const m=row(conn,target,text,extra);_queueChatSend({type:'send',conn_id:conn,raw:'PRIVMSG '+target+' :'+(wire||text)},m);addMessage(conn,target,m);return m;};
  window.flag=m=>{const c=networks.find(n=>getBuf(n.config.id,m._tgt).includes(m));if(c&&!isActive(c.config.id,m._tgt))setActive(c.config.id,m._tgt);const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r._msgRef===m);return r?{flag:r.querySelector('.msg-send-flag')?.textContent||'',title:r.title,restore:!!r.querySelector('[data-restore-unsent]')}:null;};
  return true;
 })()`;
 const load=async()=>{
  await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
  const previous=await ev('performance.timeOrigin');
  await send('Page.navigate',{url:'http://127.0.0.1:'+port+'/cryptirc/'});
  for(let i=0;i<80;i++){
   await sleep(100);
   if(await ev(`performance.timeOrigin!==${previous}&&document.readyState==='complete'&&document.getElementById('auth-screen')?.style.display==='flex'`)){await ev(fixture);await sleep(200);return;}
  }
  throw new Error('App did not finish its initial auth check');
 };
 const F1=(id,n)=>Array.from({length:n},(_,i)=>`[e2edm2]~f1.${id}.${i}.${n}.QUJDREVGR0hJSktMTU5PUA`).join(' ');
 const PSKF1=(id,n)=>Array.from({length:n},(_,i)=>`sd8~~f1.${id}.${i}.${n}.QUJDREVGR0hJSktMTU5PUA`).join(' ');

 // ── H1: a busy connection holds only its own lines ──
 await load();
 await ev(`_noteSendLane('dalnet',11,60000);
   window.d1=q('dalnet','#slow','reply one'); window.d2=q('dalnet','#slow','reply two'); window.l1=q('libera','#fast','hi there');`);
 await sleep(1200);
 let sent=await ev('sentRaw()');
 ok('H1: a line to an idle network goes out while another network sends a long message',sent.includes('libera PRIVMSG #fast :hi there'));
 ok('H1: the busy network\'s lines wait',!sent.some(s=>s.startsWith('dalnet')));
 // ── H2: held lines show it ──
 const held=await ev(`({s:d1.sendState,f:flag(d1),cid:frames_.find(f=>f.raw&&f.raw.endsWith('hi there'))?.client_id})`);
 ok('H2: a line held behind a long message is marked pending (⏳ queued)',held.s==='pending'&&/queued/.test(held.f?.flag||''));
 ok('H2: its title says it waits for the flood limit / long message',/flood limit/.test(held.f?.title||'')&&/in order/.test(held.f?.title||''));
 ok('send frames carry a client id (for the server\'s send-failed report)',typeof held.cid==='string'&&held.cid.length>8);
 // Closing / reloading asks while lines are queued.
 const prompt=await ev(`(()=>{const e=new Event('beforeunload',{cancelable:true});window.dispatchEvent(e);return e.defaultPrevented;})()`);
 ok('H2: closing or reloading the page asks while lines are still queued',prompt===true);
 // Order within the connection once the lane is free.
 await ev(`_noteSendLane('dalnet',0,0)`);
 await sleep(1600);
 sent=await ev('sentRaw()');
 const i1=sent.indexOf('dalnet PRIVMSG #slow :reply one'), i2=sent.indexOf('dalnet PRIVMSG #slow :reply two');
 ok('H1: the held lines go in their order once the lane is free',i1>=0&&i2>i1);
 ok('H2: a sent line is no longer pending',await ev(`!d1.sendState&&!d2.sendState&&!flag(d1).flag`));
 const prompt2=await ev(`(()=>{const e=new Event('beforeunload',{cancelable:true});window.dispatchEvent(e);return e.defaultPrevented;})()`);
 ok('H2: nothing queued: no question on close',prompt2===false);

 // ── M1: a long message shows "sending… k of n parts" while the server sends it ──
 await ev(`window.L=q('dalnet','#slow','a very long message …',{encrypted:true},${JSON.stringify(F1('AbCdEf01',3))})`);
 await sleep(700);
 let st=await ev(`({s:L.sendState,f:flag(L)})`);
 ok('M1: the long message shows "sending…" once handed to the server',st.s==='sending'&&/sending…/.test(st.f?.flag||''));
 await ev(`handleEvent({type:'irc_send_lane',conn_id:'dalnet',pending:2,eta_ms:12000})`);
 st=await ev(`({s:L.sendState,f:flag(L)})`);
 ok('M1: progress "1 of 3 parts, about 12 s left"',/1 of 3 parts, about 12 s left/.test(st.f?.flag||''));
 ok('M1: its title asks not to send it again',/do not send it again/.test(st.f?.title||''));
 await ev(`window.after=q('dalnet','#slow','after the long one')`);
 ok('H2: a line typed while it is sent is "⏳ queued" at once',await ev(`after.sendState==='pending'&&after.waitLane===true`));
 await ev(`handleEvent({type:'irc_send_lane',conn_id:'dalnet',pending:0,eta_ms:0})`);
 st=await ev(`({s:L.sendState,f:flag(L)})`);
 ok('M1: the state clears when the lane is empty',!st.s&&!st.f.flag);
 await sleep(1200);

 // ── M4: the IRC connection drops while it is being sent → not sent + Restore draft ──
 await ev(`window.L2=q('dalnet','#slow','second long message',{encrypted:true,_dmHistoryWire:${JSON.stringify(F1('ZyXwVu02',4))},_dmHistoryState:'ready'},${JSON.stringify(F1('ZyXwVu02',4))})`);
 await sleep(700);
 await ev(`handleEvent({type:'irc_send_lane',conn_id:'dalnet',pending:3,eta_ms:20000})`);
 await ev(`handleEvent({type:'disconnected',conn_id:'dalnet'})`);
 st=await ev(`({s:L2.sendState,f:flag(L2)})`);
 ok('M4: a connection drop during the lane marks the long message "not sent"',st.s==='failed'&&/not sent/.test(st.f?.flag||''));
 ok('M4: … with Restore draft',st.f?.restore===true);
 await ev(`handleEvent({type:'connected',conn_id:'dalnet'});networks[0].connected=true`);

 // ── M4: a late "No such nick" without a wire while it is sent → delivery unconfirmed ──
 await ev(`_sendLanes.clear()`);
 await ev(`window.L3=q('dalnet','#slow','third long message',{encrypted:true},${JSON.stringify(F1('QwErTy03',3))})`);
 await sleep(700);
 await ev(`handleEvent({type:'irc_send_lane',conn_id:'dalnet',pending:2,eta_ms:9000})`);
 await ev(`handleEvent({type:'irc_delivery_warning',conn_id:'dalnet',target:'#slow',text:'The recipient is not online or their nickname has changed. Delivery of your recent encrypted message is unconfirmed. Check before resending.'})`);
 st=await ev(`({s:L3.sendState,f:flag(L3)})`);
 ok('M4: a late refusal for the target marks the long message "delivery unconfirmed"',st.s==='unconfirmed'&&/unconfirmed/.test(st.f?.flag||'')&&/not online/.test(st.f?.title||''));
 await ev(`handleEvent({type:'irc_send_lane',conn_id:'dalnet',pending:0,eta_ms:0})`);

 // ── M4: the server's unsent wire for a shared-key long message (no echo record any more) ──
 const pw=PSKF1('PsKfrag4',3);
 await ev(`window.P=row('dalnet','#slow','shared-key long text',{encrypted:true,_pskHistoryWire:${JSON.stringify(pw)},_pskHistoryState:'ready',ts:(Date.now()/1000|0)-400});addMessage('dalnet','#slow',P);P._pskHistoryState='ready';`);
 await ev(`handleEvent({type:'irc_delivery_warning',conn_id:'dalnet',target:'#slow',unsent_wire:${JSON.stringify(pw)},text:'The IRC connection dropped while a long encrypted message was being sent.'})`);
 st=await ev(`({s:P.sendState,f:flag(P)})`);
 ok('M4: a shared-key long message named by the server (unsent_wire) is marked not sent, minutes later',st.s==='failed'&&st.f?.restore===true);

 // ── send_failed (the server's new report) by client id; wording plain vs encrypted ──
 await ev(`_sendLanes.clear()`);
 await ev(`window.L4=q('dalnet','#slow','fourth long message',{encrypted:true,_dmHistoryWire:${JSON.stringify(F1('SeNdFl05',3))},_dmHistoryState:'ready'},${JSON.stringify(F1('SeNdFl05',3))});`);
 await sleep(700);
 const cid=await ev(`frames_.filter(f=>f.raw&&f.raw.includes('SeNdFl05')).map(f=>f.client_id)[0]`);
 await ev(`handleEvent({type:'send_failed',conn_id:'dalnet',target:'#slow',client_id:${JSON.stringify(cid)},reason:'the IRC connection dropped while it was being sent'})`);
 await sleep(100);
 st=await ev(`({s:L4.sendState,f:flag(L4),sys:getBuf('dalnet','#slow').filter(m=>m.kind==='error').map(m=>m.text).pop()})`);
 ok('send_failed: the row (found by its client id) is "not sent" with Restore draft',st.s==='failed'&&st.f?.restore===true);
 ok('send_failed: encrypted wording',/encrypted message was not fully sent/.test(st.sys||'')&&/incomplete/.test(st.sys||''));
 const longPlain='plain '.repeat(80);
 await ev(`window.PL=q('libera','#fast',${JSON.stringify(longPlain)})`);
 await sleep(700);
 await ev(`handleEvent({type:'e2e_send_failed',conn_id:'libera',target:'#fast',unsent_wire:${JSON.stringify(longPlain)},kind:'plain'})`);
 await sleep(100);
 st=await ev(`({s:PL.sendState,f:flag(PL),sys:getBuf('libera','#fast').filter(m=>m.kind==='error').map(m=>m.text).pop()})`);
 ok('send_failed: a long plain line (found by its text) is "not sent" with Restore draft',st.s==='failed'&&st.f?.restore===true);
 ok('send_failed: plain wording (not "encrypted")',/Your message was not fully sent/.test(st.sys||'')&&!/encrypted/.test(st.sys||''));

 // ── H2: a line refused by the server after it waited → not sent + Restore draft ──
 await ev(`_sendLanes.clear(); _noteSendLane('libera',1,1500); window.R=q('libera','#fast','held then refused'); R.ts-=60; /* typed a minute ago, held since */`);
 await sleep(400);
 ok('H2: held behind the flood limit: pending',await ev(`R.sendState==='pending'`));
 await sleep(2200);
 const before=await ev(`R.ts`);
 await ev(`handleEvent({type:'error',message:'Message too long (900 bytes; at most 510). Nothing was sent.'})`);
 st=await ev(`({s:R.sendState,f:flag(R)})`);
 ok('H2: a refused line that had waited is marked not sent, with Restore draft',st.s==='failed'&&st.f?.restore===true&&before>0);

 const section=async(name,fn)=>{try{await fn();}catch(e){ok(name+' (threw: '+String(e.message||e).slice(0,160)+')',false);}};
 await section('M2',async()=>{
 // ── M2: a stale lane after a socket reconnect is not held for minutes; lane from state ──
 await ev(`_noteSendLane('dalnet',9,120000); _capSendLanes(300)`);
 await sleep(700);
 ok('M2: after a web-socket reconnect a remembered lane holds a few seconds at most',await ev(`!_sendLaneBusy('dalnet')`));
 await ev(`_noteStateSendLane({config:{id:'dalnet'},connected:true,send_lane:{pending:4,eta_ms:20000}})`);
 ok('M2: the lane in the network state holds that connection',await ev(`_sendLaneBusy('dalnet')&&!_sendLaneBusy('libera')`));
 await ev(`_noteSendLane('dalnet',0,0)`);
 ok('M2: a reaction waiting behind a long message says so',(await fs.readFile(path.join(staticRoot,'reactions.js'),'utf8')).includes('a long message on this network is still being sent'));

 });
 await section('L1',async()=>{
 // ── L1: a long message keeps the time of its first part and the place it arrived ──
 const order=await ev(`(async()=>{
   const t=(Date.now()/1000|0)-1000, conn='libera', target='#order';
   addMessage(conn,target,{id:9001,ts:t+100,from:'amy',text:'A',kind:'privmsg'});
   addMessage(conn,target,{id:9002,ts:t+160,from:'amy',text:'B',kind:'privmsg'});
   addMessage(conn,target,{id:9003,ts:t+90,from:'bob',text:'LONG',kind:'privmsg',encrypted:true,_dmHistoryWire:${JSON.stringify(F1('OrDeRr06',3))}});
   await appendSyncLines(conn,target,[{id:9004,ts:t+120,from:'amy',text:'C',kind:'privmsg'}]);
   const live=getBuf(conn,target).map(m=>m.text).join(',');
   const lines=[{id:1,ts:t+100,text:'A'},{id:2,ts:t+160,text:'B'},{id:3,ts:t+90,text:'LONG',_dmHistoryWire:${JSON.stringify(F1('OrDeRr06',3))}},{id:4,ts:t+170,text:'D'}];
   if(typeof _keepFragOrder==='function') _keepFragOrder(lines);
   const hist=lines.slice().sort((a,b)=>(a._ord??a.ts)-(b._ord??b.ts)).map(l=>l.text).join(',');
   return {live,hist,ts:getBuf(conn,target).find(m=>m.text==='LONG').ts-t};
 })()`).catch(e=>({err:String(e).slice(0,300)}));
 ok('L1: a later history merge keeps the long message where it arrived (after B)',/B,LONG|B,C?,?LONG/.test(order.live||'')&&!/^LONG/.test(order.live||'')&&order.live.indexOf('LONG')>order.live.indexOf('B'));
 ok('L1: after a reload (log order) it stays after the lines logged before it',order.hist==='A,B,LONG,D');
 ok('L1: it keeps its first part\'s time',order.ts===90);

 });
 // ── L2: the size limit is stated ──
 const tooLong=await ev(`(()=>{try{_e2ePlan('x'.repeat(40000),'dm',300);return '';}catch(e){return e.message;}})()`);
 ok('L2: a too-long message says how much fits and that the text is kept',/at most about \d+ bytes \(64 IRC lines\)/.test(tooLong)&&/still in the input box/.test(tooLong));

 await section('H2 (closed page)',async()=>{
 // ── H2: lines a closed page could not send are marked "not sent" when it opens again ──
 // FBL-6-5: the text of a plain line is kept only when its chat is known not to be encrypted (this
 // fixture has no account server, so the page is told that the list of encrypted chats arrived).
 await ev(`_sendLanes.clear(); _prepareUnsentUser(); E2E._krReceived=true;`);
 await sleep(200);
 await ev(`_noteSendLane('libera',5,60000); window.U1=q('libera','#fast','typed before closing'); window.U2=q('libera','#fast','secret',{encrypted:true},'[e2edm2]eyJ4IjoxfQ');`);
 await ev(`window.dispatchEvent(new Event('pagehide'))`);
 const rec=await ev(`sessionStorage.getItem('cryptirc_unsent_queue')`);
 ok('H2: the record of queued lines keeps plain text but never an encrypted line\'s text',!!rec&&rec.includes('typed before closing')&&!rec.includes('secret')&&!rec.includes('demo'));
 await load();   // the "reload"
 await ev(`networks[1].channels.push({name:'#fast',names:[],topic:''}); _prepareUnsentUser();`);
 await ev(`_restoreUnsentQueue()`);
 await sleep(200);
 const restored=await ev(`(()=>{setActive('libera','#fast');const b=getBuf('libera','#fast');const p=b.find(m=>m.text==='typed before closing');const e=b.find(m=>m.encrypted&&m.sendState==='failed');return {p:p?.sendState,pr:p?flag(p)?.restore:false,e:!!e,et:e?.text||'',sys:b.some(m=>m.kind==='error'&&/NOT sent/.test(m.text))};})()`);
 ok('H2: after reopening, the plain line is "not sent" with Restore draft',restored.p==='failed'&&restored.pr===true);
 ok('H2: … the encrypted one is named (without text) as not sent',restored.e&&!/secret/.test(restored.et));
 ok('H2: … and the conversation says why',restored.sys);
 });
 ok('no runtime exceptions',errors.length===0);
 if(errors.length) console.error(JSON.stringify(errors.slice(0,3)).slice(0,1500));
 const result={passed:checks.filter(x=>x.pass).length,total:checks.length,failed:checks.filter(x=>!x.pass).map(x=>x.name)};
 console.log(JSON.stringify(result));socket.close();if(result.failed.length)process.exitCode=1;
}finally{chrome.kill();await new Promise(resolve=>server.close(resolve));await fs.rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
