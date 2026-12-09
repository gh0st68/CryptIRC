// Probe IRC servers: is it up, what does it advertise (NICKLEN, CHANNELLEN, caps, network)?
// One short registration per port. Usage: node probe.mjs <host> <port> [<port>…] → JSON lines.
import net from 'node:net';
import {randomBytes} from 'node:crypto';

const [host, ...ports] = process.argv.slice(2);
function probe(port) {
  return new Promise(resolve => {
    const out = {port: Number(port), up: false, isupport: {}, caps: [], version: null, servers: null};
    const nick = 'mp' + randomBytes(3).toString('hex');
    const s = net.createConnection(Number(port), host);
    let buf = '', done = false;
    const finish = () => { if (done) return; done = true; try { s.write('QUIT :probe\r\n'); } catch (_) {} s.destroy(); resolve(out); };
    const timer = setTimeout(finish, 25000);
    s.setEncoding('utf8');
    s.on('error', e => { out.error = e.code || e.message; clearTimeout(timer); finish(); });
    s.on('connect', () => { s.write(`CAP LS 302\r\nNICK ${nick}\r\nUSER ${nick} 0 * :matrix probe\r\n`); });
    s.on('data', d => {
      buf += d;
      const lines = buf.split('\r\n'); buf = lines.pop();
      for (const l of lines) {
        const p = l.split(' ');
        if (l.startsWith('PING ')) s.write('PONG ' + l.slice(5) + '\r\n');
        if (p[1] === 'CAP' && p[3] === 'LS') { out.caps.push(...l.slice(l.indexOf(' :', 4) + 2).split(' ').filter(Boolean)); if (p[4] !== '*') s.write('CAP END\r\n'); }
        if (p[1] === '001') out.up = true;
        if (p[1] === '004') out.version = p[4] || null;
        if (p[1] === '251') { const m = / on (\d+) servers?/i.exec(l); if (m) out.servers = Number(m[1]); }
        if (p[1] === '005') for (const t of p.slice(3)) { if (t.startsWith(':')) break; const [k, v] = t.split('='); out.isupport[k] = v ?? true; }
        if (p[1] === '376' || p[1] === '422') { clearTimeout(timer); finish(); }
        if (p[0] === 'ERROR') { out.error = l; clearTimeout(timer); finish(); }
      }
    });
  });
}
for (const r of await Promise.all(ports.map(async p => { const r = await probe(p); return r.up ? r : probe(p); }))) {
  const i = r.isupport;
  console.log(JSON.stringify({port: r.port, up: r.up, error: r.error || null, version: r.version, network: i.NETWORK || null,
    nicklen: Number(i.NICKLEN || i.MAXNICKLEN || 9), channellen: Number(i.CHANNELLEN || 50), linelen: Number(i.LINELEN || 512),
    callerid: !!(i.CALLERID || i.ACCEPT), servers: r.servers, caps: r.caps}));
}
