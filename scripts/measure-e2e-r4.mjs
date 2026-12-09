// R4: characters per IRC line and lines per message, before (0.5.48: v3 pieces, each a
// separately encrypted message) and after (f1: encrypted once, split), for Signal DMs and
// shared-key channel messages. Offline (node vm, the shipped e2e.js; the 0.5.48 engine is
// passed as the first argument). Fragment counts are the real ones (actual encryption).
// Usage: node scripts/measure-e2e-r4.mjs <old e2e.js> [new e2e.js]
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const OLD = readFileSync(process.argv[2], 'utf8');
const NEW = readFileSync(process.argv[3] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const words = 'Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat. ';
const textOf = n => words.repeat(Math.ceil(n / words.length)).slice(0, n);
function engine(src, nick) {
  const ctx = vm.createContext({ crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, console, structuredClone,
    setTimeout: () => 0, clearTimeout: () => {}, getNick: () => nick, wsend: () => true, sysMsg: () => {} });
  ctx.window = ctx;
  vm.runInContext(src, ctx);
  return code => vm.runInContext(code, ctx);
}
const rows = [];
for (const nickLen of [9, 30]) {
  const nick = 'n'.repeat(nickLen);
  for (const [kind, target] of [['dm', 'p'.repeat(nickLen)], ['psk', '#' + 'c'.repeat(49)]]) {
    const old = engine(OLD, nick), now = engine(NEW, nick);
    const oldBudget = old(`_e2eWireBudget(${JSON.stringify(target)}, ${JSON.stringify(NET)})`);
    const worst = now(`_e2eWireBudget(${JSON.stringify(target)}, ${JSON.stringify(NET)})`);
    now(`e2eNoteSelfUserhost(${JSON.stringify(NET)}, 30)`);
    const learned = now(`_e2eWireBudget(${JSON.stringify(target)}, ${JSON.stringify(NET)})`);
    for (const n of [100, 370, 1000, 3000]) {
      const t = JSON.stringify(textOf(n));
      const before = old(`_e2ePieces(${t}, '${kind}', ${oldBudget}).length`);
      // Text bytes on IRC (all lines): 0.5.48 = each piece's exact wire; f1 = the fragments.
      const beforeBytes = old(`_e2ePieces(${t}, '${kind}', ${oldBudget}).reduce((a, p, i, all) =>
        a + _e2eWireLen('${kind}', _e2eUtf8len(p), all.length > 1 ? 2 : 0), 0)`);
      const afterBytes = now(`(p => p.mode === 'v2' ? _e2eWireLen('${kind}', _e2eUtf8len(${t}), 0) :
        p.n * _e2eFragFrame('${kind}') + Math.ceil(_e2eFragMsgBound('${kind}', _e2eUtf8len(${t})) * 4 / 3))(_e2ePlan(${t}, '${kind}', ${learned}))`);
      const plan = b => now(`(p => p.mode === 'v2' ? 1 : p.n)(_e2ePlan(${t}, '${kind}', ${b}))`);
      const a1 = plan(worst), a2 = plan(learned);
      rows.push({ kind: kind === 'dm' ? 'Signal DM' : 'shared-key #chan(50)', nick: nickLen, chars: n,
        before_lines: before, before_cpl: Math.round(n / before), after_worst_lines: a1, after_worst_cpl: Math.round(n / a1),
        after_learned_lines: a2, after_learned_cpl: Math.round(n / a2), beforeBytes, afterBytes });
    }
  }
}
console.log('| message | nick | chars | before: lines | before: chars/line | after (user@host unknown): lines | chars/line | after (learned 30-byte user@host): lines | chars/line | IRC text bytes before → after |');
console.log('|---|---|---|---|---|---|---|---|---|---|');
for (const r of rows) console.log(`| ${r.kind} | ${r.nick} | ${r.chars} | ${r.before_lines} | ${r.before_cpl} | ${r.after_worst_lines} | ${r.after_worst_cpl} | ${r.after_learned_lines} | ${r.after_learned_cpl} | ${r.beforeBytes} → ${r.afterBytes} |`);
