# Build static/emoji-data.js from Unicode's emoji-test.txt 14.0 (https://unicode.org/Public/emoji/14.0/emoji-test.txt): fully-qualified emoji,
# no skin-tone variants (a tone flag says the simple "insert tone after the first code point"
# rule produces all five), grouped as Unicode groups them.
import re, json, sys
src, dst = sys.argv[1], sys.argv[2]
TONES = ['1F3FB','1F3FC','1F3FD','1F3FE','1F3FF']
GROUPS = {'Smileys & Emotion':('Smileys','😀'),'People & Body':('People','👋'),'Animals & Nature':('Nature','🐻'),
          'Food & Drink':('Food','🍔'),'Travel & Places':('Travel','✈️'),'Activities':('Activities','⚽'),
          'Objects':('Objects','💡'),'Symbols':('Symbols','❤️'),'Flags':('Flags','🏁')}
order = list(GROUPS)
group = None; base = []; variants = set()
for line in open(src, encoding='utf-8'):
    m = re.match(r'# group: (.*)', line)
    if m: group = m.group(1).strip(); continue
    m = re.match(r'^([0-9A-F ]+?)\s*;\s*fully-qualified\s*#\s*(\S+)\s+E[\d.]+\s+(.*)$', line.rstrip('\n'))
    if not m or group not in GROUPS: continue
    cps, name = m.group(1).split(), m.group(3).strip()
    if any(t in cps for t in TONES):
        variants.add(' '.join(cps)); continue
    base.append((cps, name, order.index(group)))
def tone(cps, t):
    rest = cps[1:]
    if rest[:1] == ['FE0F']: rest = rest[1:]
    return [cps[0], t] + rest
out = []
for cps, name, g in base:
    flag = 1 if all(' '.join(tone(cps, t)) in variants for t in TONES) else 0
    e = ''.join(chr(int(c, 16)) for c in cps)
    name = re.sub(r'^flag: ', 'flag ', name)
    out.append([e, name, g] + ([1] if flag else []))
groups = [[GROUPS[k][0], GROUPS[k][1]] for k in order]
js = ('// Generated from Unicode emoji-test.txt 14.0 (scripts/gen-emoji-data.py emoji-test.txt static/emoji-data.js). Do not edit.\n'
      '// [emoji, CLDR name, group index, 1 if it takes a skin tone (inserted after its first code point)]\n'
      'window.CRYPTIRC_EMOJI_DATA=' + json.dumps({'groups': groups, 'emoji': out}, ensure_ascii=False, separators=(',', ':')) + ';\n')
open(dst, 'w', encoding='utf-8').write(js)
print(len(out), 'emoji;', sum(1 for o in out if len(o) > 3), 'take skin tones;', len(js.encode()), 'bytes')
