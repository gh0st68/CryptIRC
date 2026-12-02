#!/usr/bin/env python3
"""Independent oracle for scripts/test-timestamp-format.js.

Emits JSON cases {fmt, ts, want} rendered by glibc strftime (via Python's
time.strftime) in the process's local time zone, for every locale-independent
code app.js implements, each with no flag and the GNU -, _ and 0 flags.
Locale-dependent codes (%x %X %c %Z) and %N (sub-second) are left to the
test's own checks.  Usage: python3 scripts/gen-ts-oracle.py > oracle.json
"""
import json, random, time

CODES = 'aAbBdejmUWwyYHIlMPpS'
rng = random.Random(20260704)
# Spread across years, months, DST edges and every hour of the day.
stamps = [rng.randrange(0, 2_000_000_000) for _ in range(400)]
stamps += [1_793_000_000 + h * 3600 for h in range(48)]
cases = []
for ts in stamps:
    tm = time.localtime(ts)
    for code in CODES:
        for flag in ('', '-', '_', '0'):
            if flag and code in 'aAbBPpw':
                continue  # flags only change numeric fields
            fmt = '%' + flag + code
            cases.append({'fmt': fmt, 'ts': ts, 'want': time.strftime(fmt, tm)})
    cases.append({'fmt': '[%H:%M:%S] %-l:%M%P %%', 'ts': ts, 'want': time.strftime('[%H:%M:%S] %-l:%M%P %%', tm)})
print(json.dumps(cases))
