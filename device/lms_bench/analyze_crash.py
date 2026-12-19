#!/usr/bin/env python3
"""Analyse a crash-mode serial log: leaf reuse, wasted leaves and flash writes.
usage: python3 analyze_crash.py serial.log [--json]"""
import sys, re, json
from collections import defaultdict
S = re.compile(r'^S,(\d+),(\d+),([0-9a-f]{16}),(\d+)$'); B = re.compile(r'^B,(\d+),(\d+)$')
P = re.compile(r'^P,(\d+),(\d+),(\d+),(\d+)$'); H = re.compile(r'^# lms_bench v3 crash strategy=(\S+) every=(\d+)')
strategy = every = None; boots = []; cur = None; msgs = defaultdict(set); first_boot = {}
for line in open(sys.argv[1], errors='replace'):
    line = line.rstrip('\n'); line = line.split(';', 1)[1] if ';' in line else line
    if m := H.match(line): strategy, every = m.group(1), int(m.group(2))
    elif m := B.match(line):
        cur = dict(boot=int(m.group(1)), loaded=int(m.group(2)), leaves=[], persists=0); boots.append(cur)
    elif cur is not None and (m := S.match(line)):
        leaf, msg = int(m.group(2)), m.group(3)
        cur['leaves'].append(leaf); msgs[leaf].add(msg); first_boot.setdefault(leaf, cur['boot'])
    elif cur is not None and P.match(line): cur['persists'] += 1
reused = {q: len(v) for q, v in msgs.items() if len(v) > 1}
released = sum(len(b['leaves']) for b in boots)
# baseline: the counter loaded at the first boot (a node may keep a key from an earlier run)
base = boots[0]['loaded'] if boots else 0
hi = base - 1; skipped = 0; reuse_events = []
for b in boots:
    if not b['leaves']: continue
    f = b['leaves'][0]
    if f > hi + 1: skipped += f - hi - 1
    r = [q for q in b['leaves'] if q <= hi]
    if r: reuse_events.append(dict(boot=b['boot'], loaded=b['loaded'], reused_leaves=len(r), first=min(r), last=max(r)))
    hi = max(hi, max(b['leaves']))
consumed = hi + 1 - base; distinct = len(msgs)
persists = sum(b['persists'] for b in boots)
res = dict(strategy=strategy, every=every, first_counter=base, boots=len(boots), power_cuts=max(len(boots) - 1, 0), signatures_released=released,
           leaves_consumed=consumed, distinct_leaves_signed=distinct, leaves_skipped=skipped,
           leaves_reused=len(reused), signatures_on_reused_leaves=sum(reused.values()), boots_with_reuse=len(reuse_events),
           counter_writes=persists, boot_writes=len(boots), writes_per_signature=round((persists + len(boots)) / max(released, 1), 4),
           reuse_events=reuse_events[:20])
if '--json' in sys.argv: print(json.dumps(res, indent=1))
else:
    print(f"strategy {strategy} (counter persisted every {every} signatures)")
    print(f"boots {res['boots']} ({res['power_cuts']} power cuts), signatures released {released}, first counter {base}")
    print(f"leaves consumed {consumed}: signed {distinct}, skipped {skipped} ({skipped / max(consumed,1):.1%}, {skipped / max(res['power_cuts'],1):.1f} per cut)")
    print(f"LEAF REUSE: {len(reused)} leaves signed twice or more ({released - distinct} extra signatures), in {len(reuse_events)} of {res['power_cuts']} restarts" if reused else "leaf reuse: none")
    print(f"flash writes: {persists} counter records + {len(boots)} boot records = {res['writes_per_signature']} per signature")
    for e in reuse_events[:5]: print(f"  boot {e['boot']}: loaded counter {e['loaded']}, re-signed leaves {e['first']}..{e['last']} ({e['reused_leaves']})")
