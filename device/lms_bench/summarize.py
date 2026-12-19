#!/usr/bin/env python3
"""Summarise an lms_bench serial log: python3 summarize.py serial.log [--csv]"""
import sys, statistics as st
from collections import defaultdict
rows = defaultdict(lambda: defaultdict(list)); order = []; meta = ''
LINES = open(sys.argv[1], errors='replace').read().splitlines()
# keep only the run after the last boot: the node already runs the firmware when the experiment
# starts, and the script resets it after attaching to the serial line
boots = [i for i, l in enumerate(LINES) if 'main(): This is RIOT' in l]
LINES = LINES[boots[-1]:] if boots else LINES
for line in LINES:
    line = line.strip()
    if ';' in line and line.split(';', 1)[0].replace('.', '').isdigit(): line = line.split(';', 1)[1]
    if line.startswith('# lms_bench'): meta = line
    if line.startswith('R,') and ',hash55,' in line:
        f = line.split(','); us, n = int(f[4]), int(f[3]); cyc = int(f[5]) if f[5] else None
        meta += f"\n# {f[1]}: {us / n:.1f} us per 55-byte hash" + (f" ({cyc / n:.0f} cycles)" if cyc else '')
        continue
    if not line.startswith('R,'): continue
    f = line.split(',')
    if len(f) < 7: continue
    _, cfg, phase, idx, us, cyc, extra = f[:7]
    if cfg not in order: order.append(cfg)
    rows[cfg][phase].append((int(idx), int(us), int(cyc) if cyc else None, extra))
cols = ['config', 'sig_bytes', 'pub_bytes', 'keygen_s', 'load_s', 'sign_median_ms', 'sign_max_ms', 'sign_first_ms',
        'verify_median_ms', 'sign_median_Mcycles', 'n_sign', 'verify_ok', 'heap_peak_bytes', 'stack_used_bytes', 'leaves_ok']
out = []
for c in order:
    r = rows[c]; d = {'config': c}
    if r['sizes']: d['pub_bytes'], d['sig_bytes'] = r['sizes'][0][1], r['sizes'][0][2]
    for ph, key in (('keygen', 'keygen_s'), ('load', 'load_s')):
        if r[ph]: d[key] = round(r[ph][0][1] / 1e6, 3)
    s = [x[1] for x in r['sign']]
    if s:
        d['sign_median_ms'] = round(st.median(s[1:] or s) / 1e3, 2); d['sign_max_ms'] = round(max(s) / 1e3, 2)
        d['sign_first_ms'] = round(s[0] / 1e3, 2); d['n_sign'] = len(s)
        cy = [x[2] for x in r['sign'][1:] if x[2] is not None]
        if cy: d['sign_median_Mcycles'] = round(st.median(cy) / 1e6, 3)
        q = [int(x[3]) for x in r['sign']]; d['leaves_ok'] = q == list(range(q[0], q[0] + len(q)))
    v = [x[1] for x in r['verify']]
    if v: d['verify_median_ms'] = round(st.median(v) / 1e3, 2); d['verify_ok'] = sum(x[3] == '1' for x in r['verify'])
    hw = [int(x[3]) for ph in ('keygen', 'load') for x in r[ph]] + [x[1] for x in r['heap_hw']]
    if hw: d['heap_peak_bytes'] = max(hw)
    if r['stack_free']: d['stack_used_bytes'] = (r['stack_size'][0][1] if r['stack_size'] else 8192) - r['stack_free'][0][1]
    if r['error']: d['config'] += ' ERROR ' + r['error'][0][3]
    out.append(d)
if '--csv' in sys.argv:
    print(','.join(cols)); [print(','.join(str(d.get(k, '')) for k in cols)) for d in out]
else:
    print(meta)
    w = [16, 7, 9, 8, 10, 10, 9, 9, 9, 10]
    hdr = ['config', 'sig B', 'keygen s', 'load s', 'sign ms', 'verify ms', 'heap KB', 'stack B', 'ok']
    print('  '.join(h.ljust(x) for h, x in zip(hdr, w)))
    for d in out:
        ok = f"{d.get('verify_ok', 0)}/{d.get('n_sign', 0)}{'' if d.get('leaves_ok', True) else ' LEAF!'}"
        vals = [d['config'], d.get('sig_bytes', ''), d.get('keygen_s', ''), d.get('load_s', ''), d.get('sign_median_ms', ''),
                d.get('verify_median_ms', ''), round(d['heap_peak_bytes'] / 1024, 1) if 'heap_peak_bytes' in d else '', d.get('stack_used_bytes', ''), ok]
        print('  '.join(str(v).ljust(x) for v, x in zip(vals, w)))
