#!/usr/bin/env python3
"""Energy per operation from an lms_bench serial log and the IoT-LAB consumption trace.
usage: python3 energy.py serial.log m3_<n>.oml [--csv]
The serial timestamps come from the frontend clock and the trace from the control node's clock;
they can differ by tens of seconds. The offset is estimated by aligning the 1-s sleep after each
"# done" line with the low-power intervals of the trace.
Each R line is printed right after its operation ends: the operation spans [t_line - usec, t_line].
Mean power over the samples inside that window times the duration gives the energy; the idle
power is measured in the 1-s pauses between configurations (CPU sleeping)."""
import sys, statistics as st
from collections import defaultdict
log, oml = sys.argv[1], sys.argv[2]
L = open(log, errors='replace').read().splitlines()
b = [i for i, l in enumerate(L) if 'main(): This is RIOT' in l]; L = L[b[-1]:] if b else L
P = []
for l in open(oml):
    f = l.split('\t')
    if len(f) == 8 and f[1] == '1': P.append((int(f[3]) + int(f[4]) / 1e6, float(f[5])))
P.sort(); t0, t1 = P[0][0], P[-1][0]
import numpy as np
T = np.array([t for t, _ in P]); W = np.array([p for _, p in P])
thr = (np.percentile(W, 1) + np.percentile(W, 99)) / 2          # between sleep and active power
low = W < thr
done = [float(l.split(';')[0]) for l in L if ';' in l and l.split(';', 1)[1].startswith('# done')]
def score(off):
    s = 0.0
    for x in done:
        m = (T > x + off + 0.15) & (T < x + off + 0.85)
        if m.any(): s += low[m].mean()
        n = (T > x + off - 0.9) & (T < x + off - 0.1)          # just before: active
        if n.any(): s += 1 - low[n].mean()
    return s
coarse = max(np.arange(-180, 180, 0.1), key=score)
OFF = max(np.arange(coarse - 0.2, coarse + 0.2, 0.005), key=score)
SCORE = score(OFF) / (2 * len(done)) if done else float('nan')
def window(a, z):
    m = (T >= a + OFF) & (T <= z + OFF); return list(W[m])
ops = defaultdict(list); idle = []
for l in L:
    if ';' not in l: continue
    ts, msg = l.split(';', 1); ts = float(ts)
    if msg.startswith('# done'): idle += window(ts + 0.15, ts + 0.85)
    if not msg.startswith('R,'): continue
    f = msg.split(',')
    if f[2] in ('keygen', 'load', 'sign', 'verify'):
        dur = int(f[4]) / 1e6; ops[(f[1], f[2])].append((ts - dur, ts, dur))
p_idle = st.mean(idle) if idle else float('nan')
out = []
for (cfg, ph), xs in ops.items():
    samples = [p for a, z, d in xs for p in window(a, z)]
    if not samples: continue                      # before the trace started, or too short
    pm = st.mean(samples); dmed = st.median(d for _, _, d in xs)
    out.append(dict(config=cfg, phase=ph, n_ops=len(xs), n_samples=len(samples), duration_s=dmed,
                    power_mW=pm * 1e3, energy_mJ=pm * dmed * 1e3, energy_above_idle_mJ=(pm - p_idle) * dmed * 1e3))
if '--csv' in sys.argv:
    k = list(out[0]); print(','.join(k)); [print(','.join(f'{r[x]:.4g}' if isinstance(r[x], float) else str(r[x]) for x in k)) for r in out]
else:
    print(f'trace {t1 - t0:.0f} s, {len(P)} samples; clock offset (trace - serial) {OFF:+.3f} s, alignment {SCORE:.2f}')
    print(f'sleep power {p_idle * 1e3:.1f} mW ({len(idle)} samples)')
    print(f"{'config':16s} {'phase':7s} {'ops':>4s} {'smpl':>5s} {'dur s':>8s} {'P mW':>7s} {'E mJ':>9s} {'E-idle mJ':>9s}")
    for r in out:
        print(f"{r['config']:16s} {r['phase']:7s} {r['n_ops']:4d} {r['n_samples']:5d} {r['duration_s']:8.3f} {r['power_mW']:7.1f} {r['energy_mJ']:9.1f} {r['energy_above_idle_mJ']:9.1f}")
