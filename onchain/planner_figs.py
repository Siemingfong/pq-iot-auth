"""Figures and sensitivity tables for the design-selection method (results14)."""
import json, csv
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from costmodel import load, fit
from planner import evaluate, max_m, lms_candidates, plan, SCENARIOS
rows, _ = load(); model = fit(rows)
L = {c['name']: c for c in lms_candidates()}
def st(s, cat): return dict(name=s, kind='stateless', base=s, cat=cat)
cands = {'LMS n=32 H20 (today)': L['LMS-n32-H20-W4'], 'HSS n=32 (H10)^2 (today)': L['HSS-n32-H10/H10-W4'],
         'ML-DSA-87 (draft precompile)': st('ML-DSA-87', 5), 'ECDSA (not PQ)': st('ECDSA', 0)}
ks = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000]
def per_rec(c, d, k, fleet=100):
    m = min(fleet, max_m(model, c, d, k)); g = evaluate(model, c, d, m, k)[0]; return g / (m * k)
fig, axes = plt.subplots(1, 2, figsize=(9, 3.4), sharey=True)
table = []
for ax, d, title in ((axes[0], 'DR-L', 'Leaves posted (DR-L)'), (axes[1], 'DR-0C', 'Root only, key on-chain (DR-0C)')):
    for lab, c in cands.items():
        dd = d if not (c['kind'] in ('LMS', 'HSS') and d == 'DR-0C') else 'DR-0C'
        ys = [per_rec(c, dd, k) for k in ks]; ax.plot(ks, ys, marker='o', ms=3, label=lab)
        for k, y in zip(ks, ys): table.append(dict(design=d, candidate=lab, k=k, per_record=round(y)))
    if d == 'DR-L': ax.axhline(21000 * 0 + 10 * model['design']['DR-L']['Tl'], ls='--', lw=0.8, color='grey'); ax.text(1.1, 1400, 'calldata floor per posted record', fontsize=7, color='grey')
    ax.set_xscale('log'); ax.set_yscale('log'); ax.set_xlabel('records per device root, k'); ax.set_title(title, fontsize=9); ax.grid(alpha=0.3)
axes[0].set_ylabel('gas per record'); axes[1].legend(fontsize=7)
plt.tight_layout(); plt.savefig('results14/fig_planner_k.pdf'); plt.savefig('results14/fig_planner_k.png', dpi=200)
with open('results14/planner_k_sweep.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=['design', 'candidate', 'k', 'per_record']); w.writeheader(); w.writerows(table)
# premium of deploying today over the draft-precompile choice, per category and k (DR-L and DR-0C)
prem = []
for cat, lms, ml in ((3, L['LMS-n24-H20-W4'], st('ML-DSA-65', 3)), (5, L['LMS-n32-H20-W4'], st('ML-DSA-87', 5))):
    for d in ('DR-L', 'DR-0C'):
        for k in (1, 10, 100, 1000):
            a, b = per_rec(lms, d, k), per_rec(ml, d, k); prem.append(dict(category=cat, design=d, k=k, lms=round(a), mldsa=round(b), ratio=round(a / b, 2)))
for p in prem: print(p)
json.dump(prem, open('results14/planner_premium.json', 'w'), indent=1)
# latency sensitivity for S2 (product passport events, category 5, leaves on-chain)
lat = []
for lat_s in (600, 3600, 6 * 3600, 86400):
    r = plan(model, dict(SCENARIOS['S2 product passport events'], latency_s=lat_s)); c = r['choice']
    lat.append(dict(latency_s=lat_s, k=r['k'], choice=c['cand'], design=c['design'], per_record=c['per_record']))
    print('S2 latency', lat_s, '->', r['k'], c['cand'], c['per_record'])
json.dump(lat, open('results14/planner_latency_S2.json', 'w'), indent=1)
