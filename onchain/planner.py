"""Design-selection method (planner) for post-quantum authentication of IoT data on Ethereum.
Given a deployment requirement, enumerates (scheme, parameters, design, batch shape), discards the
infeasible ones and returns the cheapest per record, using the cost model fitted in costmodel.py.
Usage: python3 planner.py  (writes results14/planner_scenarios.json and results14/planner_*.csv)"""
import json, math, csv
from costmodel import load, fit, predict, CAP, M6

# ---------------------------------------------------------------- candidate catalogue
CAT = {'ECDSA': 0, 'ML-DSA-44': 2, 'ML-DSA-65': 3, 'ML-DSA-87': 5, 'Falcon-512': 1, 'Falcon-1024': 5,
       'SLH-DSA-128s': 1, 'SLH-DSA-192s': 3, 'SLH-DSA-256s': 5}
AVAIL = {'ECDSA': 'today', 'ML-DSA-44': 'draft EIP-8355', 'ML-DSA-65': 'draft EIP-8355', 'ML-DSA-87': 'draft EIP-8355',
         'Falcon-512': 'draft EIP-8052', 'Falcon-1024': 'none proposed', 'SLH-DSA-128s': 'none proposed',
         'SLH-DSA-192s': 'none proposed', 'SLH-DSA-256s': 'none proposed'}
SLOPE_E, SLOPE_T = 494.5, 127.6        # per tree level (costmodel.py: fitted on H5, H10; H15 within -2.9% / -0.06%)
P_W = {('n32', 'W2'): 133, ('n32', 'W4'): 67, ('n32', 'W8'): 34, ('n24', 'W4'): 51}

def lms_candidates():
    """LMS/HSS parameter sets: measured ones, plus heights extrapolated with the per-level model."""
    out = []
    for n in ('n32', 'n24'):
        base = 'LMS-H10-W4' if n == 'n32' else 'LMS-M24-H10-W4'
        for h in (10, 15, 20, 25):
            meas = {('n32', 10): 'LMS-H10-W4', ('n32', 15): 'LMS-H15-W4', ('n24', 10): 'LMS-M24-H10-W4'}.get((n, h))
            out.append(dict(name=f'LMS-{n}-H{h}-W4', kind='LMS', n=n, w='W4', levels=[h], leaves=2 ** h, base=meas or base,
                            dlev=0 if meas else h - 10, measured=bool(meas), cat=5 if n == 'n32' else 3))
        if n == 'n32':
            for w in ('W2', 'W8'):
                out.append(dict(name=f'LMS-n32-H10-{w}', kind='LMS', n=n, w=w, levels=[10], leaves=2 ** 10, base=f'LMS-H10-{w}', dlev=0, measured=True, cat=5))
        hb = 'LMS-HSS-H10W4x2' if n == 'n32' else 'LMS-HSS-M24-H10W4x2'
        for h1, h2 in ((10, 10), (10, 15), (15, 15), (20, 20)):
            meas = (h1, h2) == (10, 10)
            out.append(dict(name=f'HSS-{n}-H{h1}/H{h2}-W4', kind='HSS', n=n, w='W4', levels=[h1, h2], leaves=2 ** (h1 + h2), base=hb,
                            dlev=h1 + h2 - 20, measured=meas, cat=5 if n == 'n32' else 3))
    return out

def keygen_hashes(c):
    """SHA-256 compressions-equivalent calls to build the largest tree a device must hold (LM-OTS key
    generation dominates: p * (2^w - 1) chain steps per leaf). HSS builds one bottom tree at a time."""
    if c['kind'] not in ('LMS', 'HSS'): return 0
    p = P_W[(c['n'], c['w'])]; w = int(c['w'][1:])
    return (2 ** max(c['levels'])) * (p * (2 ** w - 1) + p + 2)

# ---------------------------------------------------------------- evaluation
def evaluate(model, c, design, m, k):
    s = c['base']; key = (s, design)
    if key not in model['scheme']: return None
    m6 = 0
    if c['kind'] == 'LMS': m6 = M6['LMS']
    elif c['kind'] == 'HSS': m6 = M6['HSS'] if c['n'] == 'n32' else M6['HSS-M24']
    g = model['design'][design]; p = model['scheme'][key]
    tscale = 1 if c.get('n', 'n32') == 'n32' else 24 / 32
    E = g['E0'] + m * (p['Ed'] + m6 + c.get('dlev', 0) * SLOPE_E) + m * k * g['El']
    T = g['T0'] + m * (p['Td'] + c.get('dlev', 0) * SLOPE_T * tscale) + m * k * g['Tl']
    from costmodel import txgas
    return txgas(E, T), E, T

def max_m(model, c, design, k):
    lo = 0
    for m in range(1, 4097):
        r = evaluate(model, c, design, m, k)
        if r is None or r[0] > CAP: break
        lo = m
    return lo

def plan(model, req):
    """req: c_min, today_only, da ('onchain' | 'offchain'), rate (records/device/day), latency_s,
    years, fleet, waste (fraction of leaves lost to reserve-ahead)."""
    roots_day = min(req['rate'], 86400 / req['latency_s'])
    k = max(1, round(req['rate'] / roots_day))
    roots_life = math.ceil(roots_day * 365 * req['years'] * (1 + req.get('waste', 0.01)))
    recs_life = req['rate'] * 365 * req['years']
    designs = ['DR-L'] if req['da'] == 'onchain' else ['DR-0', 'DR-0C']
    cands = [dict(name=s, kind='stateless', base=s, cat=CAT[s], avail=AVAIL[s], measured=True) for s in CAT] + \
            [dict(c, avail='today') for c in lms_candidates()]
    rows = []
    for c in cands:
        why = []
        if c['cat'] < req['c_min']: why.append(f"category {c['cat']} < {req['c_min']}")
        if req['today_only'] and c['avail'] != 'today': why.append(f"needs {c['avail']}")
        if c['avail'] == 'none proposed' and not req['today_only']: why.append('no precompile proposed (data cost only)')
        if c['kind'] in ('LMS', 'HSS') and c['leaves'] < roots_life: why.append(f"{c['leaves']} leaves < {roots_life} roots")
        if c['kind'] in ('LMS', 'HSS') and max(c['levels']) > req.get('max_tree_height', 99):
            why.append(f"a tree of height {max(c['levels'])} exceeds the device limit {req['max_tree_height']}")
        for d in designs:
            if (c['base'], d) not in model['scheme']: continue
            mm = max_m(model, c, d, k)
            if mm == 0: rows.append(dict(cand=c['name'], design=d, feasible=False, why='; '.join(why + ['one device root exceeds the transaction cap']))); continue
            m = min(req['fleet'], mm)
            g, E, T = evaluate(model, c, d, m, k)
            reg = model['scheme'][(c['base'], d)]['reg_gas'] / recs_life
            rows.append(dict(cand=c['name'], design=d, category=c['cat'], availability=c['avail'], measured=c['measured'],
                             m=m, k=k, tx_gas=round(g), per_record=round(g / (m * k) + reg, 1),
                             regime='floor' if 10 * T > 4 * T + E else 'execution', keygen_hashes=keygen_hashes(c),
                             feasible=not why, why='; '.join(why)))
    feas = sorted([r for r in rows if r['feasible']], key=lambda r: r['per_record'])
    return dict(requirement=req, k=k, roots_per_day=roots_day, roots_lifetime=roots_life, choice=feas[0] if feas else None,
                ranked=feas, rejected=[r for r in rows if not r['feasible']])

SCENARIOS = {
    'S1 cold-chain sensor': dict(c_min=3, today_only=True, da='offchain', rate=1440, latency_s=3600, years=10, fleet=500),
    'S2 product passport events': dict(c_min=5, today_only=True, da='onchain', rate=50, latency_s=600, years=15, fleet=100),
    'S3 smart-meter fleet': dict(c_min=3, today_only=True, da='offchain', rate=96, latency_s=86400, years=15, fleet=10000),
}

if __name__ == '__main__':
    rows, _ = load(); model = fit(rows)
    out = {}
    for name, req in SCENARIOS.items():
        for today, hmax in ((True, 99), (True, 15), (False, 99)):
            r = plan(model, dict(req, today_only=today, max_tree_height=hmax))
            tag = f"{name} | {'today' if today else 'drafts allowed'}{' | device tree height <= 15' if hmax < 99 else ''}"
            out[tag] = r; c = r['choice']
            print(f"{tag}: k={r['k']}, roots/life={r['roots_lifetime']:,} -> {c['cand']} {c['design']} m={c['m']} "
                  f"{c['per_record']} gas/record ({c['regime']}-bound){'' if c['measured'] else ' [extrapolated]'}; "
                  f"next: " + ', '.join(f"{x['cand']} {x['design']} {x['per_record']}" for x in r['ranked'][1:3]))
    json.dump(out, open('results14/planner_scenarios.json', 'w'), indent=1, default=str)
