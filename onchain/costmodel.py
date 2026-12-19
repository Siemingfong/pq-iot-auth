"""Cost model for device-signed roots, fitted from the calibration runs (results14).
tx_gas(m, k) = 21000 + max(4*T + E, 10*T)  (EIP-7623 floor, Osaka), with
  E = E0[d] + m*Ed[s,d] + m*k*El      and   T = T0[d] + m*Td[s,d] + m*k*Tl     (k terms for DR-L only)
E0, El, T0, Tl depend only on the design (contract code paths) and are fitted on the schemes whose
verification gas is constant (all but LMS/HSS); Ed, Td are per scheme, the mean over all fit-shape
devices (LMS/HSS verification gas varies with the Winternitz digits of each signature)."""
import json, glob, numpy as np
from collections import defaultdict
CAP = 16_777_216
M6 = {'LMS': 694, 'HSS': 2849, 'HSS-M24': 3073}          # results13: PQAnchor6 leaf-index check per device root

def txgas(E, T): return 21000 + max(4 * T + E, 10 * T)

def load(path='results14'):
    rows = []
    for f in sorted(glob.glob(f'{path}/pq14_calibration_*.json')): rows += json.load(open(f))['rows']
    return [r for r in rows if 'failed' not in r], [r for r in rows if 'failed' in r]

def is_lms(s): return s.startswith('LMS')

def fit(rows):
    by = defaultdict(list)
    for r in rows: by[r['design']].append(r)
    model = {'design': {}, 'scheme': {}}
    for d, rs in by.items():
        ref = [r for r in rs if r['role'] == 'fit' and not is_lms(r['scheme'])]
        schemes = sorted({r['scheme'] for r in ref})
        # E = E0 + sum_s 1[s]*m*Ed_s (+ m*k*El): joint least squares over the constant-gas schemes
        cols = ['E0'] + schemes + (['El'] if d == 'DR-L' else [])
        def X(r): return [1] + [r['m'] if r['scheme'] == s else 0 for s in schemes] + ([r['m'] * r['k']] if d == 'DR-L' else [])
        A = np.array([X(r) for r in ref], float)
        cE = np.linalg.lstsq(A, np.array([r['exec'] for r in ref], float), rcond=None)[0]
        cT = np.linalg.lstsq(A, np.array([r['tokens'] for r in ref], float), rcond=None)[0]
        model['design'][d] = {'E0': cE[0], 'T0': cT[0], 'El': cE[-1] if d == 'DR-L' else 0.0, 'Tl': cT[-1] if d == 'DR-L' else 0.0}
        g = model['design'][d]
        for s in sorted({r['scheme'] for r in rs}):
            fr = [r for r in rs if r['scheme'] == s and r['role'] == 'fit']
            dev = sum(r['m'] for r in fr)
            Ed = sum(r['exec'] - g['E0'] - r['m'] * r['k'] * g['El'] for r in fr) / dev
            Td = sum(r['tokens'] - g['T0'] - r['m'] * r['k'] * g['Tl'] for r in fr) / dev
            model['scheme'][(s, d)] = {'Ed': Ed, 'Td': Td, 'impl': fr[0]['impl'], 'reg_gas': fr[0]['reg_gas']}
    return model

def predict(model, s, d, m, k, m6=0):
    g, p = model['design'][d], model['scheme'][(s, d)]
    E = g['E0'] + m * (p['Ed'] + m6) + m * k * g['El']
    T = g['T0'] + m * p['Td'] + m * k * g['Tl']
    return txgas(E, T), E, T

def validate(model, rows):
    out = []
    for r in rows:
        if r['role'] != 'check': continue
        p, _, _ = predict(model, r['scheme'], r['design'], r['m'], r['k'])
        out.append({**{k: r[k] for k in ('scheme', 'design', 'm', 'k', 'tx_gas')}, 'pred': round(p), 'err': (p - r['tx_gas']) / r['tx_gas']})
    return out

if __name__ == '__main__':
    rows, failed = load()
    m = fit(rows)
    v = validate(m, rows)
    for d, g in m['design'].items(): print(d, {k: round(x, 1) for k, x in g.items()})
    worst = defaultdict(float)
    for x in v: worst[(x['scheme'], x['design'])] = max(worst[(x['scheme'], x['design'])], abs(x['err']))
    for k, e in sorted(worst.items()): print(f'{k[0]:22s} {k[1]:5s} max |err| {e*100:5.2f}%')
    nl = [abs(x['err']) for x in v if not is_lms(x['scheme'])]; ll = [abs(x['err']) for x in v if is_lms(x['scheme'])]
    print(f'non-LMS: {len(nl)} checks, max {max(nl)*100:.2f}%, mean {np.mean(nl)*100:.2f}% | LMS/HSS: {len(ll)} checks, max {max(ll)*100:.2f}%, mean {np.mean(ll)*100:.2f}%')
    # height model: Ed and Td per tree level from H5 and H10, predicted vs measured H15 (DR-0)
    e5, e10, e15 = (m['scheme'][(f'LMS-H{h}-W4', 'DR-0')] for h in (5, 10, 15))
    for key in ('Ed', 'Td'):
        slope = (e10[key] - e5[key]) / 5; pred = e10[key] + 5 * slope
        print(f'height model {key}: {slope:.1f} per level; H15 predicted {pred:.0f}, measured {e15[key]:.0f} ({(pred-e15[key])/e15[key]*100:+.2f}%)')

def k_absorb(model, s, d='DR-L', m=10, m6=0):
    """Smallest k at which the calldata floor binds for a batch of m device roots: 10T >= 4T + E,
    i.e. E <= 6T. Beyond it, execution (signature verification included) adds no gas."""
    g, p = model['design'][d], model['scheme'][(s, d)]
    num = g['E0'] + m * (p['Ed'] + m6) - 6 * (g['T0'] + m * p['Td'])
    den = m * (6 * g['Tl'] - g['El'])
    return max(0, num / den)
