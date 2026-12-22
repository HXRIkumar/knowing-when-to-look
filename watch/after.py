"""Analysis made after the 2026 test. It explains the result and decides nothing. python after.py -> results/after.json"""
import json, pathlib, sys, warnings; warnings.filterwarnings('ignore'); sys.path.insert(0, str(pathlib.Path(__file__).parent))      # agent/ has an evaluate.py too
from evaluate import *
RULE = 'Rule: scanner or Metasploit first, then first-day model'; EXPLOIT = 'Rule: any exploit first, then CVSS'; EPSS = 'EPSS, watched daily'; TIGHT = [.01, .015, .02, .025, .03, .04, .05]

if __name__ == '__main__':
    names = [OURS, BASE, RULE, EXPLOIT, EPSS, 'CVSS']; J = [(mode, n, dict(budget=b)) for mode in ('choose', 'test') for n in names for b in TIGHT]; R = {}
    with ProcessPoolExecutor(6) as ex: A = dict(zip([(m, n, o['budget']) for m, n, o in J], ex.map(one, J)))
    P = {}
    for mode in ('choose', 'test'):
        a, b, _ = PERIOD[mode]; s = cases(mode); m = s.published(a, b); P[mode] = dict(v=s.d.v[m].to_numpy(), L=s.L[m], W=s.W[m])
    for part, modes in (('2026 only', ['test']), ('2025 and 2026', ['choose', 'test'])):
        v = np.concatenate([P[m]['v'] for m in modes]); boot = Boot(v)
        for g, l in (('cisa', 'L'), ('wide', 'W')):
            t = np.concatenate([P[m][l] for m in modes]); y = (t >= 2) & (t <= DAYS); c = {(n, x): (np.concatenate([A[m, n, x] for m in modes]) < t) & y for n in names for x in TIGHT}
            for n in names[1:]:
                R.setdefault(part, {}).setdefault(g, {})[n] = dict(mean_1_to_5=boot.ratio((np.mean([c[OURS, x].astype(float) - c[n, x] for x in TIGHT], 0), y, 1), scale=100), at_5=boot.ratio((c[OURS, .05].astype(float) - c[n, .05], y, 1), scale=100), at_2=boot.ratio((c[OURS, .02].astype(float) - c[n, .02], y, 1), scale=100))
            if g == 'cisa': R[part]['same catch with less'] = {str(x): boot.ratio((c[OURS, x].astype(float) - c[BASE, .05], y, 1), scale=100) for x in TIGHT}
    R['evidence'] = {}      # was any exploit public before the attack was confirmed?
    for mode in ('choose', 'test'):
        s = cases(mode); a, b, _ = PERIOD[mode]; m = s.published(a, b); L = s.L[m]; y = (L >= 2) & (L <= DAYS); act, base = A[mode, OURS, .05], A[mode, BASE, .05]; at = {c: s.at[c][m] for c in SIGNALS}; boot = Boot(s.d.v[m].to_numpy())
        seen = np.min([np.where(np.isnan(at[c]), 1e6, at[c]) for c in ('poc', 'nuclei', 'msf')], 0)
        for k, g in (('public', y & (seen < L)), ('not public', y & (seen >= L))): R['evidence'].setdefault(mode, {})[k] = dict(attacked=int(g.sum()), ours=int((g & (act < L)).sum()), base=int((g & (base < L)).sum()), share=boot.ratio((g & (act < L), g, 1), scale=100), share_base=boot.ratio((g & (base < L), g, 1), scale=100))
        R['evidence'][mode]['others with public exploit'] = 100 * float((~y & (seen <= DAYS)).sum() / (~y).sum())
    w = m.nonzero()[0]; later = y & (act < L) & (act > 0); R['caught by watching'] = [dict(cve=s.d.cve[w[i]], vendor=s.d.v[w[i]], acted_day=int(act[i]), listed_day=int(L[i]), signals={c: int(at[c][i]) for c in SIGNALS if at[c][i] <= act[i]}, first_day_model_caught=bool(base[i] < L[i])) for i in np.flatnonzero(later)]
    mdl = train(cases('test'), cases('test').day('2026-07-01')); R['weights'] = dict(zip(NAMES, mdl[-1].coef_[0].round(3).tolist()))
    (HERE / 'results/after.json').write_text(json.dumps(R, indent=1)); print(json.dumps(R['evidence'], indent=1))
