"""Act or watch: choose on 2025, test once on 2026. Rules: RULES.md
python evaluate.py choose   the numbers on 2025 data that the design was chosen with
python evaluate.py test     the one test on 2026. Refuses if the rules, code or data differ from GitHub, or if it already ran
python evaluate.py again    recompute the published test from watch/data, for checking"""
import os; os.environ.update({k: '1' for k in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'VECLIB_MAXIMUM_THREADS')})
import json, subprocess, sys, warnings; warnings.filterwarnings('ignore')
from concurrent.futures import ProcessPoolExecutor
import numpy as np, pandas as pd
from watch import *
from sufficiency import Boot
PERIOD = dict(choose=('2025-01-01', '2025-12-31', '2025-01-01'), test=('2026-01-01', '2026-09-18', '2025-10-01'))      # published from, to, first simulated day
OURS, BASE = 'Act or watch', 'First-day ranking model'; LLM = 'Act or watch, first day read by the LLM'; LLM_FROM = '2026-05-19'
OUT = HERE / 'data/outcomes.csv'; _S = {}

def outcomes(mode):
    """cve, cisa, wide: days from publication to the first listing by CISA, and to the first report in any of the four lists."""
    if mode != 'test' and OUT.exists(): return pd.read_csv(OUT).set_index('cve')
    from common import load_kev
    d = pd.read_parquet(HERE / 'data/cases.parquet', columns=['cve', 'day0']); k = load_kev(ROOT / 'live/data/kev.json').drop_duplicates('cveID').set_index('cveID').dateAdded
    o = pd.DataFrame(dict(cisa=(d.cve.map(k) - d.day0).dt.days.to_numpy(float), wide=d.cve.map(pd.read_csv(ROOT / 'paper/data/wider.csv').set_index('cve').days).to_numpy(float)), index=d.cve); o['wide'] = o.min(axis=1)
    return o.dropna(how='all')

def cases(mode, delay=0, drop=()):
    key = (mode, delay, drop)
    if key not in _S:
        o = outcomes(mode); s = Cases(pd.read_parquet(HERE / 'data/cases.parquet'), o.cisa, delay, drop); s.W = s.d.cve.map(o.wide).fillna(1e6).to_numpy(float)
        z = np.load(HERE / 'data/epss.npz'); i = pd.Index(z['cve']).get_indexer(s.d.cve); s.epss = np.where(i[:, None] >= 0, np.cumsum(z['step'].astype(np.int32), 1)[i] / 1e5, 0); _S[key] = s
    return _S[key]

def llm_rank(s):
    """First-day rank after the LLM read the record. Only the group it studied is re-ordered, inside its own top 15% band, using the last 28 days."""
    r = pd.read_csv(ROOT / 'agent/results/test-studied.csv').set_index('cve').risk_record; x = s.d.cve.map(r).to_numpy(float); m = np.isfinite(x); p = s.p.copy()
    for t in np.unique(s.b[m]):
        g = np.flatnonzero(m & (s.b <= t) & (s.b > t - 28)); both = (pd.Series(s.p[g]).rank(pct=True) + pd.Series(x[g]).rank(pct=True)).rank(pct=True).to_numpy(); now = s.b[g] == t; p[g[now]] = .85 + .15 * both[now] - 1e-6
    return p

def one(job):
    mode, name, o = job; a, b, start = PERIOD[mode]; s = cases(mode, o.get('delay', 0), o.get('drop', ())); kept = s.p
    pr, w = methods(s, s.epss)[OURS if name == LLM else name]
    if name == LLM:
        for q in pd.period_range(start, b, freq='Q').append(pd.period_range(pd.Period(b, 'Q') + 1, periods=1, freq='Q')): pr.m[q] = train(s, s.day(q.start_time))      # trained without the LLM
        s.p = llm_rank(s)
    act = simulate(s, pr, s.day(start), min(s.day(b) + DAYS, s.b.max()), o.get('watch', w), o.get('budget', BUDGET)); s.p = kept
    return act[s.published(a, b)]

def study(mode):
    a, b, _ = PERIOD[mode]; s = cases(mode); names = list(methods(s, s.epss)); J = [(n, {}) for n in names]
    J += [(OURS, dict(watch=w)) for w in (0, 1, 2, 3, 5, 7, 14, 30, 60)] + [(OURS, dict(delay=k)) for k in (1, 2, 3)] + [(OURS, dict(drop=(c,))) for c in SIGNALS]
    J += [(n, dict(budget=x)) for x in (.01, .015, .02, .025, .03, .04, .1) for n in names] + ([(LLM, {})] if mode == 'test' else [])
    with ProcessPoolExecutor(6) as ex: A = list(ex.map(one, [(mode, *j) for j in J]))
    m = s.published(a, b); d = s.d[m].reset_index(drop=True); L, W = s.L[m], s.W[m]; boot = Boot(d.v); yc, yw = (L >= 2) & (L <= DAYS), (W >= 2) & (W <= DAYS)
    groups = dict(cisa=(yc, L), wide=(yw, W), only_other_lists=(yw & ~yc, W)); late = (d.day0 >= LLM_FROM).to_numpy()
    def caught(act, g): y, l = groups[g]; return (act < l) & y
    def gain(x, z, g, part=None): y = groups[g][0] if part is None else groups[g][0] & part; return boot.ratio(((caught(x, g).astype(float) - caught(z, g)) * y, y, 1), scale=100)
    first = {n: A[i] for i, n in enumerate(names)}; R = dict(published=len(d), attacked={g: int(y.sum()) for g, (y, _) in groups.items()}, runs=[], gains={}, budget={})
    for (n, o), act in zip(J, A):
        h = caught(act, 'cisa'); r = dict(method=n, **o, used=100 * float(np.isfinite(act).mean()), after_day0=int((h & (act > 0)).sum()), days_before=float(np.median((L - act)[h])) if h.any() else None)
        for g, (y, _) in groups.items(): c = caught(act, g); r[g] = dict(n=int(c.sum()), share=boot.ratio((c, y, 1), scale=100))
        R['runs'].append(r)
    for n in names:
        if n != OURS: R['gains'][n] = {g: gain(first[OURS], first[n], g) for g in groups} | dict(won=int((caught(first[OURS], 'cisa') & ~caught(first[n], 'cisa')).sum()), lost=int((~caught(first[OURS], 'cisa') & caught(first[n], 'cisa')).sum()))
    if mode == 'test':
        z = A[-1]; R['llm'] = dict(attacked={g: int((y & late).sum()) for g, (y, _) in groups.items()})
        for g, (y, _) in groups.items():
            for n, act in (('with LLM', z), ('act or watch', first[OURS]), (BASE, first[BASE])): R['llm'].setdefault(n, {})[g] = boot.ratio((caught(act, g) & late, y & late, 1), scale=100)
            R['llm'].setdefault('gain over act or watch', {})[g] = gain(z, first[OURS], g, late); R['llm'].setdefault('gain over first-day model', {})[g] = gain(z, first[BASE], g, late)
    q = d.day0.dt.to_period('Q').astype(str); R['quarters'] = {k: dict(attacked=int((yc & (q == k)).sum()), ours=int((caught(first[OURS], 'cisa') & (q == k)).sum()), base=int((caught(first[BASE], 'cisa') & (q == k)).sum())) for k in sorted(q.unique())}
    x = d[['cve', 'day0', 'v']].assign(cisa=L, wide=W, act_or_watch=first[OURS], first_day_model=first[BASE])[yc | yw].replace(1e6, np.nan); return R, x

def show(R):
    f = lambda x: f'{x[0]:.1f} ({x[1]:.1f} to {x[2]:.1f})' if x[1] is not None else f'{x[0]:.1f}'; T = [f"{R['published']:,} published. Attacked: {R['attacked']}", '']
    for r in R['runs']: o = ', '.join(f'{k}={v}' for k, v in r.items() if k in ('watch', 'delay', 'drop', 'budget')); T.append(f"{r['method'][:46]:46s} {o:16s} CISA {f(r['cisa']['share']):22s} n={r['cisa']['n']:<3d} later={r['after_day0']:<3d} wide {f(r['wide']['share']):22s} other lists {r['only_other_lists']['share'][0]:5.1f}  used {r['used']:.2f}%")
    T += ['', 'Act or watch minus ...']; T += [f"{n[:46]:46s} CISA {f(g['cisa']):24s} wide {f(g['wide']):24s} other lists {f(g['only_other_lists']):24s} won {g['won']} lost {g['lost']}" for n, g in R['gains'].items()]
    T += ['', 'By quarter ' + str(R['quarters'])] + (['', 'LLM ' + json.dumps(R['llm'], default=lambda v: round(v, 1))] if 'llm' in R else []); return '\n'.join(T)

def locked():
    files = ['watch/RULES.md', 'watch/evaluate.py', 'watch/watch.py', 'watch/data/cases.parquet', 'watch/data/epss.npz', 'agent/sufficiency.py', 'agent/results/test-studied.csv', 'paper/data/wider.csv', 'live/common.py']; g = lambda *a: subprocess.run(['git', '-C', str(ROOT), *a], capture_output=True, text=True)
    g('fetch', '-q', 'origin'); missing = [x for x in files if g('cat-file', '-e', f'origin/main:{x}').returncode]
    if missing or g('diff', '--quiet', 'origin/main', '--', *files).returncode: sys.exit(f'Not run: rules, code or data differ from GitHub. {missing}')
    return g('rev-parse', 'origin/main').stdout.strip()

if __name__ == '__main__':
    mode = sys.argv[1] if len(sys.argv) == 2 else ''
    if mode == 'choose': R, _ = study('choose'); (HERE / 'results/choose-2025.json').write_text(json.dumps(R, indent=1)); (HERE / 'results/choose-2025.txt').write_text(show(R) + '\n'); print(show(R))
    elif mode == 'test':
        if (HERE / 'results/test-2026.json').exists(): sys.exit('Not run: the test already ran once.')
        c = locked(); R, x = study('test'); R['rules_commit'] = c; outcomes('test').to_csv(OUT); x.to_csv(HERE / 'results/test-2026-attacks.csv', index=False)
        (HERE / 'results/test-2026.json').write_text(json.dumps(R, indent=1)); (HERE / 'results/test-2026.txt').write_text(show(R) + '\n'); print(show(R))
    elif mode == 'again':
        R, _ = study('test' if OUT.exists() else sys.exit('The test has not run yet.')); old = json.loads((HERE / 'results/test-2026.json').read_text()); old.pop('rules_commit'); print('same as published' if json.loads(json.dumps(R)) == old else 'DIFFERENT')
    else: print(__doc__)
