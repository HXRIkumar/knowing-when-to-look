"""Try to break the test result. Written after seeing it, so these are checks and not new claims. python robustness.py <agent-test-*.parquet> <snap.parquet>"""
import sys, numpy as np, pandas as pd
P = pd.read_parquet(sys.argv[1]); P['week'] = P.day0.dt.to_period('W'); sn = pd.read_parquet(sys.argv[2], columns=['cve', 'age', 'desc', 'title', 'ssvc']); sn = sn[sn.age == 0].drop_duplicates('cve').set_index('cve')
P['said'] = (P.cve.map(sn.desc).fillna('') + P.cve.map(sn.title).fillna('')).str.contains(r'in the wild|actively exploit|been exploited|exploited in', case=False) | (P.cve.map(sn.ssvc) == 'active')
N = ['EPSS', 'CVSS', 'model', 'record', 'always', 'needed']
def run(P, w=(1, 1), t=20, b=.05):
    S = P[P.pool]; pos = lambda x: x.groupby(S.week).rank(pct=True); r, e = S.risk_record, S.risk_evidence; c = {'EPSS': P.epss, 'CVSS': P.cvss, 'model': P.lr}
    for n, x in dict(record=r, always=e, needed=pd.Series(np.where(r >= t, (r + e) / 2, r / 2), S.index)).items(): c[n] = (w[0] * pos(S.lr) + w[1] * pos(x)).reindex(P.index).fillna(-1)
    def pick(x): g = x.fillna(-1).groupby(P.week); k = np.ceil(b * g.transform('size')); lo, hi = g.rank(method='min', ascending=False), g.rank(method='max', ascending=False); return ((k - lo + 1) / (hi - lo + 1)).clip(0, 1)
    return pd.DataFrame({n: pick(x) for n, x in c.items()})
def line(name, T, m): d = T[m]; print(f'{name:52s} n={int(m.sum()):3d} ' + ' '.join(f'{c} {100 * d[c].mean():5.1f}' for c in N))
T = run(P); y = P.y == 1; line('all', T, y)
def gap(a, b):
    d = T[y].assign(v=P.v); g = (d[a] - d[b]).groupby(d.v).sum(); n = d.groupby('v').size(); i = np.random.default_rng(0).integers(0, len(g), (4000, len(g))); x = 100 * g.values[i].sum(1) / n.values[i].sum(1); print(f'{a} minus {b}: {100 * (d[a] - d[b]).mean():.1f}', np.percentile(x, [2.5, 97.5]).round(1))
gap('needed', 'record'); gap('needed', 'always'); gap('record', 'always'); print('different companies among the attacked:', P[y].v.nunique())
print('records that already mention attacks on day one:', int(P.said.sum()), 'attacked later:', int((P.said & y).sum())); line('without records that mention attacks', run(P[~P.said]), P[~P.said].y == 1)
for m, g in P.groupby(P.day0.dt.to_period('M')): line(f'published in {m}', T, y & (P.day0.dt.to_period('M') == m))
line('from 1 July (over 6 weeks after the LLM cutoff)', T, y & (P.day0 >= '2026-07-01'))
one = P[y].drop_duplicates(['v', 'day0']).index; line('one case per company and day', T, y & P.index.isin(one))
for t in (10, 15, 30, 50): line(f'look when risk is {t} or more', run(P, t=t), y)
for w in ((2, 1), (1, 2)): line(f'weights model:LLM {w[0]}:{w[1]}', run(P, w=w), y)
for b in (.02, .03, .10): line(f'budget {b:.0%}', run(P, b=b), y)
x = P[y].assign(a=T.needed, b=T.model, c=T.CVSS); print('found only with the agent:', int(((x.a > .5) & (x.b <= .5)).sum()), '| lost with the agent:', int(((x.a <= .5) & (x.b > .5)).sum()))
print(x[(x.a > .5) & (x.b <= .5)][['cve', 'v', 'cvss', 'epss', 'risk_record', 'risk_evidence']].to_string(index=False))
