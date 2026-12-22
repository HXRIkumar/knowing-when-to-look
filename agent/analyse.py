"""Score the agent's test run. Written before the run. python analyse.py <agent-test-*.parquet>"""
import sys, pathlib, numpy as np, pandas as pd
P = pd.read_parquet(sys.argv[1]); P['week'] = P.day0.dt.to_period('W'); K = 4000; OUT = pathlib.Path(__file__).parent / 'results'
S = P[P.pool]; failed = S.risk_evidence.isna() | S.risk_record.isna(); print('studied', len(S), 'failed calls', int(failed.sum()))
pos = lambda x: x.groupby(S.week).rank(pct=True)                       # position inside the week's studied group
rec, ev = S.risk_record.fillna(0), S.risk_evidence.fillna(0); look = rec >= 20; base = pos(S.lr)
M = {'Ranking model, then LLM with the record only': base + pos(rec), 'Agent: ranking model, then LLM with evidence': base + pos(ev),
     'Agent that looks only when needed': base + pos(pd.Series(np.where(look, (rec + ev) / 2, rec / 2), S.index)), 'LLM with evidence, without the ranking model': pos(ev)}
cols = {'EPSS': P.epss, 'CVSS': P.cvss, 'Ranking model alone': P.lr}
for n, s in M.items(): cols[n] = s.reindex(P.index).fillna(-1)         # everything not studied stays below
def picked(x, b=.05):
    g = x.fillna(-1).groupby(P.week); k = np.ceil(b * g.transform('size')); lo, hi = g.rank(method='min', ascending=False), g.rank(method='max', ascending=False); return ((k - lo + 1) / (hi - lo + 1)).clip(0, 1)
T = pd.DataFrame({n: picked(x) for n, x in cols.items()}); d = T[P.y == 1].assign(v=P.v); g = d.groupby('v').sum().assign(n=d.groupby('v').size())
i = np.random.default_rng(0).integers(0, len(g), (K, len(g))); b = {c: 100 * g[c].values[i].sum(1) / g.n.values[i].sum(1) for c in cols}; q = lambda x: np.percentile(x, [2.5, 97.5]).round(1)
R = pd.DataFrame([[c, round(100 * d[c].mean(), 1), *q(b[c]), round(100 * (d[c] - d['Ranking model alone']).mean(), 1), *q(b[c] - b['Ranking model alone']), round(100 * (d[c] - d.CVSS).mean(), 1), *q(b[c] - b['CVSS'])] for c in cols],
                 columns=['method', 'found %', 'low', 'high', 'vs ranking', 'low ', 'high ', 'vs CVSS', ' low', ' high'])
print(len(P), 'vulnerabilities', int(P.y.sum()), 'attacked,', int(S.y.sum()), 'of them in the studied group'); print(R.to_string(index=False)); R.to_csv(OUT / 'test.csv', index=False)
print('looked for evidence in', f'{100 * look.mean():.1f}%', '| quotes', int(S.n_quotes.sum()), 'removed as not exact', int(S.dropped.sum()))
keep = ['cve', 'day0', 'v', 'lr', 'cvss', 'epss', 'risk_record', 'risk_evidence', 'n_quotes', 'dropped', 'enough']; S[keep + ['y']].to_csv(OUT / 'test-studied.csv', index=False)
