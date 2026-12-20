"""Act now or wait? One 5% budget per weekly cohort, split over day 0, 7 and 30.
The split for each test quarter is chosen only on cohorts whose 90-day outcome was known before the quarter began."""
import sys, itertools, json
import numpy as np, pandas as pd
B = sys.argv[1]; P = pd.read_parquet(B + '/preds.parquet'); BUD = .05; AG = [0, 7, 30]
W = P.pivot_table(index='cve', columns='age', values='model'); base = P[P.age == 0].set_index('cve')
assert set(AG) <= set(W.columns), 'needs day 0/7/30 evidence'
M = base.join(W.rename(columns=lambda a: f'm{a}')); M[[f'm{a}' for a in AG]] = M[[f'm{a}' for a in AG]].fillna(-99)
def run(d, split):
    """Returns expected number of attacked CVEs caught before the attack."""
    hit = 0
    for _, g in d.groupby('week'):
        left = np.ones(len(g), bool); y = g.y.values.astype(bool); lag = g.lag.fillna(1e9).values; n = len(g)
        ks = np.round(np.cumsum([s * BUD * n for s in split])).astype(int); ks = np.diff(np.r_[0, ks])
        for a, k in zip(AG, ks):
            if k <= 0: continue
            open_ = left & ~(lag <= max(a, 1)); s = np.where(open_, g[f'm{a}'].values, -np.inf)   # already attacked: public knowledge, no budget spent
            i = np.argsort(-s, kind='stable')[:k]; i = i[np.isfinite(s[i])]
            hit += y[i].sum(); left[i] = False
    return hit
grid = [(a / 4, b / 4, 1 - (a + b) / 4) for a in range(5) for b in range(5 - a)]
tot = int(M.y.sum()); print('positives', tot)
full = {s: run(M, s) for s in grid}
print('hindsight table (share caught before attack)'); print(pd.Series({str(k): round(100 * v / tot, 1) for k, v in full.items()}).sort_values(ascending=False).head(8).to_string())
qs = sorted(M.q.unique()); learned = now = used = 0
for q in qs[2:]:
    s0 = pd.Period(q).start_time; past = M[M.day0 < s0 - pd.Timedelta(days=91)]; te = M[M.q == q]
    best = max(grid, key=lambda s: (run(past, s), s[0])); learned += run(te, best); now += run(te, (1, 0, 0)); used += int(te.y.sum()); print(q, 'split', best, 'caught', run(te, best), 'act-now', run(te, (1, 0, 0)), 'of', int(te.y.sum()))
print('out-of-time: learned split', learned, 'act now', now, 'of', used)
d = base; o = np.argsort(-d.model.values); c = np.cumsum(d.y.values[o]) / d.y.sum()
print('share of CVEs to review for 80/90/95% recall:', [round(100 * (np.argmax(c >= r) + 1) / len(d), 1) for r in (.8, .9, .95)])
