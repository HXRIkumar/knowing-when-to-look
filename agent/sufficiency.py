"""Does the agent know when its first-day information is enough? Rules: SUFFICIENCY_RULES.md. Uses only recorded answers.
python sufficiency.py   reads results/test-studied.csv and results/advisory.csv, writes results/sufficiency.json and .txt"""
import json, pathlib, sys
import numpy as np, pandas as pd
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'live'))
from common import norm
OUT = pathlib.Path(__file__).parent / 'results'; K = 4000; LOOK = 20; BANDS = [0, 5, 10, 20, 40, 60, 80, 101]

class Boot:
    """Resamples companies. Every statistic is computed from company totals, so 4,000 resamples take about a second."""
    def __init__(self, company):
        self.g, names = pd.factorize(company); self.G = len(names); i = np.random.default_rng(0).integers(0, self.G, (K, self.G))
        self.W = np.stack([np.bincount(r, minlength=self.G) for r in i]).astype(np.float32)
    def total(self, x): return self.W @ np.bincount(self.g, np.asarray(x, float), self.G)          # one total per resample
    def interval(self, b): b = b[np.isfinite(b)]; return [float(v) for v in np.quantile(b, [.025, .975])] if len(b) else [None, None]
    def ratio(self, *parts, scale=1):
        """Sum of a/b over (a, b, sign) parts, with its interval."""
        with np.errstate(all='ignore'): b = scale * sum(s * self.total(a) / self.total(n) for a, n, s in parts)
        return [float(scale * sum(s * np.sum(a) / np.sum(n) for a, n, s in parts)), *self.interval(b)]
    def aucs(self, y, score):
        u, at = np.unique(np.asarray(score, float), return_inverse=True); y = np.asarray(y, bool)
        T = lambda m: np.bincount(self.g[m] * len(u) + at[m], minlength=self.G * len(u)).reshape(self.G, len(u)).astype(np.float32)
        def f(p, n): below = np.cumsum(n, -1) - n / 2; return (p * below).sum(-1) / (p.sum(-1) * n.sum(-1))
        P, N = T(y), T(~y)
        with np.errstate(all='ignore'): return float(f(P.sum(0, dtype=float), N.sum(0, dtype=float))), f((self.W @ P).astype(float), (self.W @ N).astype(float))
    def auc(self, y, score): a, b = self.aucs(y, score); return [a, *self.interval(b)]
    def auc_gain(self, y, new, old, per=1): (a, x), (b, z) = self.aucs(y, new), self.aucs(y, old); return [(a - b) / per, *self.interval((x - z) / per)]

def place(x, week): return pd.Series(x).groupby(week).rank(pct=True)
def order(d, risk):
    """Position in the final order, 1 is first. Equal scores: ranking model, then CVE number."""
    s = (place(d.model, d.week) + place(risk, d.week)).round(9); t = pd.DataFrame(dict(w=d.week, s=-s, m=-d.model, c=d.cve)).sort_values(['w', 's', 'm', 'c'])
    return (t.groupby('w').cumcount() + 1).reindex(d.index)
def top(d, risk): return order(d, risk) <= d.k
def alone(d, never, looked):
    """Is each case in the top third if only this case is looked at?"""
    out = pd.Series(False, d.index)
    for _, g in d.groupby('week'):
        r = never[g.index].values.copy()
        for j, i in enumerate(g.index):
            old, r[j] = r[j], looked[i]; s = np.round(g.base.values + pd.Series(r).rank(pct=True).values, 9)
            out[i] = np.lexsort((g.cve.values, -g.model.values, -s)).tolist().index(j) < g.k.iloc[0]; r[j] = old
    return out

def rule(b, changed, read, score):
    c, r, one = changed.astype(float), read.astype(float), np.ones(len(changed))
    return dict(read=int(read.sum()), auc=b.auc(changed, score), precision=b.ratio((c * r, r, 1)), recall=b.ratio((c * r, c, 1)), random_precision=b.ratio((c, one, 1)), random_recall=b.ratio((r, one, 1)),
                precision_gain=b.ratio((c * r, r, 1), (c, one, -1)), recall_gain=b.ratio((c * r, c, 1), (r, one, -1)))

def study(d, slow=True):
    """d: cve, week, v, y, model, first, never, always, enough. `never` and `always` are the risks compared for a changed decision."""
    d = d.sort_values('cve').reset_index(drop=True); d['k'] = np.ceil(d.groupby('week').cve.transform('size') / 3); d['base'] = place(d.model, d.week); b = Boot(d.v); y = d.y == 1
    a, z = top(d, d.never), top(d, d.always); ch = a != z; read = d['first'] >= LOOK; R = dict(cases=len(d), attacked=int(y.sum()), changed=int(ch.sum()))
    R['a'] = rule(b, ch, read, d['first'])
    into, out = z & ~a, a & ~z; R['b'] = dict(attacked_in=int((into & y).sum()), attacked_out=int((out & y).sum()), others_in=int((into & ~y).sum()), others_out=int((out & ~y).sum()),
        rate_in=b.ratio((into & y, into, 1), scale=100), rate_out=b.ratio((out & y, out, 1), scale=100), rate_gain=b.ratio((into & y, into, 1), (out & y, out, -1), scale=100))
    for n, m in (('read by the rule', read), ('not read by the rule', ~read)): R['b'][n] = dict(changed=int((ch & m).sum()), attacked_in=int((into & y & m).sum()), attacked_out=int((out & y & m).sum()))
    R['llm_opinion'] = rule(b, ch, ~d.enough.astype(bool), ~d.enough.astype(bool)) if (~d.enough.astype(bool)).any() else dict(read=0)
    far = (order(d, d.never) - d.k - .5).abs() / d.groupby('week').cve.transform('size'); near = far.rank(method='first') <= read.sum(); R['near_edge'] = rule(b, ch, near, -far)
    R['near_edge']['against_look_rule'] = b.ratio((ch & near, near, 1), (ch & read, read, -1))
    if slow: one = alone(d, d.never, d.always) != a; R['one_at_a_time'] = dict(changed=int(one.sum())) | rule(b, one, read, d['first'])
    return R, d, b, read

def halves(first, more, read): return (first + more).where(read, first) / 2          # the tested rule: half of the first risk unless looked at
def gains(d, b, read, S, caught):
    """S: never, needed, always (and the reference of `always`), as final-order scores. caught: share of each case inside the budget."""
    y = d.y == 1; one = np.ones(len(d)); R = {}
    for n, base, pages in (('needed', 'never', read), ('always', 'never_always', one)):
        g = (caught[n] - caught[base]) * y; R[n] = dict(pages=int(np.sum(pages)), caught=float((caught[n] * y).sum()), caught_never=float((caught[base] * y).sum()), points=b.ratio((g, y, 1), scale=100),
            attacks_per_100=b.ratio((g, pages, 1), scale=100), auc=b.auc(y, S[n])[0], auc_never=b.auc(y, S[base])[0], auc_gain=b.auc_gain(y, S[n], S[base]), auc_per_100=b.auc_gain(y, S[n], S[base], per=np.sum(pages) / 100))
    return R

def bands(d, b, risk):
    y = d.y == 1; one = np.ones(len(d)); T = []
    for lo, hi in zip(BANDS, BANDS[1:]):
        m = (risk >= lo) & (risk < hi); n = int(m.sum()); r = dict(band=f'{lo}–{hi - 1}', cases=n, attacked=int((m & y).sum()), risk=float(risk[m].mean()) if n else None)
        if n: r['rate'] = b.ratio((m & y, m, 1), scale=100); r['exact_upper'] = None if r['attacked'] else 100 * (1 - .025 ** (1 / n))
        T.append(r)
    ece = sum(abs(r['risk'] - r['rate'][0]) * r['cases'] for r in T if r['cases']) / len(d)
    def boot_ece():
        t = 0
        for lo, hi in zip(BANDS, BANDS[1:]): m = (risk >= lo) & (risk < hi); t = t + np.abs(b.total(risk * m) - 100 * b.total(m & y))
        return t / b.total(one)
    p, q = risk / 100, y.mean(); return dict(bands=T, ece=[ece, *b.interval(boot_ece())], brier=b.ratio(((p - y) ** 2, one, 1)), brier_average=b.ratio(((q - y) ** 2, one, 1)), auc=b.auc(y, risk), average_risk=float(risk.mean()), rate=100 * float(q))

def expected(d, s):
    """Share of each case inside the top third when equal scores are drawn at random, as in analyse.py."""
    g = s.groupby(d.week); lo, hi = g.rank(method='min', ascending=False), g.rank(method='max', ascending=False); return ((d.k - lo + 1) / (hi - lo + 1)).clip(0, 1)
def above_others(d, s):
    """Attacked cases above the top third of the other cases, as in advisory_test.py."""
    t = np.sort(s[d.y == 0])[::-1]; k = int(np.ceil(len(t) / 3)); cut = t[k - 1]; tie = (k - (t > cut).sum()) / (t == cut).sum(); return (s > cut) + (s == cut) * tie

def load():
    t = pd.read_csv(OUT / 'test-studied.csv', parse_dates=['day0']); A = t.assign(week=t.day0.dt.to_period('W').astype(str), v=t.v.fillna(''), model=t.lr, first=t.risk_record.fillna(0), never=t.risk_record.fillna(0), always=t.risk_evidence.fillna(0), enough=t.enough.fillna(True).astype(bool))
    p = pd.read_csv(OUT / 'advisory.csv'); p = p[p.with_page.notna()]; B = p.assign(week='all', v=p.vendor.fillna('').str.split('|').str[0].map(norm), model=p.base, never=p.without, always=p.with_page, enough=p.enough.astype(bool))
    keep = ['cve', 'week', 'v', 'y', 'model', 'first', 'never', 'always', 'enough']; return A[keep], B[keep]

def main():
    A, B = load(); R = {}
    R['test1'], d, b, read = study(A); S = {n: place(d.model, d.week) + place(x, d.week) for n, x in dict(never=d['first'], needed=halves(d['first'], d.always, read), always=d.always).items()}; S['never_always'] = S['never']
    R['test1']['c'] = gains(d, b, read, S, {n: expected(d, s) for n, s in S.items()}); R['test1']['d'] = bands(d, b, d['first']); R['test1']['d_evidence'] = bands(d, b, d.always)
    R['test2'], d, b, read = study(B); S = {n: place(d.model, d.week) + place(x, d.week) for n, x in dict(never=d['first'], needed=halves(d['first'], d.always, read), always=d.always, never_always=d.never).items()}
    R['test2']['c'] = gains(d, b, read, S, {n: above_others(d, s) for n, s in S.items()}); again = top(d, d['first']) != top(d, d.never); R['test2']['noise'] = dict(changed=int(again.sum()), share=b.ratio((again, np.ones(len(d)), 1), scale=100), with_page=b.ratio((top(d, d.always) != top(d, d.never), np.ones(len(d)), 1), scale=100))
    (OUT / 'sufficiency.json').write_text(json.dumps(R, indent=1, ensure_ascii=False)); return R
if __name__ == '__main__': print(json.dumps(main(), indent=1, ensure_ascii=False))
