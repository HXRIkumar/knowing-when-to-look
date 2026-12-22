"""Act today, or keep watching? One fixed budget over every new vulnerability, spent day by day.

Each day adds budget = 5% of that day's new vulnerabilities. A method may spend it on any vulnerability from the last
90 days that it has not used it on yet and that CISA has not listed yet. An attacked vulnerability counts as caught only
if the budget was spent on it before the day the attack was confirmed."""
import pathlib, sys
import numpy as np, pandas as pd
ROOT = pathlib.Path(__file__).resolve().parents[1]; HERE = pathlib.Path(__file__).parent; sys.path.insert(0, str(ROOT / 'agent'))
DAYS, BUDGET, H, FRESH = 90, .05, 90, 3
SIGNALS = ['poc', 'nuclei', 'msf', 'spoc', 'sact']      # exploit code on GitHub, scanner template, Metasploit module, CISA note "poc", CISA note "active"
AGES = np.array([0, 1, 2, 3, 4, 5, 7, 9, 12, 16, 21, 28, 40, 55, 75])
NAMES = ['first-day rank', 'severity', 'no severity', 'vendor attacked before', 'age', 'exploit code', 'exploit code, new', 'scanner template', 'scanner template, new',
         'Metasploit', 'Metasploit, new', 'CISA note: exploit exists', 'CISA note: attack seen']

def first_day_rank(b, m):
    """Position of the first-day score among all vulnerabilities published in the last 28 days, 0 to 1."""
    p = np.zeros(len(b))
    for t in np.unique(b): i = b == t; ref = np.sort(m[(b <= t) & (b > t - 28)]); p[i] = np.searchsorted(ref, m[i], 'left') / len(ref)
    return p

class Cases:
    """d: cve, day0, v, vh, cvss, m0 and the first public day of each signal. listed: days from publication to CISA's listing."""
    def __init__(s, d, listed, delay=0, drop=()):
        s.d = d = d.sort_values(['day0', 'cve']).reset_index(drop=True); s.n = len(d); s.t0 = d.day0.min(); s.b = (d.day0 - s.t0).dt.days.to_numpy()
        s.L = d.cve.map(listed).fillna(1e6).to_numpy(float); s.p = first_day_rank(s.b, d.m0.to_numpy())
        s.cv, s.nocv, s.vh = d.cvss.fillna(0).to_numpy() / 10, d.cvss.isna().to_numpy(float), np.log1p(d.vh.to_numpy())
        s.at = {c: np.full(s.n, np.nan) if c in drop else (d[c] - d.day0).dt.days.to_numpy(float) + delay for c in SIGNALS}
        s.start = np.searchsorted(s.b, np.arange(s.b.max() + 2))
    def day(s, x): return (pd.Timestamp(x) - s.t0).days
    def published(s, a, b): return ((s.d.day0 >= a) & (s.d.day0 <= b)).to_numpy()
    def X(s, i, a):
        """What is known about case i at the end of its day a."""
        F = [-np.log10(1 - s.p[i] + 1e-3), s.cv[i], s.nocv[i], s.vh[i], np.log1p(a)]
        for c in SIGNALS:
            g = a - s.at[c][i]; F.append(g >= 0)
            if c in ('poc', 'nuclei', 'msf'): F.append((g >= 0) & (g <= FRESH))
        return np.column_stack([np.asarray(f, float) for f in F])

def train(s, before):
    """Learn from situations whose next H days were over before day `before`."""
    from sklearn.linear_model import LogisticRegression; from sklearn.preprocessing import StandardScaler; from sklearn.pipeline import make_pipeline
    i, a = (x.ravel() for x in np.meshgrid(np.arange(s.n), AGES, indexing='ij')); k = (s.b[i] + a + H < before) & (s.L[i] > np.maximum(a, 1)); i, a = i[k], a[k]
    y = (s.L[i] <= a + H) & (s.L[i] <= DAYS); keep = y | (np.random.default_rng(0).random(len(i)) < .2); i, a, y = i[keep], a[keep], y[keep]
    w = np.where(y, 1, 5.) * np.gradient(AGES.astype(float))[np.searchsorted(AGES, a)]
    return make_pipeline(StandardScaler(), LogisticRegression(C=.1, max_iter=500)).fit(s.X(i, a), y, logisticregression__sample_weight=w / w.mean())

class Learned:
    """Priority from a model trained again at the start of each quarter, only on the past."""
    def __init__(s, cases): s.c, s.m = cases, {}
    def __call__(s, i, a, t):
        q = (s.c.t0 + pd.Timedelta(days=int(t))).to_period('Q')
        if q not in s.m: s.m[q] = train(s.c, s.c.day(q.start_time))
        return s.m[q].decision_function(s.c.X(i, a))

def simulate(s, priority, first, last, watch=DAYS, budget=BUDGET):
    """Returns the age at which each case was acted on, NaN if never. watch = 0: only today's new cases can be chosen."""
    act = np.full(s.n, np.nan); credit = 0.
    for t in range(first, last + 1):
        credit += budget * (s.start[t + 1] - s.start[t]); i = np.arange(s.start[max(t - watch, 0)], s.start[t + 1]); a = t - s.b[i]
        ok = np.isnan(act[i]) & (s.L[i] > np.maximum(a, 1)); i, a = i[ok], a[ok]; k = min(int(credit + 1e-9), len(i))
        if k: j = np.lexsort((i, -priority(i, a, t)))[:k]; act[i[j]] = a[j]; credit -= k
    return act

def methods(s, epss):
    """name -> (priority, days it may keep watching)"""
    ex = lambda i, a: (a >= s.at['nuclei'][i]) | (a >= s.at['msf'][i])
    return {'Act or watch': (Learned(s), DAYS), 'Same model, no watching': (Learned(s), 0), 'First-day ranking model': (lambda i, a, t: s.p[i], 0),
            'Rule: scanner or Metasploit first, then first-day model': (lambda i, a, t: np.where(a == 0, s.p[i], 0) + 2 * ex(i, a), DAYS),
            'Rule: any exploit first, then CVSS': (lambda i, a, t: s.cv[i] + 2 * ex(i, a) + (a >= s.at['poc'][i]), DAYS),
            'EPSS, watched daily': (lambda i, a, t: np.nan_to_num(epss[i, a], nan=-1), DAYS), 'EPSS, first score': (lambda i, a, t: np.nan_to_num(epss[i, a], nan=-1), 3), 'CVSS': (lambda i, a, t: s.cv[i], 0)}
