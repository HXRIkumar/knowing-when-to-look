import pathlib, sys
import numpy as np, pandas as pd, pytest
sys.path[:0] = [str(pathlib.Path(__file__).parents[1]), str(pathlib.Path(__file__).parents[2] / 'live')]
import watch; from watch import *

def made_up(n=4000, seed=1):
    r = np.random.default_rng(seed); day0 = pd.Timestamp('2025-01-01') + pd.to_timedelta(np.sort(r.integers(0, 200, n)), unit='D'); d = pd.DataFrame(dict(cve=[f'CVE-2025-{i:05d}' for i in range(n)], day0=day0, v='x', vh=0, cvss=r.uniform(3, 10, n), m0=r.normal(size=n)))
    for c in SIGNALS: d[c] = pd.to_datetime(np.where(r.random(n) < .05, day0 + pd.to_timedelta(r.integers(0, 60, n), unit='D'), pd.NaT))
    hit = d.nuclei.notna() & (r.random(n) < .5); return d, pd.Series(np.where(hit, (d.nuclei - d.day0).dt.days + r.integers(3, 20, n), np.nan), d.cve)

def test_nothing_from_later_days_is_used():
    d, L = made_up(); s = Cases(d, L); late = d.copy(); i, a = np.arange(s.n), np.full(s.n, 5)
    for c in SIGNALS: late[c] = late[c].where((late[c] - late.day0).dt.days <= 5)              # forget everything after day 5
    assert np.array_equal(s.X(i, a), Cases(late, L * np.nan).X(i, a))

def test_first_day_rank_ignores_later_cases():
    d, L = made_up(); s = Cases(d, L); k = s.b <= 100; assert np.allclose(s.p[k], Cases(s.d[k], L).p)

def test_budget_is_never_exceeded_and_each_case_is_used_once():
    d, L = made_up(); s = Cases(d, L); act = simulate(s, lambda i, a, t: s.cv[i], 0, int(s.b.max())); day = s.b + act; ok = np.isfinite(act)
    for t in range(int(s.b.max()) + 1): assert (day[ok] <= t).sum() <= BUDGET * (s.b <= t).sum() + 1e-6
    assert ok.sum() >= int(BUDGET * s.n) - 1 and (act[ok] < s.L[ok]).all() and act[ok].max() <= DAYS

def test_no_watching_means_first_day_only():
    d, L = made_up(); s = Cases(d, L); act = simulate(s, lambda i, a, t: s.cv[i], 0, int(s.b.max()), watch=0); assert np.nanmax(act) == 0

def test_training_uses_only_finished_past(monkeypatch):
    d, L = made_up(); s = Cases(d, L); seen = []; X = Cases.X
    monkeypatch.setattr(Cases, 'X', lambda self, i, a: (seen.append((self.b[i] + a).max()), X(self, i, a))[1]); train(s, 180); assert max(seen) + H < 180

def test_late_evidence_is_seen_later():
    d, L = made_up(); a, b = Cases(d, L), Cases(d, L, delay=2); i = np.flatnonzero(np.isfinite(a.at['poc']) & (a.at['poc'] >= 0) & (a.at['poc'] < 80)); w = a.at['poc'][i].astype(int); c = NAMES.index('exploit code')
    assert a.X(i, w)[:, c].all() and not b.X(i, w)[:, c].any() and not b.X(i, w + 1)[:, c].any() and b.X(i, w + 2)[:, c].all()

def test_watching_finds_attacks_that_evidence_reveals():
    d, L = made_up(); s = Cases(d, L); last = int(s.b.max()); pr = lambda i, a, t: s.p[i] + 2 * (a >= s.at['nuclei'][i]); hit = lambda act: (act < s.L)[np.isfinite(s.L) & (s.L <= DAYS)].mean()
    assert hit(simulate(s, pr, 0, last)) > hit(simulate(s, pr, 0, last, watch=0)) + .2
