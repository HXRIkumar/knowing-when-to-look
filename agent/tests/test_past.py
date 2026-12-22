import sys, pathlib
sys.path[:0] = [str(pathlib.Path(__file__).parents[1])]
import numpy as np, pandas as pd, pytest, past as T
OUT = T.OUT

def made_up(n=900, attacks=200, record=1., evidence=1., seed=0):
    r = np.random.default_rng(seed); y = np.r_[np.ones(attacks, int), np.zeros(n - attacks, int)]; risk = lambda k: np.clip(25 + 15 * r.normal(size=n) + 15 * k * y, 0, 100).round()
    return pd.DataFrame(dict(cve=[f'CVE-{i:04}' for i in range(n)], v=r.integers(0, 150, n).astype(str), y=y, model=r.random(n) + .1 * y, first=risk(record), again=risk(record), evidence=risk(evidence)))
def test_help_is_found_where_it_exists_and_only_there():
    good, none = T.compare(made_up(evidence=2.5)), T.compare(made_up(evidence=1.)); assert good['A1'][1] > 0 and good['A2'][1] > 0 and good['always'][1] > 0
    assert none['A1'][1] > 0 and none['A2'][1] < 0 < none['A2'][2] and none['always'][1] < 0 < none['always'][2]
def test_an_uninformed_model_does_not_help(): r = T.compare(made_up(record=0., evidence=0.)); assert r['A1'][1] < 0
def test_the_case_files_say_nothing_about_the_outcome():
    for p in 'AB':
        c = pd.read_csv(OUT / f'past-{p}-cases.csv'); assert list(c.columns) == ['cve', 'day0', 'v', 'week', 'model'] and not c.day0.is_monotonic_increasing
def test_attacks_known_only_to_the_other_list_are_left_out(tmp_path, monkeypatch):
    monkeypatch.setattr(T, 'OUT', tmp_path); c = list('abcd'); pd.DataFrame(dict(cve=c, day0='2025-01-01', v=c, week='w', model=.5)).to_csv(tmp_path / 'past-A-cases.csv', index=False); pd.DataFrame(dict(cve=c, first=1)).to_csv(tmp_path / 'past-A-answers.csv', index=False); pd.DataFrame(dict(cve=c, spoken=False)).to_csv(tmp_path / 'past-spoken.csv', index=False); pd.DataFrame(dict(cve=c, cvss=5., epss=.1)).to_csv(tmp_path / 'past-public-scores.csv', index=False)
    o = pd.DataFrame(dict(cve=c, cisa=[5, np.nan, np.nan, 1], wide=[5, 9, np.nan, 1])); assert T.frame('A', 'cisa', o).set_index('cve').y.to_dict() == dict(a=1, c=0) and T.frame('A', 'wide', o).set_index('cve').y.to_dict() == dict(a=1, b=1, c=0)
def test_nothing_is_scored_before_the_answers_are_locked(monkeypatch):
    monkeypatch.setattr(T, 'outcomes', lambda P: pytest.fail('outcome was read'))
    import subprocess; monkeypatch.setattr(subprocess, 'run', lambda *a, **k: type('R', (), dict(returncode=1, stdout=''))())
    with pytest.raises(SystemExit, match='No outcome was read'): T.score()
