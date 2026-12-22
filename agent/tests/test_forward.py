import sys, pathlib, json, subprocess
sys.path[:0] = [str(pathlib.Path(__file__).parents[1])]
import pandas as pd, pytest
import forward_test as T

def test_a_real_effect_is_found_and_no_effect_is_not_claimed(tmp_path, capsys):
    good = T.test(*T.fake(tmp_path / 'a', help=1.2, attacks=60, per_day=30)); assert good['main'][0] > 0 and good['success'] and '2026-12-20' in capsys.readouterr().out
    none = [T.test(*T.fake(tmp_path / f'n{s}', help=0., attacks=40, seed=s))['success'] for s in range(12)]; assert sum(none) <= 1
def test_an_edited_page_stops_the_test(tmp_path):
    live, kev, model = T.fake(tmp_path); f = live / 'data/pages/2026-12-19.json'; P = json.loads(f.read_text()); p = next(p for p in P if p['text']); p['full']['u'] = 'now exploited in the wild'; f.write_text(json.dumps(P))
    with pytest.raises(AssertionError, match='not the one in the ledger'): T.studied(live, kev)
def test_only_attacks_from_day_two_until_the_outcome_day_count(tmp_path):
    live, kev, _ = T.fake(tmp_path); a, b, c = kev.cveID[:3]; days = T.studied(live, kev)[0].set_index('cve').day0
    kev.loc[0, 'dateAdded'] = days[a] + pd.Timedelta(days=1); kev.loc[1, 'dateAdded'] = pd.Timestamp('2027-03-02'); kev.loc[2, 'dateAdded'] = pd.Timestamp('2027-03-01')
    D = T.studied(live, kev)[0].set_index('cve'); assert a not in D.index and D.y[b] == 0 and D.y[c] == 1
def test_too_few_attacks_is_never_a_success(tmp_path): assert not T.test(*T.fake(tmp_path, help=2., attacks=6))['success']
def test_an_unreadable_page_keeps_the_first_risk():
    d = pd.DataFrame(dict(cve=list('abcdef'), v=list('abcdef'), y=[1, 0, 0, 0, 0, 0], model=[.5] * 6, cvss=[None] * 6, first=[50, 40, 30, 10, 5, 0], without=[50, 40, 30, 10, 5, 0], with_page=[None] * 6)); assert T.score(d)['main'][0] == 0
def test_the_real_run_refuses_to_start_early():
    if pd.Timestamp.now('UTC').tz_localize(None) < pd.Timestamp('2027-03-02'): r = subprocess.run([sys.executable, str(pathlib.Path(T.__file__)), 'run'], capture_output=True, text=True); assert r.returncode == 1 and 'Too early' in r.stderr
def test_the_wider_list_never_changes_the_main_measure(tmp_path, capsys):
    live, kev, model = T.fake(tmp_path, attacks=30, per_day=40); D = T.studied(live, kev)[0]; early, late = D[D.y == 0].cve.iloc[:2]; at = D.set_index('cve').day0
    wide = pd.concat([kev.set_index('cveID').dateAdded, pd.Series({c: at[c] + pd.Timedelta(days=5) for c in D[D.y == 0].cve.iloc[2:22]} | {early: at[early], late: T.OUTCOME + pd.Timedelta(days=1)})])
    a, b = T.test(live, kev, model), T.test(live, kev, model, wide=wide); w = b.pop('wider'); assert a == b and w['attacked'] == 50 and 'SECOND QUESTION' in capsys.readouterr().out
    c = T.choose(D, wide).set_index('cve'); assert late not in c.index[c.extra] and early not in c.index[c.extra]
