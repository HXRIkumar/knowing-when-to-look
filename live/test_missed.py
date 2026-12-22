import datetime as dt, missed as M
def lay(p, days, extra=''):
    for x in ('ledger', 'data/pages', 'data/records', 'data/days'): (p / x).mkdir(parents=True, exist_ok=True)
    for d in days: (p / f'ledger/{d}.csv').write_text('x'); (p / f'ledger/pages-{d}.csv').write_text('cve,characters\nA,5\nB,0\n'); (p / f'data/pages/{d}.json').write_text('new' + extra)
    (p / 'ledger/SHA256SUMS').write_text(''.join(f'h  {d}.csv\nh  pages-{d}.csv\n' for d in days)); return p
def test_a_gap_is_reported(tmp_path):
    s = dict(M.status(lay(tmp_path, ['2026-12-19', '2026-12-21']) / 'ledger', dt.date(2026, 12, 23))); assert s == {'2026-12-19': (1, 2), '2026-12-20': None, '2026-12-21': (1, 2), '2026-12-22': None}
def test_collect_never_overwrites(tmp_path):
    a, b = lay(tmp_path / 'a', ['2026-12-19', '2026-12-21'], 'er'), lay(tmp_path / 'b', ['2026-12-19']); (a / 'data/days/2026-12-22.json').write_text('unfinished')
    new = M.collect(a, b); assert (b / 'data/pages/2026-12-19.json').read_text() == 'new' and (b / 'data/pages/2026-12-21.json').read_text() == 'newer' and 'data/days/2026-12-22.json' not in new
    assert len((b / 'ledger/SHA256SUMS').read_text().splitlines()) == 4 and M.collect(a, b) == []
