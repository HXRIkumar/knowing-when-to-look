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
def test_publish_pushes_only_the_ledger_and_leaves_the_folder_alone(tmp_path):
    import subprocess
    git = lambda at, *a: subprocess.run(['git', '-C', str(at), '-c', 'user.name=t', '-c', 'user.email=t@example.com', *a], check=True, capture_output=True, text=True).stdout
    seed = lay(tmp_path / 'seed/live', ['2026-12-19']).parent; (seed / '.gitignore').write_text('live/data/\n'); git(tmp_path, 'init', '-q', '-b', 'main', 'seed'); git(seed, 'add', '.'); git(seed, 'commit', '-qm', 'x'); git(tmp_path, 'clone', '-q', '--bare', 'seed', 'hub'); git(tmp_path, 'clone', '-q', 'hub', 'daily')
    d = tmp_path / 'daily'; git(d, 'config', 'user.name', 't'); git(d, 'config', 'user.email', 't@example.com'); lay(d / 'live', ['2026-12-19', '2026-12-21']); (d / '.gitignore').write_text('changed locally'); (d / 'secret.txt').write_text('stay here')
    assert M.publish(d) == ['2026-12-21.csv', 'pages-2026-12-21.csv'] and M.publish(d) == []
    assert git(tmp_path / 'hub', 'show', '--name-only', '--format=', 'main').split() == ['live/ledger/2026-12-21.csv', 'live/ledger/SHA256SUMS', 'live/ledger/pages-2026-12-21.csv'] and (d / '.gitignore').read_text() == 'changed locally'
