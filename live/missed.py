"""Which days of vendor pages were saved, and which were missed?
python missed.py            days since the forward test began
python missed.py collect    first bring in what the daily job saved in its own folder, then rebuild the page
python missed.py publish    push new ledger files to GitHub. Only files in live/ledger/, never page texts
A missed day can't be recovered: vendors may have edited their pages since. Exit code 1 means a day is missing that wasn't known before."""
import csv, datetime as dt, pathlib, shutil, subprocess, sys, tempfile
HERE = pathlib.Path(__file__).resolve().parent; DAILY = pathlib.Path.home() / 'knowing-when-to-look-daily/live'
FIRST, LAST = dt.date(2026, 12, 19), dt.date(2027, 1, 31); KNOWN = {'2026-12-20': 'the daily job did not exist yet'}

def collect(src, dst, parts=('ledger', 'data/pages', 'data/records', 'data/days')):
    """Copy only files that are not here yet. Nothing is overwritten, and the checksum list only grows."""
    new = []
    for part in parts:
        for f in sorted((src / part).glob('*')):
            to = dst / part / f.name
            final = part == 'ledger' or (src / f'ledger/{f.stem}.csv').exists()          # unfinished days stay out
            if f.is_file() and f.name != 'SHA256SUMS' and final and not to.exists(): to.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(f, to); new.append(f'{part}/{f.name}')
    have = (dst / 'ledger/SHA256SUMS').read_text().splitlines(); more = [l for l in (src / 'ledger/SHA256SUMS').read_text().splitlines() if l.split()[1] not in {h.split()[1] for h in have}]
    (dst / 'ledger/SHA256SUMS').write_text('\n'.join(have + more) + '\n'); return new

def publish(repo):
    """Commit and push from a clean temporary checkout of origin/main, so the folder itself and its other changes are never touched."""
    git = lambda *a, at=repo: subprocess.run(['git', '-C', str(at), *a], check=True, capture_output=True, text=True).stdout
    git('fetch', '-q', 'origin', 'main')
    with tempfile.TemporaryDirectory() as f:
        t = pathlib.Path(f) / 'main'; git('worktree', 'add', '-q', '--detach', str(t), 'origin/main')
        try:
            new = [n.split('/')[1] for n in collect(repo / 'live', t / 'live', ('ledger',))]
            if new:
                days = sorted({n[-14:-4] for n in new}); git('add', 'live/ledger', at=t); git('commit', '-q', '-m', 'data(live): predictions and page fingerprints for ' + ', '.join(days), at=t); git('push', '-q', 'origin', 'HEAD:main', at=t)
            return new
        finally: git('worktree', 'remove', '--force', str(t))

def status(ledger, today):
    out, d = [], FIRST
    while d <= LAST and d < today:
        f = ledger / f'pages-{d}.csv'; rows = list(csv.DictReader(open(f))) if f.exists() else None
        out.append((str(d), None if rows is None else (sum(int(r['characters']) > 0 for r in rows), len(rows)))); d += dt.timedelta(1)
    return out

if __name__ == '__main__':
    if sys.argv[1:] == ['publish']:
        try: new = publish(HERE.parent)
        except subprocess.CalledProcessError as e: sys.exit(f'Not pushed, the next run tries again: {e.stderr.strip()[-300:]}')
        print('Pushed ' + ', '.join(new) if new else 'Nothing new to push.'); sys.exit()
    if sys.argv[1:] == ['collect']:
        if HERE == DAILY.resolve(): sys.exit('Run this in the project folder, not in the daily one.')
        subprocess.run(['git', 'pull', '-q', '--ff-only'], cwd=HERE); print('\n'.join(collect(DAILY, HERE)) or 'Nothing new.'); subprocess.run([sys.executable, '-W', 'ignore', 'daily.py', 'page'], cwd=HERE, check=True)
    S = status(HERE / 'ledger', dt.datetime.now(dt.timezone.utc).date()); bad = [d for d, n in S if n is None]
    for d, n in S: print(d, 'MISSED' + (f' ({KNOWN[d]})' if d in KNOWN else '') if n is None else f'saved, pages for {n[0]} of {n[1]}')
    print(f'{len(S) - len(bad)} of {len(S)} days saved.'); sys.exit(bool(set(bad) - set(KNOWN)))
