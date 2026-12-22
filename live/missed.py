"""Which days of vendor pages were saved, and which were missed?
python missed.py            days since the forward test began
python missed.py collect    first bring in what the daily job saved in its own folder, then rebuild the page
A missed day can't be recovered: vendors may have edited their pages since. Exit code 1 means a day is missing that wasn't known before."""
import csv, datetime as dt, pathlib, shutil, subprocess, sys
HERE = pathlib.Path(__file__).resolve().parent; DAILY = pathlib.Path.home() / 'knowing-when-to-look-daily/live'
FIRST, LAST = dt.date(2026, 12, 19), dt.date(2027, 1, 31); KNOWN = {'2026-12-20': 'the daily job did not exist yet'}

def collect(src, dst):
    """Copy only files that are not here yet. Nothing is overwritten, and the checksum list only grows."""
    new = []
    for part in ('ledger', 'data/pages', 'data/records', 'data/days'):
        for f in sorted((src / part).glob('*')):
            to = dst / part / f.name
            final = part == 'ledger' or (src / f'ledger/{f.stem}.csv').exists()          # unfinished days stay out
            if f.is_file() and f.name != 'SHA256SUMS' and final and not to.exists(): to.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(f, to); new.append(f'{part}/{f.name}')
    have = (dst / 'ledger/SHA256SUMS').read_text().splitlines(); more = [l for l in (src / 'ledger/SHA256SUMS').read_text().splitlines() if l.split()[1] not in {h.split()[1] for h in have}]
    (dst / 'ledger/SHA256SUMS').write_text('\n'.join(have + more) + '\n'); return new

def status(ledger, today):
    out, d = [], FIRST
    while d <= LAST and d < today:
        f = ledger / f'pages-{d}.csv'; rows = list(csv.DictReader(open(f))) if f.exists() else None
        out.append((str(d), None if rows is None else (sum(int(r['characters']) > 0 for r in rows), len(rows)))); d += dt.timedelta(1)
    return out

if __name__ == '__main__':
    if sys.argv[1:] == ['collect']:
        if HERE == DAILY.resolve(): sys.exit('Run this in the project folder, not in the daily one.')
        print('\n'.join(collect(DAILY, HERE)) or 'Nothing new.'); subprocess.run([sys.executable, '-W', 'ignore', 'daily.py', 'page'], cwd=HERE, check=True)
    S = status(HERE / 'ledger', dt.datetime.now(dt.timezone.utc).date()); bad = [d for d, n in S if n is None]
    for d, n in S: print(d, 'MISSED' + (f' ({KNOWN[d]})' if d in KNOWN else '') if n is None else f'saved, pages for {n[0]} of {n[1]}')
    print(f'{len(S) - len(bad)} of {len(S)} days saved.'); sys.exit(bool(set(bad) - set(KNOWN)))
