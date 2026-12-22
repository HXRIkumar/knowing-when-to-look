"""Does test 1 hold with a wider list of attacks? Rules: WIDER_RULES.md
python wider.py download <catalogue.parquet> save the catalogues as they are today, about 3 minutes
python wider.py labels <catalogue.parquet>   write paper/data/wider.csv: the first report after publication, in days, for each reported CVE"""
import concurrent.futures as cf, json, pathlib, sys, urllib.request
import numpy as np, pandas as pd
ROOT = pathlib.Path(__file__).resolve().parents[1]; FILE = ROOT / 'paper/data/wider.csv'; OPEN = ['cisa-kev', 'enisa-cnw-kev', 'shadowserver', 'circl']

def download(path):
    def page(p):
        for i in range(4):
            try: return json.load(urllib.request.urlopen(urllib.request.Request(f'https://vulnerability.circl.lu/api/kev/?per_page=100&page={p}', headers={'User-Agent': 'cve-triage-study'}), timeout=50))
            except OSError:
                if i == 3: raise
    a = page(1); n = a['metadata']['count']
    with cf.ThreadPoolExecutor(4) as ex: R = a['data'] + [x for r in ex.map(page, range(2, -(-n // 100) + 1)) for x in r['data']]
    d = pd.DataFrame([dict(cve=x['vulnerability']['vulnId'], origin=x['gcve']['origin_uuid'][:8], expl=x['status']['exploited'], why=x['status'].get('status_reason'), src=e.get('source'), first=x['timestamps'].get('first_seen_at')) for x in R for e in x.get('evidence') or [{}]])
    d['first'] = pd.to_datetime(d['first'], utc=True, format='mixed').dt.tz_localize(None); assert len(R) >= n, f'only {len(R)} of {n} entries arrived'; d.to_parquet(path)

def reports(path):
    """Confirmed reports of the four open catalogues."""
    d = pd.read_parquet(path); d.loc[d.origin == '1a89b78e', 'src'] = 'circl'; d = d[d.src.isin(OPEN) & d.expl & (d.why == 'confirmed')].copy(); d['first'] = d['first'].dt.floor('D'); return d
def labels(path):
    d = reports(path)
    s = pd.read_parquet(ROOT / 'paper/data/scores.parquet', columns=['cve', 'day0']); first = d.groupby('cve')['first'].min(); s['days'] = (s.cve.map(first) - s.day0).dt.days
    s = s[s.days.notna()]; s['sources'] = s.cve.map(d.groupby('cve').src.agg(lambda x: '|'.join(sorted(set(x))))); s[['cve', 'days', 'sources']].astype({'days': int}).to_csv(FILE, index=False); print(len(s), 'reported')

def relabel(P):
    """The same cases with the wider outcome. `new` marks attacks that the original outcome did not contain."""
    days = P.cve.map(pd.read_csv(FILE).set_index('cve').days); Q = P.assign(old=P.y, y=days.between(2, 90).astype(int)); Q['new'] = (Q.y == 1) & (Q.old == 0); return Q[~(days <= 1)]

if __name__ == '__main__': dict(labels=labels, download=download)[sys.argv[1]](sys.argv[2]) if len(sys.argv) == 3 else print(__doc__)
