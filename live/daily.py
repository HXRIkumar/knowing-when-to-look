"""Score every CVE published on a day, save the prediction, rebuild the page.
python daily.py                 newest finished UTC day + today so far
python daily.py 2026-12-17 ...  chosen days
A finished day's ledger file is never overwritten."""
import sys, io, gzip, json, hashlib, pathlib, threading, http.client, urllib.request, joblib, concurrent.futures as cf
import numpy as np, pandas as pd
from common import *

ROOT = pathlib.Path(__file__).parent; LED = ROOT / 'ledger'; VIEW = ROOT / 'data/days'; VIEW.mkdir(parents=True, exist_ok=True); REC = ROOT / 'data/records'
BUDGET, STUDY = .05, .15; NOW = pd.Timestamp.now('UTC').tz_localize(None); TODAY = NOW.floor('D')
def get(url, tries=3):
    for i in range(tries):
        try: return urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'cve-triage-study'}), timeout=60).read()
        except Exception:
            if i == tries - 1: raise

HOST = 'raw.githubusercontent.com'; LOCAL = threading.local()
def record(url):
    """Download one CVE record, reusing one connection per thread. Fails loudly: a missing record must not be skipped."""
    for i in range(6):
        try:
            if getattr(LOCAL, 'c', None) is None: LOCAL.c = http.client.HTTPSConnection(HOST, timeout=8)
            LOCAL.c.request('GET', url.split(HOST, 1)[1], headers={'User-Agent': 'cve-triage-study'})
            r = LOCAL.c.getresponse(); body = r.read()
            if r.status != 200: raise OSError(f'{r.status} for {url}')
            return json.loads(body)
        except (OSError, http.client.HTTPException):
            if getattr(LOCAL, 'c', None): LOCAL.c.close()
            LOCAL.c = None
            if i == 5: raise

def live_records(day, log):
    urls = {x['cveId']: x['githubLink'] for e in log if e['fetchTime'][:10] == day for x in e.get('new', [])}
    recs = []
    with cf.ThreadPoolExecutor(8) as ex:
        for r in ex.map(record, urls.values()):
            recs.append(r)
            if len(recs) % 50 == 0 or len(recs) == len(urls): print(f'{day}: downloaded {len(recs)} of {len(urls)}', flush=True)
    return pd.DataFrame([feats(r) for r in recs if r['cveMetadata'].get('state') == 'PUBLISHED'])

def checklist(r):
    """Simple first rule for 'is the public record enough?'. Not yet validated."""
    s = lambda x: '' if x is None or x != x else str(x)
    ok = {'Severity score': r.cvss == r.cvss and r.cvss is not None, 'Type of weakness': bool(s(r.cwe)),
          'Product named': s(r['product']).lower() not in ('', 'n/a'), 'Detailed description': len(s(r.desc)) >= 200,
          'Official advisory or fix link': any(t in s(r.tags) for t in ('patch', 'vendor-advisory')), 'Known-exploit check': bool(s(r.ssvc))}
    return [k for k, v in ok.items() if v], [k for k, v in ok.items() if not v]

WORDS = {'cna_': 'reported by: ', 'ven_': 'company: ', 'prd_': 'product: ', 'cwe_': 'weakness type: ', 'dom_': 'link to: ', 'tag_': 'link type: '}
def clue(name, kind): return WORDS[name[:4]] + name[4:] if kind == 'cat' else ('text: "' + name + '"' if kind == 'txt' else name)

def run(day, b, kev, log, snap):
    d = pd.Timestamp(day); s = snap[snap.day0 == d]; final = d < TODAY
    source = 'official history' if len(s) and d < snap.day0.max() else 'live download'
    saved = REC / f'{day}.parquet'                          # a finished day's records are kept as first downloaded
    df = s.copy() if source == 'official history' else pd.read_parquet(saved) if final and saved.exists() and (LED / f'{day}.csv').exists() else live_records(day, log)
    if df.empty: print(day, 'no records'); return
    df['day0'] = d; REC.mkdir(exist_ok=True); df.to_parquet(saved); df = prepare(df, kev); X = matrix(df, b['tv'], b['cv'])
    df['score'] = b['m'].decision_function(X)
    df['epss'] = np.nan                                     # a CVE usually first appears in the next morning's EPSS file
    for x in (day, str((d + pd.Timedelta(days=1)).date())):
        try: e = pd.read_csv(io.BytesIO(gzip.decompress(get(f'https://epss.empiricalsecurity.com/epss_scores-{x}.csv.gz', 1))), comment='#').set_index('cve').epss
        except Exception: continue
        df['epss'] = df.epss.fillna(df.cve.map(e))
    df = df.sort_values(['score', 'cve'], ascending=[False, True]).reset_index(drop=True); df['rank'] = df.index + 1
    k, p = int(np.ceil(BUDGET * len(df))), int(np.ceil(STUDY * len(df))); df['flagged'] = df['rank'] <= k
    X = matrix(df.head(p), b['tv'], b['cv']).multiply(b['m'].coef_[0]).tocsr()
    names = [(n, 'txt') for n in b['tv'].get_feature_names_out()] + [(n, 'cat') for n in b['cv'].get_feature_names_out()] + [(n, 'num') for n in NUM]
    rows = []
    for i, r in df.head(p).iterrows():
        x = X[i]; o = np.argsort(-x.data)[:5]; have, miss = checklist(r); n = lambda v: None if v is None or v != v else float(v)
        rows.append(dict(cve=r.cve, rank=int(r['rank']), vendor=r.vendor, product=r['product'], title=r.title or '', desc=r.desc or '', cvss=n(r.cvss), epss=n(r.epss),
                         ssvc=r.ssvc if isinstance(r.ssvc, str) else None, have=have, miss=miss, clues=[clue(*names[x.indices[j]]) for j in o if x.data[j] > 0]))
    f = LED / f'{day}.csv'
    if final:
        if not f.exists():
            out = df[['rank', 'cve', 'score', 'flagged', 'cvss', 'epss']].copy(); out['score'] = out.score.round(5)
            out['scored_at_utc'] = NOW.strftime('%Y-%m-%dT%H:%M:%SZ'); out['model_cutoff'] = b['meta']['cutoff']; out.to_csv(f, index=False)
            with open(LED / 'SHA256SUMS', 'a') as h: h.write(hashlib.sha256(f.read_bytes()).hexdigest() + f'  {day}.csv\n')
        else: print(day, 'ledger already saved, kept as it was')
    json.dump(dict(day=day, total=len(df), budget=k, final=final, source=source, scored=NOW.strftime('%d %b %Y, %H:%M UTC'),
                   on_time=(NOW - d).days <= 1, rows=rows), open(VIEW / f'{day}.json', 'w'))
    print(day, len(df), 'scored,', k, 'flagged,', source, '' if final else '(day not finished: preview only)')

def build(kev, meta):
    added = {c: str(x.date()) for c, x in zip(kev.cveID, kev.dateAdded)}
    days = [json.load(open(p)) for p in sorted(VIEW.glob('*.json'), reverse=True)]
    for d in days:
        f = ROOT / f"data/agent/{d['day']}.json"; seen = json.load(open(f)) if f.exists() else {}; k = d['budget']
        order = combined({r['cve']: r['rank'] for r in d['rows']}, seen) if seen else [r['cve'] for r in d['rows']]
        at = {c: i + 1 for i, c in enumerate(order)}; picks = set(order[:k])
        d['rows'] = sorted((r | dict(agent=seen.get(r['cve']), model_rank=r['rank'], rank=at[r['cve']], kev=added.get(r['cve'])) for r in d['rows'] if r['cve'] in picks), key=lambda r: r['rank'])
        d['known'] = d['attacked'] = d['caught'] = 0; f = LED / f"{d['day']}.csv"
        if f.exists():
            l = pd.read_csv(f); lag = (pd.to_datetime(l.cve.map(added)) - pd.Timestamp(d['day'])).dt.days; d['known'] = int((lag <= 1).sum()); hit = l[lag > 1]; d['attacked'], d['caught'] = len(hit), int(hit.cve.isin(picks).sum())
    blob = json.dumps(dict(days=days, meta=meta, results=json.load(open(ROOT / 'results.json')), limits=json.load(open(ROOT / 'limits.json')))).replace('<', '\\u003c')
    page = (ROOT / 'template.html').read_text().replace('/*DATA*/null', blob)
    for out in (ROOT / 'index.html', ROOT.parent / 'docs/index.html'): out.write_text(page)      # docs/ is the public page

if __name__ == '__main__' and sys.argv[1:] == ['page']:      # rebuild the page only, after the agent has run
    build(load_kev(ROOT / 'data/kev.json'), joblib.load(ROOT / 'data/model.joblib')['meta'])
elif __name__ == '__main__':
    print('Getting the latest lists...', flush=True)
    raw = get('https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'); json.loads(raw)
    (ROOT / 'data/kev.json').write_bytes(raw); kev = load_kev(ROOT / 'data/kev.json'); b = joblib.load(ROOT / 'data/model.joblib')
    snap = pd.read_parquet(ROOT / 'data/snap.parquet'); snap = snap[snap.age == 0].copy(); snap['day0'] = snap['first'].dt.floor('D')
    days = sys.argv[1:] or [str((TODAY - pd.Timedelta(days=1)).date()), str(TODAY.date())]
    log = json.loads(get('https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json'))
    for day in days: run(day, b, kev, log, snap)
    build(kev, b['meta'])
