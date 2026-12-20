"""Point-in-time CVE table: the record exactly as it stood at the end of its first public day,
and again 7 and 30 days later. Source: git history of CVEProject/cvelistV5."""
import subprocess, json, sys, datetime as D, collections, re
import pandas as pd

REPO, OUT = sys.argv[1], sys.argv[2]
START = '2023-06-01'
# newest-last list of (time, path, blob) for every record change
log = subprocess.Popen(['git', '-C', REPO, 'log', '--reverse', '--no-renames', '--raw', '--no-abbrev',
                        '--format=C %ct', f'--since={START}', '--', 'cves'], stdout=subprocess.PIPE, text=True)
hist = collections.defaultdict(list); t = None
pre = set()
for line in log.stdout:
    if line.startswith('C '):
        t = int(line[2:])
    elif line.startswith(':'):
        meta, path = line.rstrip('\n').split('\t', 1)
        m = re.search(r'(CVE-\d+-\d+)\.json$', path)
        if not m: continue
        _, _, _, blob, st = meta.split()
        if st == 'D': continue
        if st != 'A' and m[1] not in hist: pre.add(m[1])     # existed before the window
        hist[m[1]].append((t, blob))
print('records changed', len(hist), 'pre-existing', len(pre), flush=True)

cat = subprocess.Popen(['git', '-C', REPO, 'cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
def blob(h):
    cat.stdin.write((h + '\n').encode()); cat.stdin.flush()
    n = int(cat.stdout.readline().split()[2]); b = cat.stdout.read(n); cat.stdout.read(1)
    return json.loads(b)

def feats(r):
    c = r['containers']; cna = c.get('cna', {})
    d = ' '.join(x.get('value', '') for x in cna.get('descriptions', []) if x.get('lang', 'en').startswith('en'))
    aff = cna.get('affected', []) or []
    cw = [x.get('cweId') for p in cna.get('problemTypes', []) for x in p.get('descriptions', []) if x.get('cweId')]
    best = None; vec = None
    for k, blk in [('cna', cna)] + [('adp', a) for a in c.get('adp', [])]:
        for m in blk.get('metrics', []) or []:
            for key in ('cvssV4_0', 'cvssV3_1', 'cvssV3_0'):
                if key in m and best is None:
                    best, vec = m[key].get('baseScore'), m[key].get('vectorString')
    ssvc = None
    for a in c.get('adp', []):
        for m in a.get('metrics', []) or []:
            o = m.get('other', {})
            if o.get('type') == 'ssvc':
                for x in o.get('content', {}).get('options', []):
                    if 'Exploitation' in x: ssvc = x['Exploitation']
    refs = [x.get('url', '') for x in cna.get('references', [])]
    tags = [t for x in cna.get('references', []) for t in x.get('tags', []) or []]
    return dict(desc=d, title=cna.get('title', ''), vendor='|'.join(sorted({str(a.get('vendor', '')) for a in aff}))[:200],
                product='|'.join(sorted({str(a.get('product', '')) for a in aff}))[:300], cwe='|'.join(cw),
                cvss=best, vec=vec, ssvc=ssvc, nref=len(refs),
                dom='|'.join(sorted({u.split('/')[2] for u in refs if u.count('/') >= 2}))[:300], tags='|'.join(sorted(set(tags))),
                kevref=any(a.get('title') == 'CISA ADP Vulnrichment' and 'kev' in json.dumps(a).lower() for a in c.get('adp', [])))

rows = []; DAY = 86400
for i, (cve, h) in enumerate(hist.items()):
    if cve in pre: continue
    pub = None
    for t, b in h:
        r = blob(b)
        if r['cveMetadata'].get('state') == 'PUBLISHED': pub = t; break
    if pub is None: continue
    end0 = (pub // DAY + 1) * DAY                      # end of first public UTC day
    for age in (0, 7, 30):
        last = [x for x in h if x[0] <= end0 + age * DAY][-1]
        r = blob(last[1])
        if r['cveMetadata'].get('state') != 'PUBLISHED': continue
        f = feats(r); f.update(cve=cve, age=age, first=pub, cna=r['cveMetadata'].get('assignerShortName'),
                               datepub=r['cveMetadata'].get('datePublished'), nver=len([x for x in h if x[0] <= end0 + age * DAY]))
        rows.append(f)
    if i % 50000 == 0: print(i, len(rows), flush=True)
df = pd.DataFrame(rows); df['first'] = pd.to_datetime(df['first'], unit='s')
df.to_parquet(OUT); print(df[df.age == 0].groupby(df['first'].dt.to_period('Q')).size())
