"""Shared features. Same features as ../pilot/code/pilot.py, so the live score matches the tested model."""
import json, re
import numpy as np, pandas as pd, scipy.sparse as sp

norm = lambda s: re.sub(r'[^a-z0-9]', '', str(s).lower())
tok = lambda p, s: ' '.join(p + norm(x) for x in str(s or '').split('|') if norm(x))

def load_kev(path):
    k = pd.DataFrame(json.load(open(path))['vulnerabilities'])
    k['dateAdded'] = pd.to_datetime(k.dateAdded); k['v'] = k.vendorProject.map(norm)
    return k

def prepare(df, kev):
    df = df.copy().reset_index(drop=True)
    hist = kev.groupby('v').dateAdded.apply(lambda s: np.sort(s.values)).to_dict()
    df['v'] = df.vendor.fillna('').str.split('|').str[0].map(norm)
    df['vh'] = [int(np.searchsorted(hist[v], np.datetime64(d), 'left')) if v in hist else 0 for v, d in zip(df.v, df.day0)]
    df['txt'] = (df.title.fillna('') + ' ' + df.desc.fillna('')).str.replace(r'CVE-\d+-\d+', ' ', regex=True)
    cols = zip(df.cna, df.vendor, df['product'], df.cwe, df.dom, df.tags)
    df['cat'] = [' '.join(tok(p, x) for p, x in zip(('cna_', 'ven_', 'prd_', 'cwe_', 'dom_', 'tag_'), r)) for r in cols]
    return df

NUM = ['severity score', 'no severity score', 'vendor attacked before', 'number of links', 'length of description',
       'reachable over the network', 'no login needed', 'no user action needed']
def numeric(df):
    vec = df.vec.fillna('').astype(str); cvss = pd.to_numeric(df.cvss, errors='coerce')
    return np.c_[cvss.fillna(0) / 10, cvss.isna(), np.log1p(df.vh), np.log1p(df.nref), np.log1p(df.desc.fillna('').str.len()) / 8,
                 vec.str.contains('AV:N'), vec.str.contains('PR:N'), vec.str.contains('UI:N')].astype(float)

def matrix(df, tv, cv):
    return sp.hstack([tv.transform(df.txt), cv.transform(df['cat']), sp.csr_matrix(numeric(df))]).tocsr()

def feats(r):
    """Fields from one official CVE record (copied from ../pilot/code/extract.py)."""
    c = r['containers']; cna = c.get('cna', {}); blocks = [cna] + c.get('adp', []); cvss = vec = ssvc = None
    for b in blocks:
        for m in b.get('metrics', []) or []:
            for key in ('cvssV4_0', 'cvssV3_1', 'cvssV3_0'):
                if key in m and cvss is None: cvss, vec = m[key].get('baseScore'), m[key].get('vectorString')
            o = m.get('other', {})
            if b is not cna and o.get('type') == 'ssvc':
                for x in o.get('content', {}).get('options', []): ssvc = x.get('Exploitation', ssvc)
    aff = cna.get('affected', []) or []; refs = [x.get('url', '') for x in cna.get('references', [])]
    return dict(cve=r['cveMetadata']['cveId'], cna=r['cveMetadata'].get('assignerShortName'), title=cna.get('title', ''),
        desc=' '.join(x.get('value', '') for x in cna.get('descriptions', []) if x.get('lang', 'en').startswith('en')),
        vendor='|'.join(sorted({str(a.get('vendor', '')) for a in aff}))[:200], product='|'.join(sorted({str(a.get('product', '')) for a in aff}))[:300],
        cwe='|'.join(x['cweId'] for p in cna.get('problemTypes', []) for x in p.get('descriptions', []) if x.get('cweId')),
        cvss=cvss, vec=vec, ssvc=ssvc, nref=len(refs), dom='|'.join(sorted({u.split('/')[2] for u in refs if u.count('/') >= 2}))[:300],
        tags='|'.join(sorted({t for x in cna.get('references', []) for t in x.get('tags', []) or []})))

def combined(model_rank, agent):
    """The tested order: the ranking model's position and the agent's risk count equally, inside the studied group."""
    d = pd.DataFrame(dict(m=pd.Series(model_rank), a=pd.Series({c: x['score'] for c, x in agent.items()}))).dropna()
    s = (-d.m).rank(pct=True) + d.a.rank(pct=True); return s.sort_values(ascending=False, kind='stable').index.tolist()
