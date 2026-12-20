import json, sys, re
import numpy as np, pandas as pd, scipy.sparse as sp
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
B = sys.argv[1]; rng = np.random.default_rng(0)
df = pd.read_parquet(B + '/snap.parquet'); ep = pd.read_parquet(B + '/epss.parquet')
kev = pd.DataFrame(json.load(open(B + '/kev.json'))['vulnerabilities'])
kev['dateAdded'] = pd.to_datetime(kev.dateAdded); kd = kev.drop_duplicates('cveID').set_index('cveID').dateAdded
df['day0'] = df['first'].dt.floor('D'); df = df[df.day0 >= '2023-09-01'].copy()
df['lag'] = (df.cve.map(kd) - df.day0).dt.days
AGES = sorted(df.age.unique()); H = 90; df['y'] = ((df.lag > 1) & (df.lag <= H)).astype(int); df['already'] = df.lag <= 1
norm = lambda s: re.sub(r'[^a-z0-9]', '', str(s).lower())
df['v'] = df.get('kvendor', df.vendor).fillna('').str.split('|').str[0].map(norm)
kev['v'] = kev.vendorProject.map(norm); kh = kev.groupby('v').dateAdded.apply(lambda s: np.sort(s.values)).to_dict()
def hist(v, d):                                        # KEV entries for this vendor strictly before day d
    a = kh.get(v); return 0 if a is None else int(np.searchsorted(a, np.datetime64(d), 'left'))
df['vh'] = [hist(v, d) for v, d in zip(df.v, df.day0)]
tok = lambda p, s: ' '.join(p + norm(x) for x in str(s or '').split('|') if norm(x))
df['txt'] = (df.title.fillna('') + ' ' + df.desc.fillna('')).str.replace(r'CVE-\d+-\d+', ' ', regex=True)
df['cat'] = [' '.join([tok('cna_', a), tok('ven_', b), tok('prd_', c), tok('cwe_', d), tok('dom_', e), tok('tag_', t)])
             for a, b, c, d, e, t in zip(df.cna, df.vendor, df['product'], df.cwe, df.dom, df.tags)]
vec = df.vec.fillna('')
num = np.c_[df.cvss.fillna(0) / 10, df.cvss.isna(), np.log1p(df.vh), np.log1p(df.nref), np.log1p(df.desc.fillna('').str.len()) / 8,
            vec.str.contains('AV:N'), vec.str.contains('PR:N'), vec.str.contains('UI:N')].astype(float)
df['row'] = range(len(df)); df['Q'] = df.day0.dt.to_period('Q')
ep0 = ep[ep.age == 0].set_index('cve').epss
for a in (0, 7, 30):
    e = ep[ep.age == a].drop_duplicates('cve').set_index('cve').epss; df[f'epss{a}'] = df.cve.map(e).fillna(-1)
END = pd.Timestamp('2026-09-18'); preds = []; coefs = None
for q in pd.period_range('2025Q1', '2026Q3', freq='Q'):
    s = q.start_time
    for age in AGES:
        a = df[(df.age == age) & ~df.already]
        tr = a[a.day0 < s - pd.Timedelta(days=H + 1)]; te = a[(a.Q == q) & (a.day0 <= END)]
        if age: tr = tr[~(tr.lag <= age)]               # train on cases still undecided at that age
        tv = TfidfVectorizer(ngram_range=(1, 2), min_df=5, sublinear_tf=True, max_features=200000)
        cv = TfidfVectorizer(token_pattern=r'\S+', min_df=3, use_idf=False)
        mk = lambda d, fit: sp.hstack([(tv.fit_transform if fit else tv.transform)(d.txt), (cv.fit_transform if fit else cv.transform)(d['cat']), sp.csr_matrix(num[d.row])]).tocsr()
        Xtr, Xte = mk(tr, 1), mk(te, 0)
        m = LogisticRegression(C=10, class_weight={0: 1, 1: 50}, max_iter=400, solver='liblinear').fit(Xtr, tr.y)
        t = te[['cve', 'day0', 'v', 'cna', 'y', 'lag', 'cvss', 'vh', 'ssvc', 'epss0', 'epss7', 'epss30']].copy()
        t['age'] = age; t['q'] = str(q); t['model'] = m.decision_function(Xte); preds.append(t)
    print(q, len(tr), int(tr.y.sum()), len(te), int(te.y.sum()), flush=True)
P = pd.concat(preds); P['week'] = P.day0.dt.to_period('W'); P.to_parquet(B + '/preds.parquet')

def picked(d, col, b):                                 # expected selection under random ties, top b of each week
    x = d[col].fillna(-1); r = x.groupby(d.week)
    n = d.groupby('week')[col].transform('size'); k = np.ceil(b * n)
    lo = r.rank(method='min', ascending=False); hi = r.rank(method='max', ascending=False)
    return ((k - lo + 1) / (hi - lo + 1)).clip(0, 1)
D0 = P[P.age == 0].copy(); res = {}
print('\ntest CVEs', len(D0), 'positives', int(D0.y.sum()))
for b in (.01, .05, .10):
    for c in ('cvss', 'epss0', 'vh', 'model'):
        D0[f'{c}@{b}'] = picked(D0, c, b); res[(c, b)] = D0.loc[D0.y == 1, f'{c}@{b}'].mean()
print(pd.Series(res).unstack().mul(100).round(1))
for c in ('epss0', 'cvss', 'vh', 'model'): print(c, 'AP', round(average_precision_score(D0.y, D0[c].fillna(-1)), 4), 'AUC', round(roc_auc_score(D0.y, D0[c].fillna(-1)), 3))
pos = D0[D0.y == 1]; g = {v: i for v, i in pos.groupby('v').groups.items()}; vs = list(g)
def boot(a, b):
    num_ = pos.groupby('v')[[a, b]].sum(); n = pos.groupby('v').size(); out = []
    for _ in range(4000):
        i = rng.integers(0, len(vs), len(vs)); out.append((num_[a].values[i].sum() - num_[b].values[i].sum()) / n.values[i].sum())
    return np.percentile(out, [2.5, 97.5]).round(3)
print('model - EPSS at 5%:', round((pos['model@0.05'] - pos['epss0@0.05']).mean(), 3), boot('model@0.05', 'epss0@0.05'))
print('model - vendor history at 5%:', round((pos['model@0.05'] - pos['vh@0.05']).mean(), 3), boot('model@0.05', 'vh@0.05'))
print(pos.groupby('q')[['cvss@0.05', 'epss0@0.05', 'vh@0.05', 'model@0.05']].mean().mul(100).round(0).assign(n=pos.groupby('q').size()))

print('\nWAITING: share of all later-attacked CVEs caught before the attack date, 5% budget')
allpos = D0[D0.y == 1].cve
for t in (0, 7, 30):
    x = P[P.age == (t if t in AGES else 0)].copy(); x['m'] = picked(x, 'model', .05); x['e'] = picked(x, f'epss{t}', .05)
    ok = x[(x.y == 1)].set_index('cve'); live = ok.lag > max(t, 1)
    print(t, 'already attacked while waiting', round(100 * (1 - live.mean()), 1), 'model', round(100 * (ok.m * live).sum() / len(allpos), 1), 'EPSS', round(100 * (ok.e * live).sum() / len(allpos), 1),
          '| among still-open: model', round(100 * ok.m[live].mean(), 1), 'EPSS', round(100 * ok.e[live].mean(), 1))
z = df[(df.age == 0) & df.lag.notna() & (df.day0 <= END) & (df.day0 >= '2025-01-01')]
print('\nAll KEV CVEs published in test window', len(z), 'already in KEV within 1 day', int(z.already.sum()), 'lag quantiles of the rest', z[~z.already].lag.quantile([.25, .5, .75]).tolist())
a0 = df[df.age == 0]; mq = a0.groupby('Q').agg(n=('cve', 'size'), no_cvss=('cvss', lambda s: s.isna().mean()), no_cwe=('cwe', lambda s: (s.fillna('') == '').mean()))
print('\nWhat the record contains on day 0\n', mq.round(3))
