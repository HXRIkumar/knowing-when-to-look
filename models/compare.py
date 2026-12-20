"""Compare stronger models with the pilot's logistic regression. Rules: MODEL_RULES.md
python compare.py <folder with snap.parquet, epss.parquet, kev.json> <emb.npy> <emb_ids.parquet> <secbert.parquet> [choose]
With `choose`, only the 2025 choosing period is scored and shown."""
import sys, pathlib, warnings; warnings.filterwarnings('ignore')
sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / 'live'))
from common import *
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score
B, EMB, IDS, FT = sys.argv[1:5]; OUT = pathlib.Path(__file__).parent / 'results'; OUT.mkdir(exist_ok=True)

kev = load_kev(B + '/kev.json'); df = pd.read_parquet(B + '/snap.parquet'); df = df[df.age == 0].copy()
df['day0'] = df['first'].dt.floor('D'); cna_of = df.drop_duplicates('cve').set_index('cve').cna
vend_days = df.assign(v=df.vendor.fillna('').str.split('|').str[0].map(norm)).groupby('v').day0.apply(lambda s: np.sort(s.values)).to_dict()
df = df[(df.day0 >= '2023-09-01') & (df.day0 <= '2026-09-18')]
df['lag'] = (df.cve.map(kev.drop_duplicates('cveID').set_index('cveID').dateAdded) - df.day0).dt.days
df = df[~(df.lag <= 1)]; df['y'] = ((df.lag > 1) & (df.lag <= 90)).astype(int); df = prepare(df, kev)

# attack history known strictly before each CVE's first day
def dates(keys): return pd.DataFrame(dict(k=keys, d=kev.dateAdded)).explode('k').dropna().groupby('k').d.apply(lambda s: np.sort(s.values)).to_dict()
def before(h, keys, days, window=None):
    out = []
    for k, d in zip(keys, days):
        a = h.get(k); d = np.datetime64(d)
        out.append(0 if a is None else np.searchsorted(a, d, 'left') - (np.searchsorted(a, d - np.timedelta64(window, 'D'), 'left') if window else 0))
    return np.log1p(np.array(out, float))
prod = df['product'].fillna('').str.split('|').str[0].map(norm); cwe1 = df.cwe.fillna('').str.split('|').str[0]
kv = dates(kev.v); extra = np.c_[before(kv, df.v, df.day0, 365), before(kv, df.v, df.day0, 90),
    before(dates(kev.v + '/' + kev['product'].map(norm)), df.v + '/' + prod, df.day0), before(dates(kev.cwes), cwe1, df.day0),
    before(dates(kev.cveID.map(cna_of)), df.cna, df.day0, 365), before(vend_days, df.v, df.day0)]
VEC = ['AV:N', 'AC:L', 'PR:N', 'PR:L', 'UI:N', 'S:C', 'C:H', 'I:H', 'A:H', 'VC:H', 'VI:H', 'VA:H', 'AT:N']
vec = np.c_[tuple(df.vec.fillna('').astype(str).str.contains(x, regex=False) for x in VEC)].astype(float)
num = numeric(df); pos = pd.Series(range(len(pd.read_parquet(IDS))), index=pd.read_parquet(IDS).cve); emb = np.load(EMB)[pos.reindex(df.cve).values]
ep = pd.read_parquet(B + '/epss.parquet'); df['epss'] = df.cve.map(ep[ep.age == 0].set_index('cve').epss).fillna(-1)
df['Q'] = df.day0.dt.to_period('Q'); y = df.y.values; LR = lambda X, t, C=10: LogisticRegression(C=C, class_weight={0: 1, 1: 50}, max_iter=400, solver='liblinear').fit(X, t)
BASE = pathlib.Path(B) / 'compare_base.parquet'
if not BASE.exists():                                 # the slow part, kept so the GPU model can be joined later
    parts = []
    for q in pd.period_range('2025Q1', '2026Q3', freq='Q'):
        tr = np.flatnonzero(df.day0 < q.start_time - pd.Timedelta(days=91)); te = np.flatnonzero(df.Q == q)
        tv = TfidfVectorizer(ngram_range=(1, 2), min_df=5, sublinear_tf=True, max_features=200000).fit(df.txt.iloc[tr])
        cv = TfidfVectorizer(token_pattern=r'\S+', min_df=3, use_idf=False).fit(df['cat'].iloc[tr])
        T, C = tv.transform(df.txt), cv.transform(df['cat']); out = df.iloc[te][['cve', 'day0', 'v', 'y', 'cvss', 'epss']].copy(); out['q'] = str(q)
        X = sp.hstack([T, C, num]).tocsr(); out['lr'] = LR(X[tr], y[tr]).decision_function(X[te])
        X = sp.hstack([T, C, num, extra, vec]).tocsr(); out['lr+'] = LR(X[tr], y[tr]).decision_function(X[te])
        X = sp.hstack([sp.csr_matrix(emb * 4), C, num]).tocsr(); out['emb'] = LR(X[tr], y[tr], 1).decision_function(X[te])
        svd = TruncatedSVD(64, random_state=0).fit(T[tr]); X = np.c_[svd.transform(T), num, extra, vec]
        h = HistGradientBoostingClassifier(learning_rate=.05, max_iter=300, max_leaf_nodes=15, min_samples_leaf=50, l2_regularization=10, random_state=0)
        out['trees'] = h.fit(X[tr], y[tr], sample_weight=np.where(y[tr], 50, 1)).decision_function(X[te]); parts.append(out); print(q, len(tr), y[tr].sum(), len(te), y[te].sum(), flush=True)
    pd.concat(parts).to_parquet(BASE)
if not pathlib.Path(FT).exists(): sys.exit('Saved. Waiting for the GPU model.')
P = pd.read_parquet(BASE); CHOOSE = 'choose' in sys.argv; P = P[P.q < '2026'].copy() if CHOOSE else P; P['week'] = P.day0.dt.to_period('W'); r = lambda c: P.groupby('week')[c].rank(pct=True)
P['mix'] = (r('lr+') + r('emb') + r('trees')) / 3; P['mix+epss'] = (r('mix') + r('epss')) / 2
P['secbert'] = P.cve.map(pd.read_parquet(FT).set_index('cve').secbert); assert P.secbert.notna().all()
P['mix2'] = (r('lr+') + r('emb') + r('trees') + r('secbert')) / 4

def picked(c, b=.05):
    x = P[c].fillna(-1); g = x.groupby(P.week); k = np.ceil(b * g.transform('size'))
    lo, hi = g.rank(method='min', ascending=False), g.rank(method='max', ascending=False); return ((k - lo + 1) / (hi - lo + 1)).clip(0, 1)
M = ['epss', 'cvss', 'lr', 'lr+', 'emb', 'trees', 'mix', 'mix+epss', 'secbert', 'mix2']
for c in M: P['@' + c] = picked(c)
if not CHOOSE: P.drop(columns='week').to_parquet(B + '/compare.parquet')
def boot(d, a, b, n=4000):
    g = d.groupby('v')[[a, b]].sum().assign(n=d.groupby('v').size()).values; i = np.random.default_rng(0).integers(0, len(g), (n, len(g))); s = g[i].sum(1)
    return np.percentile(100 * (s[:, 0] - s[:, 1]) / s[:, 2], [2.5, 97.5]).round(1)
res = {}
for name, m in dict(choosing_2025=P.q < '2026', confirming_2026=P.q >= '2026', after_15_Apr_2026=P.day0 >= '2026-04-15').items():
    A = P[m]; d = A[A.y == 1]; rows = []
    if d.empty: continue
    for c in M: rows.append([c, round(100 * d['@' + c].mean(), 1), round(roc_auc_score(A.y, A[c].fillna(-1)), 3), round(average_precision_score(A.y, A[c].fillna(-1)), 4), *boot(d, '@' + c, '@lr'), *boot(d, '@' + c, '@cvss')])
    t = pd.DataFrame(rows, columns=['model', 'recall@5%', 'AUC', 'AP', 'vs_lr_low', 'vs_lr_high', 'vs_cvss_low', 'vs_cvss_high']); t.to_csv(OUT / f'{name}.csv', index=False)
    print(f'\n{name}: {len(A)} CVEs, {len(d)} attacked\n', t.to_string(index=False), flush=True)
