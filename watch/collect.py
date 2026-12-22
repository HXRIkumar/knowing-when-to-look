"""Rebuild data/cases.parquet and data/epss.npz from public sources. About 30 minutes and 4 GB, mostly downloads.
python collect.py <empty folder>   needs live/data/snap.parquet and live/data/kev.json (see README)

The date of every signal is when it became public, taken from the public git history of its source:
exploit code: the CVE first listed in nomi-sec/PoC-in-GitHub. Scanner template: merged into nuclei-templates. Metasploit: merged into metasploit-framework.
CISA notes: first commit with that note in cisagov/vulnrichment."""
import datetime as D, json, os, pathlib, re, subprocess, sys, warnings; warnings.filterwarnings('ignore')
from concurrent.futures import ProcessPoolExecutor
import numpy as np, pandas as pd
ROOT = pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT / 'live')); HERE = pathlib.Path(__file__).parent; CVE = r'(CVE-\d+-\d+)'; LAST = D.date(2026, 12, 21)
from common import load_kev, prepare, matrix
REPOS = dict(poc=('nomi-sec/PoC-in-GitHub', ['20*'], CVE + r'\.json'), nuclei=('projectdiscovery/nuclei-templates', ['*CVE-*.yaml', '*cve-*.yaml'], CVE), msf=('rapid7/metasploit-framework', ['modules'], r'^modules/(.+)\.(?:rb|py|go)$'))

def added(folder, name):
    """When each file first reached the main branch."""
    repo, paths, rx = REPOS[name]; g = folder / name
    if not g.exists(): subprocess.run(['git', 'clone', '-q', '--filter=blob:none', '--no-checkout', f'https://github.com/{repo}.git', str(g)], check=True)
    out = subprocess.run(['git', '-C', str(g), 'log', '--first-parent', '-m', '--no-renames', '--diff-filter=A', '--name-only', '--format=C %ct', '--', *paths], capture_output=True, text=True, check=True).stdout; R, t = {}, None
    for l in out.splitlines():
        if l.startswith('C '): t = int(l[2:])
        elif m := re.search(rx, l, re.I): k = m[1] if name == 'msf' else m[1].upper(); R[k] = min(t, R.get(k, t))
    if name != 'msf': return R
    meta = json.loads(subprocess.run(['git', '-C', str(g), 'show', 'HEAD:db/modules_metadata_base.json'], capture_output=True, text=True, check=True).stdout); M = {}
    for v in meta.values():
        t = R.get(re.sub(r'\.(rb|py|go)$', '', re.sub(r'^modules/', '', v.get('path', '').strip('/'))))
        for r in v.get('references', []):
            if t and r.startswith('CVE-'): M[r] = min(t, M.get(r, t))
    return M

def notes(folder):
    g = folder / 'vulnrichment'
    if not g.exists(): subprocess.run(['git', 'clone', '-q', '--no-checkout', 'https://github.com/cisagov/vulnrichment.git', str(g)], check=True)
    p = subprocess.Popen(['git', '-C', str(g), 'log', '--reverse', '--no-renames', '-p', '-U0', '--format=C %ct', '--', '20*'], stdout=subprocess.PIPE, text=True, errors='replace'); R = dict(poc={}, active={}); t = c = None
    for l in p.stdout:
        if l.startswith('C '): t = int(l[2:])
        elif l.startswith('+++ '): m = re.search(CVE, l); c = m and m[1]
        elif c and (m := re.match(r'\+ *"Exploitation": *"(\w+)"', l)) and (v := m[1].lower()) in R: R[v][c] = min(t, R[v].get(c, t))
    return R

def population():
    s = pd.read_parquet(ROOT / 'live/data/snap.parquet'); s = s[(s.age == 0) & (s['first'] >= '2023-09-01')].copy(); s['day0'] = s['first'].dt.floor('D'); K = load_kev(ROOT / 'live/data/kev.json'); s = prepare(s, K)
    lag = (s.cve.map(K.drop_duplicates('cveID').set_index('cveID').dateAdded) - s.day0).dt.days; s['y'] = lag.between(2, 90).astype(int); return s[~(lag <= 1)]
def first_day(q):
    """The project's own ranking model, trained only on cases whose 90 days were over before the quarter."""
    from sklearn.feature_extraction.text import TfidfVectorizer; from sklearn.linear_model import LogisticRegression
    s = population(); a = pd.Period(q).start_time; tr = s[s.day0 < a - pd.Timedelta(days=91)]; te = s[(s.day0 >= a) & (s.day0 < pd.Period(q).end_time)]
    tv = TfidfVectorizer(ngram_range=(1, 2), min_df=5, sublinear_tf=True, max_features=200000).fit(tr.txt); cv = TfidfVectorizer(token_pattern=r'\S+', min_df=3, use_idf=False).fit(tr['cat'])
    m = LogisticRegression(C=10, class_weight={0: 1, 1: 50}, max_iter=400, solver='liblinear').fit(matrix(tr, tv, cv), tr.y); return te[['cve', 'day0', 'v', 'vh', 'cvss']].assign(m0=m.decision_function(matrix(te, tv, cv)))

def epss(folder, d):
    """Daily EPSS of each case for 90 days, carried forward over missing days, stored as daily steps."""
    import gzip; e = folder / 'epss'; e.mkdir(exist_ok=True); days = [D.date(2024, 10, 1) + D.timedelta(i) for i in range((LAST - D.date(2024, 10, 1)).days + 1)]
    (e / 'urls').write_text(''.join(f'url="https://epss.empiricalsecurity.com/epss_scores-{x}.csv.gz"\noutput="{x}.csv.gz"\n' for x in days if not (e / f'{x}.csv.gz').exists())); subprocess.run(['curl', '-sSfL', '--retry', '4', '--parallel', '--parallel-max', '8', '-K', 'urls'], cwd=e)
    k = d[d.day0 >= '2024-10-01']; I = pd.Index(k.cve); d0 = k.day0.to_numpy().astype('datetime64[D]'); M = np.full((len(k), 91), np.nan)
    for x in days:
        if not (e / f'{x}.csv.gz').exists(): print('no EPSS file for', x); continue
        t = pd.read_csv(gzip.open(e / f'{x}.csv.gz'), skiprows=1, usecols=['cve', 'epss']); i = I.get_indexer(t.cve); m = i >= 0; i = i[m]; a = (np.datetime64(x) - d0[i]).astype(int); q = (a >= 0) & (a <= 90); M[i[q], a[q]] = t.epss.to_numpy()[m][q]
    for a in range(1, 91): M[:, a] = np.where(np.isnan(M[:, a]), M[:, a - 1], M[:, a])
    np.savez_compressed(HERE / 'data/epss.npz', cve=k.cve.to_numpy().astype('U20'), step=np.diff(np.round(np.nan_to_num(M) * 1e5).astype(np.int32), axis=1, prepend=0))

if __name__ == '__main__':
    if len(sys.argv) != 2: sys.exit(__doc__)
    folder = pathlib.Path(sys.argv[1]).resolve(); folder.mkdir(exist_ok=True)
    with ProcessPoolExecutor(3) as ex: d = pd.concat(ex.map(first_day, [str(q) for q in pd.period_range('2024Q2', '2026Q4', freq='Q')])).drop_duplicates('cve')
    n = notes(folder); z = pd.DataFrame({**{k: pd.Series(added(folder, k), dtype=float) for k in REPOS}, 'spoc': pd.Series(n['poc'], dtype=float), 'sact': pd.Series(n['active'], dtype=float)}).apply(lambda s: pd.to_datetime(s, unit='s').dt.floor('D'))
    d = d.join(z, on='cve').sort_values(['day0', 'cve']).reset_index(drop=True); d.to_parquet(HERE / 'data/cases.parquet', compression='zstd'); print(len(d), 'cases'); epss(folder, d)
