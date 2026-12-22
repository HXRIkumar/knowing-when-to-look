"""The past test: predict with the outcome hidden, lock the answers, then look. Rules: PAST_RULES.md
python past.py cases   choose the cases, write the prompts without any outcome
python past.py lock    turn the model's raw answers into results/past-*-answers.csv with their fingerprint (commit and push before scoring)
python past.py score   compare the locked answers with what happened"""
import asyncio, hashlib, json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import numpy as np, pandas as pd
import graph as G
from config import ROOT, Settings
from evidence import Evidence, load_kev, norm
from guardrails import is_quoted
from sufficiency import Boot, LOOK, OUT, above_others, halves, order, place, rule, top
import wider as W
KEEP = ROOT / 'live/data/study/past'; START, END, NEW, KEV = '2025-01-01', '2026-12-12', '2026-09-19', '2026-12-18'; OTHERS, OTHERS_B = 600, 1000
SPOKEN = r'in the wild|actively (?:being )?exploit|active exploitation|being exploited|(?:has|have|been|was|were) exploited|exploited in'

def studied():
    """The ranking model's top 15% of each week, over the whole period. No outcome in here."""
    s = pd.read_parquet(ROOT / 'paper/data/scores.parquet', columns=['cve', 'day0', 'v', 'lr']).rename(columns=dict(lr='score')); p = pd.read_parquet(ROOT / 'live/data/study/advisory-pool.parquet', columns=['cve', 'day0', 'v', 'score']); P = pd.concat([s, p[p.day0 >= NEW]]).drop_duplicates('cve')
    P['week'] = P.day0.dt.to_period('W').astype(str) + np.where(P.day0 >= NEW, 'b', 'a'); g = P.groupby('week').score; P['model'] = g.rank(pct=True); P['pool'] = g.rank(ascending=False, method='first') <= np.ceil(.15 * g.transform('size')); return P.reset_index(drop=True)
def outcomes(P):
    """Days from publication to CISA's listing and to the first report on the wider list."""
    k = load_kev(ROOT / 'live/data/kev.json'); k = k[k.dateAdded <= KEV].drop_duplicates('cveID').set_index('cveID').dateAdded; w = W.reports(ROOT / 'live/data/study/gcve-2026-12-22.parquet').groupby('cve')['first'].min(); w = w[w <= KEV]
    days = lambda m: (P.cve.map(m) - P.day0).dt.days; return pd.DataFrame(dict(cve=P.cve, cisa=days(k), wide=days(w)))

def cases():
    P = studied(); P = P[P.pool]; o = outcomes(P); hit = (o.cisa.between(2, 90) | o.wide.between(2, 90)).values; quiet = (o.cisa.isna() & o.wide.isna()).values; KEEP.mkdir(parents=True, exist_ok=True)
    A = pd.concat([P[hit], P[quiet].sample(OTHERS, random_state=0)]); b = (P.day0 >= NEW).values; B = pd.concat([P[hit & b], P[quiet & b].sample(OTHERS_B, random_state=0)])
    for n, c in (('A', A), ('B', B)): c = c.sample(frac=1, random_state=1)[['cve', 'day0', 'v', 'week', 'model']]; c.to_csv(OUT / f'past-{n}-cases.csv', index=False); print(n, len(c), 'cases')          # random order, nothing says which were attacked
    snap = pd.read_parquet(ROOT / 'live/data/snap.parquet'); snap = snap[snap.age == 0].copy(); snap['day0'] = snap['first'].dt.floor('D'); snap = snap[snap.day0 <= END]; ep = pd.read_parquet(sys.argv[2]); ep = ep[ep.age == 0].set_index('cve').epss.to_dict(); kev = load_kev(ROOT / 'live/data/kev.json')
    ev = Evidence(snap, kev, ep, fit_before=START)
    with open(KEEP / 'prompts.jsonl', 'w') as f:
        for c in pd.read_csv(OUT / 'past-A-cases.csv').cve: r = ev.record(c); e = ev.gather(c); f.write(json.dumps(dict(cve=c, record=G.record_input(r)[0]['content'], evidence=G.evidence_input(r, e)[0]['content']), ensure_ascii=False) + '\n')
    forms = {k: s.model_json_schema() for k, s in dict(first=G.Assessment, second=G.Reassessment).items()}; (KEEP / 'forms.json').write_text(json.dumps(dict(rules=G.RULES, **forms)))
    d = ev.df.set_index('cve').loc[pd.concat([A, B]).cve.unique()]; pd.DataFrame(dict(cve=d.index, spoken=((d.title.fillna('') + ' ' + d.desc.fillna('')).str.contains(SPOKEN, case=False) | (d.ssvc == 'active')).values)).to_csv(OUT / 'past-spoken.csv', index=False)
    snap[snap.cve.isin(B.cve)].to_parquet(KEEP / 'records-B.parquet')

if __name__ == '__main__': dict(cases=cases)[sys.argv[1]]()
