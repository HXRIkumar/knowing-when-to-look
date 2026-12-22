"""The past test: predict with the outcome hidden, lock the answers, then look. Rules: PAST_RULES.md
python past.py cases   choose the cases, write the prompts without any outcome
python past.py ask     part B: gpt-6-luna reads the records, at most 5 cents. Part A runs on GitHub: .github/workflows/past-test.yml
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
KEEP = ROOT / 'live/data/study/past'; START, END, NEW, KEV = '2025-01-01', '2026-12-12', '2026-09-19', '2026-12-18'; OTHERS, OTHERS_B = 600, 1000; OUTCOMES = ROOT / 'paper/data/past-outcomes.csv'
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

def ask():
    """Part B. The first question of the tested agent, unchanged."""
    from advisory_test import record_only
    from llm import ModelClient, ModelError
    c = pd.read_csv(OUT / 'past-B-cases.csv'); ev = record_only(pd.read_parquet(KEEP / 'records-B.parquet')); model = ModelClient(Settings(llm_mode='live')); before = model.ledger.spent()
    assert len(c) * 3.5e-5 < min(.05, model.ledger.remaining()), 'over the limit of 5 cents'
    async def go():
        gate = asyncio.Semaphore(6)
        async def one(x):
            async with gate:
                for wait in (5, 20, 40, None):                  # the same request again when the provider is busy
                    try: return dict(cve=x, first=(await model.complete('assess', instructions=G.RULES, input=G.record_input(ev.record(x)), schema=G.Assessment, max_output_tokens=120)).parsed.risk)
                    except ModelError as e:
                        if wait is None or 'insufficient_quota' in str(e.__cause__): print(str(e.__cause__)[:300]); raise
                        await asyncio.sleep(wait)
        return await asyncio.gather(*map(one, c.cve))
    pd.DataFrame(asyncio.run(go())).to_json(KEEP / 'raw-B.jsonl', orient='records', lines=True); print(f'spent ${model.ledger.spent() - before:.4f}, in total ${model.ledger.spent():.4f}')

def lock(part):
    c = pd.read_csv(OUT / f'past-{part}-cases.csv'); r = pd.read_json(KEEP / ('raw.jsonl' if part == 'A' else 'raw-B.jsonl'), lines=True); r = c[['cve']].merge(r, on='cve', validate='1:1'); assert len(r) == len(c) and r.notna().all().all(), 'answers are missing'
    f = OUT / f'past-{part}-answers.csv'; r.to_csv(f, index=False); print(f.name, len(r), hashlib.sha256(f.read_bytes()).hexdigest())
def locked(part):
    """The answers must be on GitHub, unchanged, before any outcome is read."""
    import subprocess
    git = lambda *a: subprocess.run(['git', '-C', str(ROOT), *a], capture_output=True, text=True); f = f'agent/results/past-{part}-answers.csv'
    if git('cat-file', '-e', f'origin/main:{f}').returncode or git('diff', '--quiet', 'origin/main', '--', f).returncode: sys.exit(f'{f} is not locked on GitHub yet. No outcome was read.')
    return git('log', '-1', '--diff-filter=A', '--format=%h %cI', 'origin/main', '--', f).stdout.strip()

def frame(part, outcome, o):
    """Cases with their answers and one outcome. Attacks that only the other list has are left out, because they were all taken into the sample on purpose."""
    d = pd.read_csv(OUT / f'past-{part}-cases.csv', parse_dates=['day0']).merge(pd.read_csv(OUT / f'past-{part}-answers.csv'), on='cve').merge(o, on='cve').merge(pd.read_csv(OUT / 'past-spoken.csv'), on='cve').merge(pd.read_csv(OUT / 'past-public-scores.csv'), on='cve'); other = 'wide' if outcome == 'cisa' else 'cisa'
    d['y'] = d[outcome].between(2, 90).astype(int); return d[(d.y == 1) | (d.cisa.isna() & d.wide.isna())].drop(columns=[other]).reset_index(drop=True)

def compare(d):
    d = d.sort_values('cve').reset_index(drop=True); one = d['week'] = pd.Series('all', d.index); d['k'] = int(np.ceil(len(d) / 3)); b = Boot(d.v.fillna('')); y = d.y == 1; P = lambda x: place(d.model, one) + place(x, one)
    S = {'ranking model alone': place(d.model, one), 'reads the record': P(d['first'])} | {n: d[c].fillna(-1) for n, c in (('CVSS', 'cvss'), ('EPSS, first forecast', 'epss')) if c in d}; R = dict(cases=len(d), attacked=int(y.sum()), companies=int(d.v[y].nunique()))
    if 'evidence' in d:
        read = d['first'] >= LOOK; near = (order(d, d.again) - d.k - .5).abs().rank(method='first') <= read.sum(); R['read'] = int(read.sum())
        S |= {'never looks': P(d.again), 'always looks': P(d.evidence), 'when needed': P(halves(d['first'], d.evidence, read)), 'when needed, asked again without evidence': P(halves(d['first'], d.again, read)), 'near the edge': P(d.evidence.where(near, d.again))}
        a, z = top(d, d.again), top(d, d.evidence); ch = a != z; R |= dict(changed=int(ch.sum()), noise=int((top(d, d['first']) != a).sum()), attacked_in=int((z & ~a & y).sum()), attacked_out=int((a & ~z & y).sum()), rule=rule(b, ch, read, d['first']), edge=rule(b, ch, near, -(order(d, d.again) - d.k - .5).abs()))
    R['auc'] = {n: b.auc(y, s) for n, s in S.items()}; R['caught'] = {n: float((above_others(d, s) * y).sum()) for n, s in S.items()}; g = lambda n, m: b.auc_gain(y, S[n], S[m]); R['A1'] = g('reads the record', 'ranking model alone'); R['llm'] = b.auc(y, d['first'])
    if 'evidence' in d: R |= dict(A2=g('when needed', 'when needed, asked again without evidence'), A3=g('near the edge', 'never looks'), always=g('always looks', 'never looks'))
    return R

def score():
    R = dict(locked={p: locked(p) for p in 'AB'})
    if not OUTCOMES.exists():                              # the first time: open the outcomes and keep those of our cases, so anyone can repeat the scoring
        P = studied(); o = outcomes(P[P.pool]); used = pd.concat([pd.read_csv(OUT / f'past-{p}-cases.csv').cve for p in 'AB']).unique(); o[o.cve.isin(used) & (o.cisa.notna() | o.wide.notna())].to_csv(OUTCOMES, index=False)
    o = pd.concat([pd.read_csv(OUT / f'past-{p}-cases.csv')[['cve']] for p in 'AB']).drop_duplicates().merge(pd.read_csv(OUTCOMES), on='cve', how='left')
    for name in ('cisa', 'wide'):
        d = frame('A', name, o); half = d.day0.dt.year.astype(str) + np.where(d.day0.dt.month < 7, ' first half', ' second half'); R[f'A {name}'] = compare(d) | dict(parts={h: compare(d[half == h].drop(columns=['again', 'evidence'])) for h in sorted(half.unique())}, not_spoken=compare(d[~d.spoken]), not_test1=compare(d[(d.day0 < '2026-05-19') | (d.day0 > '2026-09-18')]))
        e = frame('B', name, o); R[f'B {name}'] = compare(e) | dict(not_spoken=compare(e[~e.spoken]))
    old = set(pd.read_csv(OUT / 'advisory.csv').cve); e = frame('B', 'wide', o); R['B unseen'] = compare(e[~e.cve.isin(old)])
    (OUT / 'past.json').write_text(json.dumps(R, indent=1)); return R

def show(R):
    f = lambda x: f'{x[0]:+.3f} ({x[1]:+.3f} to {x[2]:+.3f})'; print('locked on GitHub:', R['locked'])
    for n, r in R.items():
        if n == 'locked': continue
        print(f"\n{n}: {r['cases']} cases, {r['attacked']} attacked, {r['companies']} companies"); [print(f"   {k:42} AUC {v[0]:.3f} ({v[1]:.3f} to {v[2]:.3f})  top third {r['caught'][k]:.1f}") for k, v in r['auc'].items()]
        for q in ('A1', 'A2', 'A3', 'always'):
            if q in r: print('  ', q, f(r[q]))
        for q in ('not_spoken', 'not_test1'):
            if q in r: print('  ', q, {k: f(r[q][k]) for k in ('A1', 'A2', 'A3') if k in r[q]}, r[q]['attacked'])
        for h, x in r.get('parts', {}).items(): print('  ', h, x['attacked'], 'A1', f(x['A1']))
        if 'rule' in r: print('   changed', r['changed'], 'noise', r['noise'], 'attacked in/out', r['attacked_in'], r['attacked_out'], '| look rule precision', [round(v, 3) for v in r['rule']['precision']], 'random', round(r['rule']['random_precision'][0], 3), '| edge', [round(v, 3) for v in r['edge']['precision']])

if __name__ == '__main__':
    what = sys.argv[1] if len(sys.argv) > 1 else ''
    if what in ('cases', 'ask'): dict(cases=cases, ask=ask)[what]()
    elif what == 'lock': lock(sys.argv[2])
    elif what == 'score': show(score())
    else: print(__doc__)
