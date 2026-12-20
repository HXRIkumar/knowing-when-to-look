"""Test the agent on past vulnerabilities. Rules: AGENT_RULES.md
python evaluate.py practice|test <folder with snap/epss/kev/compare.parquet> <ranking column> [--limit-negatives N]"""
import asyncio, json, sys, pathlib, argparse
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from evidence import *
import graph as G
from config import Settings
from llm import ModelClient, BudgetExceeded
a = argparse.ArgumentParser(); a.add_argument('period'); a.add_argument('data'); a.add_argument('ranker'); a.add_argument('--limit-negatives', type=int); a.add_argument('--mode', default='live'); a.add_argument('--model', default='gpt-6-luna'); a = a.parse_args()
START, END = dict(practice=('2026-01-01', '2026-04-14'), test=('2026-05-19', '2026-09-18'))[a.period]; POOL, BUDGET = .15, .05
OUT = pathlib.Path(__file__).parent / 'results'; OUT.mkdir(exist_ok=True)
P = pd.read_parquet(a.data + '/compare.parquet'); P = P[(P.day0 >= START) & (P.day0 <= END)].copy(); P['week'] = P.day0.dt.to_period('W')
P['r'] = P.groupby('week')[a.ranker].rank(ascending=False, method='first'); P['n'] = P.groupby('week').cve.transform('size'); P['pool'] = P.r <= np.ceil(POOL * P.n); P['base'] = P.groupby('week')[a.ranker].rank(pct=True)
todo = P[P.pool]
if a.limit_negatives: todo = pd.concat([todo[todo.y == 1], todo[todo.y == 0].sample(a.limit_negatives, random_state=0)])
print(a.period, len(P), 'CVEs', int(P.y.sum()), 'attacked | pool', int(P.pool.sum()), 'holding', int(P[P.pool].y.sum()), 'attacked | to study', len(todo), flush=True)
snap = pd.read_parquet(a.data + '/snap.parquet'); snap = snap[snap.age == 0].copy(); snap['day0'] = snap['first'].dt.floor('D'); snap = snap[snap.day0 <= END]
ep = pd.read_parquet(a.data + '/epss.parquet'); ev = Evidence(snap, load_kev(a.data + '/kev.json'), ep[ep.age == 0].set_index('cve').epss.to_dict(), fit_before=START)
model = ModelClient(Settings(llm_mode=a.mode, agent_model=a.model))
async def study(cve, gate):
    async with gate:
        rec, proof = ev.record(cve), ev.gather(cve)
        try:
            x, y = await asyncio.gather(model.complete('assess', instructions=G.RULES, input=G.record_input(rec), schema=G.Assessment, max_output_tokens=120),
                                        model.complete('reassess', instructions=G.RULES, input=G.evidence_input(rec, proof), schema=G.Reassessment, max_output_tokens=250))
        except BudgetExceeded: raise
        except Exception as e: return dict(cve=cve, error=str(e)[:200])
        q = [z.model_dump() for z in y.parsed.quotes]; keep, dropped = G.verified(q, rec, proof)
        return dict(cve=cve, risk_record=x.parsed.risk, enough=x.parsed.enough, risk_evidence=y.parsed.risk, quotes=json.dumps(keep), n_quotes=len(q), dropped=dropped)
async def main():
    gate = asyncio.Semaphore(32); out = []
    for f in asyncio.as_completed([study(c, gate) for c in todo.cve]):
        out.append(await f)
        if len(out) % 500 == 0: print(len(out), f'${model.ledger.spent():.3f}', flush=True)
    return pd.DataFrame(out)
R = asyncio.run(main()); err = int(R.error.notna().sum()) if 'error' in R else 0; print('errors', err, f'spent in total ${model.ledger.spent():.4f}')
P.merge(R, on='cve', how='left').drop(columns='week').to_parquet(f'{a.data}/agent-{a.period}-{a.model}.parquet')
