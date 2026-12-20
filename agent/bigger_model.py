"""One small check: does a bigger LLM read the same record better? Only cases after the bigger model's cutoff (1 June 2026).
All later-attacked cases in the studied group plus 500 random others. python bigger_model.py <agent-test-*.parquet> <data folder>"""
import asyncio, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from evidence import *
import graph as G
from config import Settings
from llm import ModelClient
from sklearn.metrics import roc_auc_score
P = pd.read_parquet(sys.argv[1]); P = P[P.pool & (P.day0 >= '2026-06-02')]; P = pd.concat([P[P.y == 1], P[P.y == 0].sample(500, random_state=0)])
s = pd.read_parquet(sys.argv[2] + '/snap.parquet'); s = s[(s.age == 0) & s.cve.isin(P.cve)].copy(); s['day0'] = s['first'].dt.floor('D'); ev = Evidence(s, load_kev(sys.argv[2] + '/kev.json'))
model = ModelClient(Settings(llm_mode='live', agent_model='gpt-6.1-terra')); gate = asyncio.Semaphore(16)
async def one(c):
    async with gate: return (await model.complete('assess', instructions=G.RULES, input=G.record_input(ev.record(c)), schema=G.Assessment, max_output_tokens=120)).parsed.risk
async def main(): return await asyncio.gather(*(one(c) for c in P.cve))
P['terra'] = asyncio.run(main()); y = P.y.values; pct = lambda x: x.rank(pct=True); rng = np.random.default_rng(0)
A, B = pct(P.risk_record).values, pct(P.terra).values; dif = []
for _ in range(2000):
    i = np.r_[rng.choice(np.flatnonzero(y == 1), (y == 1).sum()), rng.choice(np.flatnonzero(y == 0), (y == 0).sum())]; dif.append(roc_auc_score(y[i], B[i]) - roc_auc_score(y[i], A[i]))
print(len(P), 'cases', int(y.sum()), 'attacked | AUC: ranking model', round(roc_auc_score(y, P.lr), 3), '| gpt-6-luna', round(roc_auc_score(y, A), 3), '| gpt-6.1-terra', round(roc_auc_score(y, B), 3), '| difference', np.percentile(dif, [2.5, 97.5]).round(3), '| spent in total', f'${model.ledger.spent():.3f}')
print('with the ranking model: luna', round(roc_auc_score(y, pct(P.lr) + pct(P.risk_record)), 3), 'terra', round(roc_auc_score(y, pct(P.lr) + pct(P.terra)), 3))
