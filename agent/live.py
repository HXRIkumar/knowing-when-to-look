"""Run the agent on the day's picks and save each step, so a stopped run continues and a person can approve later.
python live.py 2026-12-19 [...]"""
import asyncio, json, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from evidence import *
import graph as G
from config import ROOT, Settings
from llm import ModelClient
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
L = ROOT / 'live/data'; OUT = L / 'agent'; OUT.mkdir(exist_ok=True)
async def main(days):
    snap = pd.read_parquet(L / 'snap.parquet'); snap = snap[snap.age == 0].copy(); snap['day0'] = snap['first'].dt.floor('D')
    new = [pd.read_parquet(p) for p in sorted((L / 'records').glob('*.parquet'))]
    df = pd.concat([snap, *new]).drop_duplicates('cve', keep='last').sort_values('day0'); kev = load_kev(L / 'kev.json')
    settings = Settings(llm_mode='live'); model = ModelClient(settings)
    async with AsyncSqliteSaver.from_conn_string(str(settings.data_dir / 'checkpoints.db')) as saver:
        for d in days:
            picks = json.load(open(L / f'days/{d}.json'))['rows']; ev = Evidence(df[df.day0 <= d], kev, {r['cve']: r['epss'] for r in picks}, fit_before=d)
            g = G.build(model, ev).compile(checkpointer=saver); gate = asyncio.Semaphore(8)
            async def one(cve):
                async with gate:
                    c = {'configurable': {'thread_id': f'{d}/{cve}'}}; had = await g.aget_state(c)
                    s = had.values if had.next == ('person',) else await g.ainvoke(None if had.next else {'cve': cve}, c)
                    return cve, dict(first=s['first']['risk'], looked=s['looked'], risk=s['risk'], quotes=s['quotes'], dropped=s.get('dropped', 0))
            out = dict(await asyncio.gather(*(one(r['cve']) for r in picks))); json.dump(out, open(OUT / f'{d}.json', 'w'))
            print(d, len(out), 'studied,', sum(x['looked'] for x in out.values()), 'needed more evidence, spent in total', f'${model.ledger.spent():.3f}', flush=True)
asyncio.run(main(sys.argv[1:]))
