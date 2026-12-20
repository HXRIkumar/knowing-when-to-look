"""Step 1 of the advisory test: choose the cases and read their pages as of day one. No scores here. Rules: ADVISORY_RULES.md
python advisory_collect.py <pool.parquet> <output.parquet>"""
import sys, json, pathlib, collections, concurrent.futures as cf
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import pandas as pd, advisory as A
p = pd.read_parquet(sys.argv[1]); p = p[p.pool & ~(p.lag <= 1)].copy()
p['links'] = [[u for u, _ in json.loads(r)] for r in p.refs]; p['datable'] = [any(A.order(u) < len(A.DATED) for u in l) for l in p.links]
rest = p[(p.y == 0) & p.datable]; d = pd.concat([p[p.y == 1], rest.sample(300, random_state=0)]).reset_index(drop=True)
print(len(p), 'in the studied group,', int(p.y.sum()), 'attacked,', len(rest), 'others with a datable link', flush=True)
why = collections.Counter()
def one(r):
    end = (r.day0 + pd.Timedelta(days=1)).tz_localize('UTC').to_pydatetime()
    def read(u):
        kind = A.DATED[A.order(u)][1].__name__ if A.order(u) < len(A.DATED) else 'other page'
        try: t = A.dated(u, end)
        except Exception as e: why[kind, 'error: ' + str(e)[:50]] += 1; raise
        why[kind, 'read' if t else 'refused, not datable to the day']+= 1; return t
    return A.advisory(r.links, read)
A.msrc_month('2026-Sep'), A.msrc_month('2026-Oct'), A.msrc_month('2026-Nov'), A.msrc_month('2026-Dec')
with cf.ThreadPoolExecutor(8) as ex: got = list(ex.map(one, d.itertuples()))
d['page'], d['used'] = [g[0] for g in got], [json.dumps(g[1]) for g in got]
for k, n in sorted(why.items()): print(*k, n)
print(d.groupby('y').page.agg(cases='size', readable=lambda s: (s != '').sum(), length=lambda s: s[s != ''].str.len().median()))
d.drop(columns=['links']).to_parquet(sys.argv[2])
