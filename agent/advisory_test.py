"""Step 2 of the advisory test: the same question with and without the vendor's page. Rules: ADVISORY_RULES.md
python advisory_test.py <cases.parquet> <folder with snap.parquet and kev.json> [replay]"""
import asyncio, json, sys, pathlib
from typing import Literal
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from evidence import *
import graph as G
from config import Settings
from guardrails import data_block, is_quoted
from llm import ModelClient
from pydantic import BaseModel, Field
from sklearn.metrics import roc_auc_score

SPOKEN = r'in the wild|actively (?:being )?exploit|active exploitation|being exploited|(?:was|were|been) exploited|under (?:active )?attack|(?:was|were|been|got) hacked'
class Quote(BaseModel):
    source: Literal['record', 'vendor_advisory']
    text: str = Field(description='5 to 20 words copied exactly from that source.')
class Answer(BaseModel):
    risk: int = Field(description=G.Reassessment.model_fields['risk'].description)
    quotes: list[Quote] = Field(description=G.Reassessment.model_fields['quotes'].description)
def ask(record, page=''):
    text = data_block('public record on the first day', record) + ('\n' + data_block('vendor_advisory', page) if page else ''); return [{'role': 'user', 'content': text}]

def record_only(df):
    """Evidence without its history tools: enough to write the first-day record."""
    ev = Evidence.__new__(Evidence); ev.df = df.reset_index(drop=True); ev.at = pd.Series(ev.df.index, index=ev.df.cve); return ev

async def study(cases, ev, model):
    gate = asyncio.Semaphore(24)
    call = lambda role, inp, schema, n: model.complete(role, instructions=G.RULES, input=inp, schema=schema, max_output_tokens=n)
    async def one(c):
        async with gate:
            rec = ev.record(c.cve); f = (await call('assess', G.record_input(rec), G.Assessment, 120)).parsed; out = dict(cve=c.cve, first=f.risk, enough=f.enough)
            if c.page:
                a, b = await asyncio.gather(call('reassess', ask(rec), Answer, 250), call('reassess', ask(rec, c.page), Answer, 250)); out |= dict(without=a.parsed.risk, with_page=b.parsed.risk)
                src = {'record': ' \n '.join(map(str, rec.values())), 'vendor_advisory': c.page}; q = b.parsed.quotes
                out |= dict(n_quotes=len(q), bad_quotes=sum(not is_quoted(x.text, src[x.source]) for x in q), page_quotes=sum(x.source == 'vendor_advisory' for x in q))
            return out
    return pd.DataFrame(await asyncio.gather(*(one(c) for c in cases.itertuples())))

def report(d):
    r = d[d.page != ''].copy(); place = lambda s: s.rank(pct=True); half = (r['first'] + r.with_page) / 2
    S = {'ranking model alone': r.base, 'LLM, record only': r.without, 'LLM, record and page': r.with_page,
         'FINAL ORDER, record only': place(r.base) + place(r.without), 'FINAL ORDER, record and page': place(r.base) + place(r.with_page),
         'agent today, never looks': place(r.base) + place(r['first'] / 2), 'agent reads page if risk >= 20': place(r.base) + place(half.where(r['first'] >= 20, r['first'] / 2))}
    S = pd.DataFrame(S); y = r.y.values
    def top(s, m):                                             # attacks above the top third of the other cases, ties by expected value
        t = np.sort(s[(y == 0) & m])[::-1]; cut = t[int(np.ceil(len(t) / 3)) - 1]; a = s[(y == 1) & m]; k = (np.ceil(len(t) / 3) - (t > cut).sum()) / (t == cut).sum(); return ((a > cut) + (a == cut) * k).sum()
    al = np.ones(len(r), bool); print(f'{len(r)} cases with a readable page, {y.sum()} attacked, {r.v[r.y == 1].nunique()} companies among them\n')
    for c in S: print(f'{c:34} AUC {roc_auc_score(y, S[c]):.3f}   in the top third {top(S[c].values, al):.1f} of {y.sum()}')
    v, g = pd.factorize(r.v); idx = [np.flatnonzero(v == i) for i in range(len(g))]; rng = np.random.default_rng(0); pick = [np.concatenate([idx[i] for i in rng.integers(0, len(g), len(g))]) for _ in range(4000)]
    def diff(a, b, m=al):
        f = lambda i: roc_auc_score(y[i], S[a].values[i]) - roc_auc_score(y[i], S[b].values[i]); bs = [f(i) for p in pick if 0 < y[i := p[m[p]]].sum() < len(i)]; return f'{f(np.flatnonzero(m)):+.3f} ({np.quantile(bs, .025):+.3f} to {np.quantile(bs, .975):+.3f})'
    print('\nMAIN: final order, page minus no page   ', diff('FINAL ORDER, record and page', 'FINAL ORDER, record only'))
    print('LLM alone, page minus no page           ', diff('LLM, record and page', 'LLM, record only'))
    print('agent reading when needed minus never   ', diff('agent reads page if risk >= 20', 'agent today, never looks'))
    said = r.page.str.contains(SPOKEN, case=False).values; print(f'\npages already speaking of attacks: {said.sum()}, of which attacked {y[said].sum()}. Without them:', diff('FINAL ORDER, record and page', 'FINAL ORDER, record only', ~said))
    m = r.with_page - r.without; print('average change in risk after reading: attacked', round(m[y == 1].mean(), 1), '| others', round(m[y == 0].mean(), 1)); print('quotes', int(r.n_quotes.sum()), 'from the page', int(r.page_quotes.sum()), 'not exact, removed', int(r.bad_quotes.sum()))
    print('read if risk >= 20:', int((r['first'] >= 20).sum()), 'of', len(r)); n = d[(d.page == '') & (d.y == 1)]; print(f'attacks with no readable page: {len(n)}, first risk median', n['first'].median(), '| with a page:', r['first'][y == 1].median())
    print('\nAttacked cases'); print(r[r.y == 1][['cve', 'vendor', 'lag', 'base', 'first', 'without', 'with_page']].round(3).to_string(index=False))

if __name__ == '__main__':
    d = pd.read_parquet(sys.argv[1]); D = sys.argv[2]; d = d[(d.y == 1) | (d.page != '')].reset_index(drop=True).drop(columns='first')
    snap = pd.read_parquet(D + '/snap.parquet'); snap = snap[snap.age == 0].copy(); snap['day0'] = snap['first'].dt.floor('D'); snap = snap[snap.cve.isin(d.cve)]
    model = ModelClient(Settings(llm_mode='replay' if 'replay' in sys.argv else 'live')); before = model.ledger.spent()
    d = d.merge(asyncio.run(study(d, record_only(snap), model)), on='cve'); print(f'spent on this test ${model.ledger.spent() - before:.4f}, in total ${model.ledger.spent():.4f}\n'); report(d)
    d['speaks_of_attacks'] = d.page.str.contains(SPOKEN, case=False)
    d[['cve', 'day0', 'vendor', 'y', 'lag', 'r', 'n', 'base', 'first', 'without', 'with_page', 'used', 'enough', 'n_quotes', 'bad_quotes', 'speaks_of_attacks']].to_csv(pathlib.Path(__file__).parent / 'results/advisory.csv', index=False)
