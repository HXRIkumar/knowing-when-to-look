"""Open the vendors' pages on the day itself and keep them, so the question "does reading help?" can be answered later.
python read.py 2026-12-19 [...]

Pages of every studied vulnerability are saved with a fingerprint and the time. They can't be rebuilt later: vendors edit them.
The LLM reads only those with a first risk of 20 or more. Its new risk goes into a separate ledger and does not change the order shown,
because the first test (ADVISORY_RULES.md) did not prove that reading helps. Saving is free and never waits for the LLM, so it still works without a key or after the spending cap is reached."""
import asyncio, concurrent.futures as cf, hashlib, json, sys
import advisory as A
from advisory_test import Answer, ask, is_quoted, pd, record_only, pathlib, G, ModelClient, Settings
from config import ROOT
from daily import record
L, LED, KEEP = ROOT / 'live/data', ROOT / 'live/ledger', ROOT / 'live/data/pages'; KEEP.mkdir(exist_ok=True)
stamp = lambda: pd.Timestamp.now('UTC').strftime('%Y-%m-%dT%H:%M:%SZ')

def collect(day, cves):
    def one(cve):
        y, n = cve.split('-')[1:]; r = record(f'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{n[:-3]}xxx/{cve}.json')
        full = {}                                          # the long version is kept, the LLM sees the part about this flaw
        def read(u): t = A.today(u); full[u] = (t or '')[:60_000]; return t and A.near(t, cve)
        text, used = A.advisory([x['url'] for x in r['containers'].get('cna', {}).get('references', []) if x.get('url')], read)
        return dict(cve=cve, text=text, used=used, full=full, sha256=hashlib.sha256(json.dumps(full, sort_keys=True).encode()).hexdigest() if text else '', read_at_utc=stamp())
    with cf.ThreadPoolExecutor(8) as ex: return list(ex.map(one, cves))

def save(name, rows):
    f = LED / name; pd.DataFrame(rows).to_csv(f, index=False)
    with open(LED / 'SHA256SUMS', 'a') as h: h.write(hashlib.sha256(f.read_bytes()).hexdigest() + f'  {name}\n')

async def main(days):
    model = ModelClient(Settings(llm_mode='live')); today = pd.Timestamp.now('UTC').tz_localize(None).floor('D')
    for d in days:
        view, f, late = json.load(open(L / f'days/{d}.json')), KEEP / f'{d}.json', (today - pd.Timestamp(d)).days
        if not f.exists():
            if late != 1: print(d, 'pages not saved:', 'the day is not finished' if late < 1 else 'too late, they may have been edited since'); continue
            f.write_text(json.dumps(collect(d, [r['cve'] for r in view['rows']]), ensure_ascii=False))
        pages = json.loads(f.read_text()); out = L / f'agent/{d}.json'; seen = json.load(open(out)) if out.exists() else {}; ev = record_only(pd.read_parquet(L / f'records/{d}.parquet'))
        if not (LED / f'pages-{d}.csv').exists(): save(f'pages-{d}.csv', [dict(cve=p['cve'], characters=len(p['text']), sha256=p['sha256'], record_sha256=hashlib.sha256(json.dumps(ev.record(p['cve']), sort_keys=True).encode()).hexdigest(), read_at_utc=p['read_at_utc'], pages=' '.join(p['used'])) for p in pages])
        if not seen or not model.ledger.remaining(): print(d, sum(bool(p['text']) for p in pages), 'of', len(pages), 'pages saved. The LLM did not read them: no agent result for the day, or the spending cap is reached.'); continue
        async def one(p):
            a = (await model.complete('reassess', instructions=G.RULES, input=ask(ev.record(p['cve']), p['text']), schema=Answer, max_output_tokens=250)).parsed
            seen[p['cve']]['advisory'] = dict(risk=a.risk, used=p['used'], quotes=[q.text for q in a.quotes if q.source == 'vendor_advisory' and is_quoted(q.text, p['text'])])
        todo = [p for p in pages if p['text'] and seen[p['cve']]['first'] >= 20]; await asyncio.gather(*map(one, todo)); out.write_text(json.dumps(seen))
        if todo and not (LED / f'advisory-{d}.csv').exists(): save(f'advisory-{d}.csv', [dict(cve=p['cve'], first_risk=seen[p['cve']]['first'], risk_with_page=seen[p['cve']]['advisory']['risk'], scored_at_utc=stamp()) for p in todo])
        print(d, sum(bool(p['text']) for p in pages), 'of', len(pages), 'pages saved,', len(todo), 'read by the LLM, spent in total', f'${model.ledger.spent():.3f}')
if __name__ == '__main__': asyncio.run(main(sys.argv[1:]))
