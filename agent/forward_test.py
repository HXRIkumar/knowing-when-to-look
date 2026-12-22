"""The forward test. Rules: FORWARD_RULES.md, written before any outcome existed.
python forward_test.py power    how many attacks to expect and the smallest effect we could detect
python forward_test.py fake     the whole test on made-up data with a made-up LLM, free
python forward_test.py run      the real test. Works only after 1 March 2027 and only once
python forward_test.py report   the report again from the saved scores, free"""
import asyncio, hashlib, json, pathlib, sys, tempfile
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from advisory_test import SPOKEN, Answer, ask, record_only, pd, G, ModelClient, Settings
import numpy as np
from config import ROOT
from evidence import load_kev, norm
from sufficiency import Boot, LOOK, OUT, above_others, halves, place, rule, top
FIRST, LAST, OUTCOME = pd.Timestamp('2026-12-19'), pd.Timestamp('2027-01-31'), pd.Timestamp('2027-03-01'); OTHERS, COST, ENOUGH_ATTACKS, USEFUL = 300, 6e-5, 10, .02
sha = lambda x: hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()

def studied(live, kev):
    """Every studied vulnerability of every saved day, with the page as saved then and the outcome as known on 1 March."""
    added = kev[kev.dateAdded <= OUTCOME].drop_duplicates('cveID').set_index('cveID').dateAdded; D, records, missed = [], {}, []
    for day in pd.date_range(FIRST, LAST):
        d = str(day.date()); f = live / f'ledger/pages-{d}.csv'
        if not f.exists(): missed.append(d); continue
        led = pd.read_csv(live / f'ledger/{d}.csv'); led['model'] = led.score.rank(pct=True); mark = pd.read_csv(f).set_index('cve'); ev = record_only(pd.read_parquet(live / f'data/records/{d}.parquet'))
        for p in json.loads((live / f'data/pages/{d}.json').read_text()):
            m, rec = mark.loc[p['cve']], ev.record(p['cve'])
            assert not p['text'] or sha(p['full']) == m.sha256, f"{p['cve']}: the saved page is not the one in the ledger"
            assert 'record_sha256' not in m or sha(rec) == m.record_sha256, f"{p['cve']}: the saved record is not the one in the ledger"
            records[p['cve']] = rec; D.append(dict(cve=p['cve'], day0=day, v=norm(str(ev.df.vendor[ev.at[p['cve']]] or '').split('|')[0]), page=p['text']))
        D[-len(mark):] = pd.DataFrame(D[-len(mark):]).merge(led[['cve', 'model', 'cvss']], on='cve', validate='1:1').to_dict('records')
    D = pd.DataFrame(D); D['lag'] = (D.cve.map(added) - D.day0).dt.days; D = D[~(D.lag <= 1)].drop_duplicates('cve'); D['y'] = D.lag.notna().astype(int); return D.reset_index(drop=True), records, missed
def choose(D, wide=None):
    """All CISA attacks and 300 others. With the wider list, its attacks are added and marked `extra`, so the main measure never sees them."""
    rest = D[D.y == 0]; c = pd.concat([D[D.y == 1], rest.sample(min(OTHERS, len(rest)), random_state=0)]).assign(extra=False)
    if wide is None: return c.reset_index(drop=True)
    days = lambda x: (x.cve.map(wide[wide <= OUTCOME]) - x.day0).dt.days; more = D[(days(D) >= 2) & ~D.cve.isin(c.cve)].assign(extra=True); c = pd.concat([c, more]).reset_index(drop=True); c['wide_days'] = days(c); return c
def second_question(d):
    """Does reading the record beat the ranking model alone, with the wider list of attacks?"""
    return score(d[~(d.wide_days <= 1)].assign(y=lambda x: (x.wide_days >= 2).astype(int)).drop(columns='spoken', errors='ignore'))

async def answers(cases, records, model):
    gate = asyncio.Semaphore(24); call = lambda role, inp, schema, n: model.complete(role, instructions=G.RULES, input=inp, schema=schema, max_output_tokens=n)
    async def one(c):
        async with gate:
            r = records[c.cve]; out = dict(cve=c.cve, first=(await call('assess', G.record_input(r), G.Assessment, 120)).parsed.risk, without=(await call('reassess', ask(r), Answer, 250)).parsed.risk)
            return out | (dict(with_page=(await call('reassess', ask(r, c.page), Answer, 250)).parsed.risk) if c.page else {})
    return cases.merge(pd.DataFrame(await asyncio.gather(*(one(c) for c in cases.itertuples()))).reindex(columns=['cve', 'first', 'without', 'with_page']), on='cve')

def score(d):
    d = d.sort_values('cve').reset_index(drop=True).copy(); y = d.y == 1; one = pd.Series('all', d.index); d['week'] = one; d['k'] = int(np.ceil(len(d) / 3)); b = Boot(d.v.fillna('')); has = d.with_page.notna(); read = d['first'] >= LOOK
    full = d.with_page.where(has, d.without); a = top(d, d.without)                    # nothing readable: the same answer as without a page
    from sufficiency import order
    near = (order(d, d.without) - d.k - .5).abs().rank(method='first') <= read.sum(); base = place(d.model, one); P = lambda x: base + place(x, one)
    # Both sides ask a second time when the first risk is 20 or more. Only the page differs. Without this, averaging two answers would look like help from the page.
    S = {'never': P(halves(d['first'], d.without, read)), 'needed': P(halves(d['first'], full, read)), 'never, asked once': P(d['first'] / 2), 'never, same form': P(d.without), 'always': P(full), 'near the edge': P(full.where(near, d.without)), 'model alone': base, 'CVSS': d.cvss.fillna(-1)}
    R = dict(cases=len(d), attacked=int(y.sum()), companies=int(d.v[y].nunique()), with_page=int(has.sum()), attacked_with_page=int((has & y).sum()), read=int(read.sum()), auc={n: b.auc(y, s) for n, s in S.items()}, caught={n: float((above_others(d, s) * y).sum()) for n, s in S.items()})
    R['main'] = b.auc_gain(y, S['needed'], S['never']); g = lambda n, m: b.auc_gain(y, S[n], S[m])
    R['second'] = {'needed minus always': g('needed', 'always'), 'needed minus model alone': g('needed', 'model alone'), 'needed minus CVSS': g('needed', 'CVSS'), 'needed minus never, asked once': g('needed', 'never, asked once'), 'never, asked once minus model alone': g('never, asked once', 'model alone'), 'always minus never, same form': g('always', 'never, same form'), 'near the edge minus never, same form': g('near the edge', 'never, same form')}
    ch = top(d, full) != a; R['look rule'] = rule(b, ch, read, d['first']) if ch.any() and read.any() else None; R['noise'] = float((top(d, d['first']) != a).mean()); R['changed'] = float(ch.mean())
    if 'spoken' in d and (k := ~d.spoken.astype(bool)).sum() < len(d) and (y & k).any(): e = d[k].drop(columns='spoken'); R['without pages that speak of attacks'] = score(e)['main']
    R['success'] = bool(R['main'][1] is not None and R['main'][1] > 0 and R['attacked'] >= ENOUGH_ATTACKS); R['useful'] = bool(R['success'] and (R['main'][0] >= USEFUL or R['caught']['needed'] - R['caught']['never'] >= 1)); return R

def show(R):
    f = lambda x: f'{x[0]:+.3f} ({x[1]:+.3f} to {x[2]:+.3f})'; print(f"{R['cases']} cases, {R['attacked']} attacked from {R['companies']} companies. Page readable: {R['with_page']}, of them attacked {R['attacked_with_page']}. Read by the rule: {R['read']}\n")
    for n, a in R['auc'].items(): print(f"{n:22} AUC {a[0]:.3f} ({a[1]:.3f} to {a[2]:.3f})   in the top third {R['caught'][n]:.1f} of {R['attacked']}")
    print('\nMAIN  needed minus never', f(R['main'])); [print('     ', n, f(v)) for n, v in R['second'].items()]
    if 'without pages that speak of attacks' in R: print('      main, without pages that already speak of attacks', f(R['without pages that speak of attacks']))
    print(f"\ndecisions changed by reading {R['changed']:.1%}, by asking twice without new information {R['noise']:.1%}"); print('SUCCESS' if R['success'] else f"NOT SHOWN{'' if R['attacked'] >= ENOUGH_ATTACKS else ', too few attacks to judge'}", '| large enough to matter' if R['useful'] else '| not large enough to matter')

def both(d):
    R = score(d[~d.extra.astype(bool)].drop(columns='extra')); show(R)
    if 'wide_days' in d:
        W = second_question(d); g = W['second']['never, asked once minus model alone']; W['success'] = bool(g[1] is not None and g[1] > 0 and W['attacked'] >= ENOUGH_ATTACKS); R['wider'] = W
        print(f"\nSECOND QUESTION, wider list: {W['attacked']} attacked. Agent without looking minus the ranking model alone {g[0]:+.3f} ({g[1]:+.3f} to {g[2]:+.3f}):", 'SUCCESS' if W['success'] else 'NOT SHOWN')
    return R

def test(live, kev, model, save=None, wide=None):
    D, records, missed = studied(live, kev); c = choose(D, wide); need, left = len(c) * 3 * COST, model.ledger.remaining()
    print(f"{len(D)} studied on {D.day0.nunique()} days, {int(D.y.sum())} attacked. Days without saved pages: {', '.join(missed) or 'none'}. Estimated cost ${need:.3f}, left ${left:.3f}\n")
    if model.mode == 'live' and need > left: sys.exit('This would pass the spending cap. Nothing was sent. Ask before raising it.')
    d = asyncio.run(answers(c, records, model)); d['spoken'] = d.page.str.contains(SPOKEN, case=False)
    if save: d.drop(columns=['page', 'lag']).to_csv(save, index=False)
    return both(d)

def fake(folder, help=0., attacks=25, per_day=24, days=20, seed=0):
    """Made-up days in the real file layout, and an LLM whose page answer knows the outcome with strength `help`."""
    r = np.random.default_rng(seed); live = pathlib.Path(folder); [(live / p).mkdir(parents=True, exist_ok=True) for p in ('ledger', 'data/pages', 'data/records')]; n = per_day * days; hit = set(r.choice(n, attacks, replace=False)); kev, truth = [], {}
    for t in range(days):
        day = FIRST + pd.Timedelta(days=t + (t > 0)); d = str(day.date()); ids = [t * per_day + j for j in range(per_day)]; cves = [f'CVE-2026-{900000 + i}' for i in ids]          # 20 December stays missing
        pd.DataFrame([dict(cve=c, day0=day, vendor=f'Firm{i % 60}', product='Gate', title='', desc=f'flaw {i}', cwe='', cvss=5., vec='', ssvc=None, cna='x', tags='', nref=1) for i, c in zip(ids, cves)]).to_parquet(live / f'data/records/{d}.parquet')
        pd.DataFrame(dict(cve=cves, score=[(i in hit) + r.normal() for i in ids], cvss=[5 + 4 * r.random() for _ in ids])).to_csv(live / f'ledger/{d}.csv', index=False); ev = record_only(pd.read_parquet(live / f'data/records/{d}.parquet')); P = []
        for i, c in zip(ids, cves):
            risk = lambda k: int(np.clip(30 + 20 * r.normal() + 60 * k * (i in hit), 0, 100)); truth[f'flaw {i}'] = risk(.3), risk(.3), risk(.3 + help); full = {'u': f'page {i}'} if r.random() < .8 else {}
            P.append(dict(cve=c, text=f'page {i}' if full else '', full=full))
            if i in hit: kev.append(dict(cveID=c, dateAdded=day + pd.Timedelta(days=int(r.integers(2, 25)))))
        (live / f'data/pages/{d}.json').write_text(json.dumps(P)); pd.DataFrame([dict(cve=p['cve'], characters=len(p['text']), sha256=sha(p['full']) if p['text'] else '', record_sha256=sha(ev.record(p['cve']))) for p in P]).to_csv(live / f'ledger/pages-{d}.csv', index=False)
    import re
    def who(q): return truth[re.search(r'flaw \d+', json.dumps(q.input)).group()]
    stubs = dict(assess=lambda q: dict(risk=who(q)[0], enough=False, missing=[]), reassess=lambda q: dict(risk=who(q)[2 if 'vendor_advisory' in json.dumps(q.input) else 1], quotes=[]))
    return live, pd.DataFrame(kev), ModelClient(Settings(llm_mode='stub', data_dir=live, llm_cache_dir=live), stubs=stubs)

def power():
    """Expected attacks from the two earlier periods. Smallest effect from the spread seen in test 2, 80% chance to detect."""
    from sufficiency import load
    days = pd.read_parquet(ROOT / 'paper/data/scores.parquet', columns=['cve', 'lag']).set_index('cve').lag; t = pd.read_csv(OUT / 'test-studied.csv'); h = t[t.y == 1]; lag = h.cve.map(days).values; rate = len(h) / 43307
    v = [len(pd.read_csv(f)) for f in sorted((ROOT / 'live/ledger').glob('2026-12-1[3-9].csv'))]; perday = float(np.mean(v)); saved = [x for x in pd.date_range(FIRST, LAST) if str(x.date()) != '2026-12-20']
    seen = np.mean([(lag <= (OUTCOME - x).days).mean() for x in saved]); R = dict(days=len(saved), published_per_day=perday, attack_rate=rate, seen_by_outcome=float(seen), expected=float(rate * perday * len(saved) * seen)); from math import exp
    p = pd.read_csv(OUT / 'advisory.csv'); recent = int((p.y == 1).sum()) / 49152; R['recent_rate'] = recent; R['expected_low'] = float(recent * perday * .86 * len(saved))       # 0.86: the same weeks a year ago against the weeks before them
    r = np.random.default_rng(0).poisson(R['expected_low'], 100000); R['range'] = [int(x) for x in np.quantile(r, [.05, .95])]; R['chance_too_few'] = float((r < ENOUGH_ATTACKS).mean())
    B = load()[1].reset_index(drop=True); b = Boot(B.v); y = B.y == 1; one = pd.Series('a', B.index); P = lambda x: place(B.model, one) + place(x, one); S = dict(never=P(halves(B['first'], B.never, B['first'] >= LOOK)), needed=P(halves(B['first'], B.always, B['first'] >= LOOK)), always=P(B.always), same=P(B.never), model=place(B.model, one)); d = B.assign(week='a', k=int(np.ceil(len(B) / 3))); from sufficiency import order; near = (order(d, B.never) - d.k - .5).abs().rank(method='first') <= (B['first'] >= LOOK).sum(); S['near'] = P(B.always.where(near, B.never))
    def smallest(a, c): sd = np.nanstd(b.aucs(y, S[a])[1] - b.aucs(y, S[c])[1]); return float(2.8 * sd * np.sqrt(y.sum() / R['expected_low']))
    R['smallest'] = {'needed minus never': smallest('needed', 'never'), 'always minus never': smallest('always', 'same'), 'near the edge minus never': smallest('near', 'same'), 'needed minus model alone': smallest('needed', 'model')}; R['seen_in_test2'] = {'needed minus never': b.auc_gain(y, S['needed'], S['never'])[0], 'always minus never': b.auc_gain(y, S['always'], S['same'])[0], 'near the edge minus never': b.auc_gain(y, S['near'], S['same'])[0], 'needed minus model alone': b.auc_gain(y, S['needed'], S['model'])[0]}
    import wider as W; A = load()[0]; A['model'] = place(A.model, A.week); A = W.relabel(A).reset_index(drop=True);  c = pd.concat([A[A.y == 1], A[A.y == 0].sample(OTHERS, random_state=0)]).reset_index(drop=True); b = Boot(c.v); hit = c.y == 1; u = pd.Series('a', c.index); m = place(c.model, u); r = m + place(c['first'], u)
    R['expected_wider'] = R['expected_low'] * int(hit.sum()) / len(h); sd = np.nanstd(b.aucs(hit, r)[1] - b.aucs(hit, m)[1]); R['smallest']['reading minus model alone, wider list'] = float(2.8 * sd * np.sqrt(hit.sum() / R['expected_wider'])); R['seen_in_test1'] = b.auc_gain(hit, r, m)
    (OUT / 'forward-power.json').write_text(json.dumps(R, indent=1)); print(json.dumps(R, indent=1))

if __name__ == '__main__':
    what = sys.argv[1] if len(sys.argv) > 1 else ''; saved = OUT / 'forward.csv'
    if what == 'power': power()
    elif what == 'fake':
        with tempfile.TemporaryDirectory() as f: print('MADE-UP DATA, NOT A RESULT\n'); test(*fake(f, help=.8))
    elif what == 'report': both(pd.read_csv(saved))
    elif what == 'run':
        if pd.Timestamp.now('UTC').tz_localize(None) < OUTCOME + pd.Timedelta(days=1): sys.exit('Too early. The outcome is fixed as of the end of 1 March 2027.')
        if saved.exists(): sys.exit('The forward test was already run. It is run only once. Use: report')
        import urllib.request; raw = urllib.request.urlopen('https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json', timeout=60).read(); (ROOT / 'live/data/study').mkdir(exist_ok=True); (ROOT / 'live/data/study/kev-forward.json').write_bytes(raw)
        import wider as W; f = ROOT / 'live/data/study/gcve-forward.parquet'
        try: f.exists() or W.download(f); wide = W.reports(f).groupby('cve')['first'].min()
        except OSError as e: sys.exit(f'The wider list could not be downloaded, so nothing was sent. Try again later. {e}')
        R = test(ROOT / 'live', load_kev(ROOT / 'live/data/study/kev-forward.json'), ModelClient(Settings(llm_mode='live')), saved, wide); (OUT / 'forward.json').write_text(json.dumps(R, indent=1))
    else: print(__doc__)
