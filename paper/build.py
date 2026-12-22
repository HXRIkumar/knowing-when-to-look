"""Rebuild every number, table and chart of the paper from the files in this repository.   ./paper/build.sh
Writes PAPER.md, ACT-OR-WATCH.md, their PDFs and agent/{SUFFICIENCY,WIDER,PAST}_RESULTS.md from the templates in src/. The second paper, ACT-OR-WATCH.md, reads the recorded results in watch/results (`python watch/evaluate.py again` recomputes them). `--check` changes nothing and fails if anything differs."""
import contextlib, io, json, pathlib, re, shutil, subprocess, sys, tempfile
import numpy as np, pandas as pd
HERE = pathlib.Path(__file__).resolve().parent; ROOT = HERE.parent; AG = ROOT / 'agent'; sys.path[:0] = [str(AG)]
import sufficiency as F, forward_test as T, wider as W, past as Y
CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'; K = 4000

def picked(P, x, b=.05):
    g = x.fillna(-1).groupby(P.week); k = np.ceil(b * g.transform('size')); lo, hi = g.rank(method='min', ascending=False), g.rank(method='max', ascending=False); return ((k - lo + 1) / (hi - lo + 1)).clip(0, 1)
def recall(P, a, b=None):
    """Share of later attacks found, or a difference of two, in points. Companies with attacks are resampled, as in the tests."""
    d = P[P.y == 1]; x = d[a] - (d[b] if b else 0); g = x.groupby(d.v).sum(); n = d.groupby('v').size(); i = np.random.default_rng(0).integers(0, len(g), (K, len(g)))
    return [100 * x.mean(), *np.percentile(100 * g.values[i].sum(1) / n.values[i].sum(1), [2.5, 97.5])]

NAMES = dict(ours='Act or watch', nowatch='Same model, no watching', base='First-day ranking model', rule='Rule: scanner or Metasploit first, then first-day model', exploit='Rule: any exploit first, then CVSS', epss='EPSS, watched daily', epss0='EPSS, first score', cvss='CVSS')
def watched():
    """Recorded results of act or watch, under short names."""
    G = dict(cisa='cisa', wide='wide', only_other_lists='other'); W = {}; read = lambda f: json.loads((ROOT / 'watch/results' / f).read_text())
    for part, f in (('choose', 'choose-2025.json'), ('test', 'test-2026.json')):
        R = read(f); runs = R['runs']; one = lambda name, **o: next(r for r in runs if r['method'] == NAMES[name] and all(r.get(k) == o.get(k) for k in ('watch', 'delay', 'drop', 'budget'))); sh = lambda r: {b: r[a]['share'] for a, b in G.items()}
        drops = [r['cisa']['share'][0] for r in runs if r.get('drop')]; W[part] = dict(published=R['published'], attacked={b: R['attacked'][a] for a, b in G.items()}, lead=one('ours')['days_before'], drop_low=min(drops), drop_high=max(drops), **{n: sh(one(n)) for n in NAMES},
            gain={n: {b: R['gains'][NAMES[n]][a] for a, b in G.items()} | {k: R['gains'][NAMES[n]][k] for k in ('won', 'lost')} for n in NAMES if n != 'ours'},
            budget={n: {str(b): one(n, budget=None if b == .05 else b)['cisa']['share'] for b in (.01, .015, .02, .025, .03, .04, .05, .1)} for n in NAMES}, days={str(w): one('ours', watch=w)['cisa']['share'] for w in (0, 1, 2, 3, 5, 7, 14, 30, 60)}, delay={str(k): one('ours', delay=k)['cisa']['share'] for k in (1, 2, 3)})
        if 'llm' in R: L = R['llm']; W[part]['llm'] = dict(attacked=L['attacked'], both=L['with LLM'], ours=L['act or watch'], base=L[NAMES['base']], gain=L['gain over act or watch'])
    A = read('after.json'); W['after'] = {m: dict(public=e['public'], none=e['not public'], others=e['others with public exploit']) for m, e in A['evidence'].items()} | dict(less=A['2026 only']['same catch with less']['0.02'], mean={n: {g: A['2026 only'][g][NAMES[n]]['mean_1_to_5'] for g in ('cisa', 'wide')} for n in ('base', 'rule', 'exploit', 'epss', 'cvss')})
    e = W['after']['test']; W['after'] |= dict(missed_none=e['none']['attacked'] - e['none']['ours'], missed=e['none']['attacked'] - e['none']['ours'] + e['public']['attacked'] - e['public']['ours']); return W

def lines(series, ticks, top, note, label, mark=None):
    """A line chart with one named line per series. series: (name, colour, values)."""
    W, H, L, base, up = 640, 292, 46, 236, 14; end = W - 178; X = lambda i: L + 10 + i * (end - L - 10) / (len(ticks) - 1); Y = lambda v: base - (base - up) * v / top
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" font-family="Helvetica,Arial,sans-serif" font-size="12.5" fill="#191919" role="img" aria-label="{label}"><rect width="{W}" height="{H}" fill="#fff"/>']
    for v in range(0, top + 1, 20): s.append(f'<path d="M{L} {Y(v):.1f}H{end}" stroke="#e4e4e4"/><text x="{L - 8}" y="{Y(v) + 4:.1f}" text-anchor="end" fill="#666">{v}%</text>')
    for i, t in enumerate(ticks): s.append(f'<text x="{X(i):.1f}" y="{base + 18}" text-anchor="middle" fill="#666">{t}</text>')
    if mark: s.append(f'<path d="M{L} {Y(mark[0]):.1f}H{end}" stroke="#666" stroke-width="1.5" stroke-dasharray="6 4"/><text x="{L + 4}" y="{Y(mark[0]) - 6:.1f}" fill="#666" font-size="11.5" stroke="#fff" stroke-width="4" paint-order="stroke">{mark[1]}</text>')
    for name, colour, v in series:
        s.append(f'<path d="M' + 'L'.join(f'{X(i):.1f} {Y(x):.1f}' for i, x in enumerate(v)) + f'" fill="none" stroke="{colour}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>'); s += [f'<circle cx="{X(i):.1f}" cy="{Y(x):.1f}" r="4" fill="{colour}" stroke="#fff" stroke-width="2"/>' for i, x in enumerate(v)]; s.append(f'<text x="{end + 12}" y="{Y(v[-1]) + 4:.1f}">{name} <tspan font-weight="bold">{v[-1]:.0f}%</tspan></text>')
    return ''.join(s) + f'<text x="{L}" y="{H - 8}" fill="#666" font-size="11.5">{note}</text></svg>\n'
def watch_charts(N):
    t = N['w']['test']; b = ['0.01', '0.015', '0.02', '0.025', '0.03', '0.04', '0.05']; d = ['0', '1', '2', '3', '5', '7', '14', '30', '60']
    return {HERE / 'figures/budget.svg': lines([(n, c, [t['budget'][k][x][0] for x in b]) for n, c, k in (('Act or watch', '#257de0', 'ours'), ('First-day model', '#f47230', 'base'), ('CVSS', '#00b894', 'cvss'), ('EPSS, daily', '#f2a600', 'epss'))], ['1%', '1.5%', '2%', '2.5%', '3%', '4%', '5%'], 80, 'Budget: share of new vulnerabilities handled. Test on 2026, attacks caught before CISA confirmed them.', 'Act or watch catches more attacks than the other methods at every budget from 1 to 5 percent', (t['base']['cisa'][0], f"first-day model at 5%: {t['base']['cisa'][0]:.0f}%")),
            HERE / 'figures/days.svg': lines([(n, c, [N['w'][p]['days'][x][0] for x in d]) for n, c, p in (('2025 (design)', '#f47230', 'choose'), ('2026 (test)', '#257de0', 'test'))], d, 80, 'Days a vulnerability is kept under watch after it is published. Budget 5%.', 'More days of watching catch more attacks, with the same budget')}

def numbers():
    s = pd.read_parquet(HERE / 'data/scores.parquet'); s['week'] = s.day0.dt.to_period('W'); n = {}
    # Ranking alone, 2025-2026
    for c in ('epss', 'cvss', 'lr'): s['@' + c] = picked(s, s[c])
    y = s[s.y == 1]; n['pilot'] = dict(cases=len(s), attacked=len(y), early=len(pd.read_csv(HERE / 'data/listed-within-a-day.csv')), **{c: recall(s, '@' + c) for c in ('epss', 'cvss', 'lr')}, lr_cvss=recall(s, '@lr', '@cvss'))
    old = s[s.day0 < '2026-01-01'].copy()
    for c in ('lr', 'emb', 'trees', 'secbert'): old['@' + c] = picked(old, old[c])
    n['models'] = {c: recall(old, '@' + c)[0] for c in ('lr', 'emb', 'trees', 'secbert')} | dict(attacked=int(old.y.sum()))
    for t in (7, 30): w = s[s[f'lr{t}'].notna()].copy(); w['@w'] = picked(w, w[f'lr{t}']); h = w[w.y == 1]; n[f'wait{t}'] = dict(gone=100 * (1 - (y.lag > t).mean()), caught=100 * float((h['@w'] * (h.lag > t)).sum()) / len(y))
    # Test 1
    P = s[(s.day0 >= '2026-05-19') & (s.day0 <= '2026-09-18')].copy(); r = P.groupby('week').lr.rank(ascending=False, method='first'); P['pool'] = r <= np.ceil(.15 * P.groupby('week').cve.transform('size'))
    st = pd.read_csv(AG / 'results/test-studied.csv'); P = P.merge(st[['cve', 'risk_record', 'risk_evidence', 'n_quotes', 'dropped', 'enough']], on='cve', how='left'); assert (P.pool == P.risk_record.notna()).all()
    with tempfile.TemporaryDirectory() as f: P.drop(columns='week').to_parquet(f + '/p.parquet'); out = subprocess.run([sys.executable, '-W', 'ignore', str(AG / 'analyse.py'), f + '/p.parquet'], capture_output=True, text=True, check=True).stdout
    assert out == (AG / 'results/test.txt').read_text(), 'test 1 no longer gives the published result'
    S = P[P.pool]; pos = lambda x: x.groupby(S.week).rank(pct=True); look = S.risk_record >= 20
    for name, x in dict(never=S.risk_record, always=S.risk_evidence, needed=pd.Series(np.where(look, (S.risk_record + S.risk_evidence) / 2, S.risk_record / 2), S.index)).items(): P['@' + name] = picked(P, (pos(S.lr) + pos(x)).reindex(P.index).fillna(-1))
    q = P[P.y == 1]; n['t1'] = dict(cases=len(P), attacked=len(q), studied=len(S), in_group=int(S.y.sum()), companies=int(q.v.nunique()), looked=100 * float(look.mean()), quotes=int(S.n_quotes.sum()), bad=int(S.dropped.sum()), **{c: recall(P, '@' + c) for c in ('epss', 'cvss', 'lr', 'never', 'always', 'needed')},
        **{f'{a}_{b}': recall(P, '@' + a, '@' + b) for a, b in (('never', 'lr'), ('always', 'lr'), ('needed', 'lr'), ('needed', 'cvss'), ('needed', 'always'), ('needed', 'never'))})
    # The same cases with a wider list of attacks. Orders and picks stay as they were
    X = W.relabel(P); new = X[(X.y == 0) | X.new]; pairs = (('needed', 'lr'), ('never', 'lr'), ('always', 'lr'), ('needed', 'never'), ('needed', 'always')); H = X[X.y == 1]
    n['wide'] = dict(attacked=len(H), in_group=int(H.pool.sum()), companies=int(H.v.nunique()), new=int(X.new.sum()), new_in_group=int((X.new & X.pool).sum()), early=len(P) - len(X), **{c: recall(X, '@' + c) for c in ('epss', 'cvss', 'lr', 'never', 'always', 'needed')}, **{f'{a}_{b}': recall(X, '@' + a, '@' + b) for a, b in pairs},
        fresh={c: recall(new, '@' + c) for c in ('epss', 'cvss', 'lr', 'never', 'always', 'needed')} | {f'{a}_{b}': recall(new, '@' + a, '@' + b) for a, b in pairs})
    g = F.load()[0].reset_index(drop=True); g['k'] = np.ceil(g.groupby('week').cve.transform('size') / 3); z0, z1 = F.top(g, g.never), F.top(g, g.always); hit = g.cve.isin(H.cve); n['wide']['moved'] = [int((z1 & ~z0 & hit).sum()), int((z0 & ~z1 & hit).sum())]
    L = W.relabel(s); n['wide']['ranking'] = dict(cases=len(L), attacked=int(L.y.sum()), **{c: recall(L, '@' + c) for c in ('epss', 'cvss', 'lr')}, lr_cvss=recall(L, '@lr', '@cvss'))
    # Test 2
    a = pd.read_csv(AG / 'results/advisory.csv'); r = a[a.with_page.notna()]; B = F.load()[1].reset_index(drop=True); b = F.Boot(B.v); y = B.y == 1; one = pd.Series('a', B.index); p = lambda x: F.place(x, one); w = p(B.model) + p(B.never); z = p(B.model) + p(B.always); calm = (~r.speaks_of_attacks.astype(bool)).values
    c = lambda s: float((F.above_others(B, s) * y).sum()); e = B[calm].reset_index(drop=True); be = F.Boot(e.v)
    n['t2'] = dict(cases=len(B), attacked=int(y.sum()), companies=int(B.v[y].nunique()), model=b.auc(y, B.model), llm_never=b.auc(y, B.never), llm_always=b.auc(y, B.always), never=b.auc(y, w), always=b.auc(y, z), gain=b.auc_gain(y, z, w), llm_gain=b.auc_gain(y, B.always, B.never), caught=dict(model=c(B.model), never=c(w), always=c(z)),
        unproven=int(((a.y == 1) & a.with_page.isna()).sum()), spoken=int((~calm).sum()), spoken_attacked=int(B.y[~calm].sum()), gain_calm=be.auc_gain(e.y == 1, z[calm].reset_index(drop=True), w[calm].reset_index(drop=True)), quotes=int(r.n_quotes.sum()), bad=int(r.bad_quotes.sum()))
    main = f"{n['t2']['gain'][0]:+.3f} ({n['t2']['gain'][1]:+.3f} to {n['t2']['gain'][2]:+.3f})"; assert main in (AG / 'results/advisory.txt').read_text(), f'test 2 no longer gives the published result: {main}'
    # The past test, and both periods of gpt-6-luna together (put together afterwards): share of the studied attacks caught
    n['past'] = Y.score(); n['luna'] = {}; o = pd.read_csv(Y.OUTCOMES)
    for name, Q in (('cisa', P), ('wide', X)):
        a = Q[(Q.y == 1) & Q.pool]; o2 = pd.read_csv(AG / 'results/past-B-cases.csv')[['cve']].merge(o, on='cve', how='left'); e = Y.frame('B', name, o2); one = pd.Series('all', e.index); up = lambda s: F.above_others(e, s).astype(float); e['m'], e['f'] = up(F.place(e.model, one)), up(F.place(e.model, one) + F.place(e['first'], one)); e = e[e.y == 1]
        U = pd.DataFrame(dict(v=[*a.v, *e.v], y=1, m=[*a['@lr'], *e.m], f=[*a['@never'], *e.f])); n['luna'][name] = dict(attacked=len(U), model=float(U.m.sum()), agent=float(U.f.sum()), share_model=recall(U, 'm'), share_agent=recall(U, 'f'), gain=recall(U, 'f', 'm'), test1=[float(a['@lr'].sum()), float(a['@never'].sum()), len(a)], later=[float(e.m.sum()), float(e.f.sum()), len(e)])
    # After the tests, and the plan for the forward test
    n['s'] = F.main(); n['s']['inside'] = {}
    for t, d in zip(('test1', 'test2'), F.load()): d = d.reset_index(drop=True); d['k'] = np.ceil(d.groupby('week').cve.transform('size') / 3); n['s']['inside'][t] = 100 * float(F.top(d, d.never)[d['first'] >= F.LOOK].mean())
    with contextlib.redirect_stdout(io.StringIO()): T.power()
    n['fwd'] = json.loads((AG / 'results/forward-power.json').read_text()); n['w'] = watched(); n['cost'] = sum(json.loads(l)['usage']['cost_usd'] for f in ('assess', 'reassess') for l in open(AG / f'recordings/{f}.jsonl')); return json.loads(json.dumps(n))

class Dot(dict): __getattr__ = dict.__getitem__
dot = lambda x: Dot({k: dot(v) for k, v in x.items()}) if isinstance(x, dict) else [dot(v) for v in x] if isinstance(x, list) else x
neg = lambda t: t.replace('-', '−')
FMT = dict(i=lambda x: f'{x:,.0f}', p=lambda x: f'{x:.1f}%', p100=lambda x: f'{100 * x:.1f}%', a=lambda x: f'{x:.3f}', d1=lambda x: f'{x:.1f}', d2=lambda x: neg(f'{x:.2f}'), g=lambda x: f'{x:g}', pt=lambda x: neg(f'{x:+.1f}'), da=lambda x: neg(f'{x:+.3f}'),
    ci=lambda x: f'{x[1]:.1f} to {x[2]:.1f}', ci100=lambda x: f'{100 * x[1]:.1f} to {100 * x[2]:.1f}', cia=lambda x: f'{x[1]:.3f} to {x[2]:.3f}', cipt=lambda x: neg(f'{x[1]:+.1f} to {x[2]:+.1f}'), cida=lambda x: neg(f'{x[1]:+.3f} to {x[2]:+.3f}'), ci1=lambda x: neg(f'{100 * x[1]:+.1f} to {100 * x[2]:+.1f}'))
def fill(text, N):
    def one(m): e, _, f = m[1].partition('|'); v = eval(e, {'__builtins__': {'len': len, 'round': round}}, dot(N)); return FMT[f.strip()](v) if f else str(v)
    return re.sub(r'\{\{(.+?)\}\}', one, text)

def bands_table(N):
    R = ['| First risk | Cases | Attacked later | Attack rate | 95% interval |', '|---|---:|---:|---:|---:|']
    for r in N['s']['test1']['d']['bands']: up = r['exact_upper']; R.append(f"| {r['band']} | {r['cases']:,} | {r['attacked']} | {r['rate'][0]:.2f}% | {'0 to %.1f' % up if up else '%.2f to %.2f' % tuple(r['rate'][1:])} |")
    return '\n'.join(R)
def chart(N):
    """Attack rate by risk band, drawn by hand so nothing else needs installing."""
    B = [r for r in N['s']['test1']['d']['bands'] if r['cases'] > 5]; W, H, L, base, top = 640, 262, 46, 214, 16; m = 18; Y = lambda v: base - (base - top) * min(v, m) / m; s = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" font-family="Helvetica,Arial,sans-serif" font-size="12.5" fill="#1f2933" role="img" aria-label="Attack rate rises with the risk the agent gives">']
    for v in (0, 5, 10, 15): s.append(f'<path d="M{L} {Y(v):.1f}H{W - 8}" stroke="#d9e2df"/><text x="{L - 8}" y="{Y(v) + 4:.1f}" text-anchor="end">{v}%</text>')
    for i, r in enumerate(B): x = L + 14 + i * (W - L - 20) / len(B); w = (W - L - 20) / len(B) - 28; lo, hi = (0, r['exact_upper']) if r['exact_upper'] else r['rate'][1:]; c = x + w / 2; s.append(f'<rect x="{x:.1f}" y="{Y(r["rate"][0]):.1f}" width="{w:.1f}" height="{base - Y(r["rate"][0]):.1f}" fill="#0f8a7b"/><path d="M{c:.1f} {Y(lo):.1f}V{Y(hi):.1f}M{c - 5:.1f} {Y(hi):.1f}h10" stroke="#14211f" stroke-width="1.4"/><text x="{c + 9:.1f}" y="{Y(r["rate"][0]) - 5:.1f}" font-weight="bold">{r["rate"][0]:.1f}%</text><text x="{c:.1f}" y="{base + 17}" text-anchor="middle">{r["band"]}</text><text x="{c:.1f}" y="{base + 32}" text-anchor="middle" fill="#566663" font-size="11">{r["attacked"]} of {r["cases"]:,}</text>')
    return ''.join(s) + f'<text x="{L}" y="{H - 1}" fill="#566663" font-size="11">First risk given by the agent. Below: cases attacked later, of all cases.</text></svg>\n'

CSS = '@page{size:A4;margin:17mm 18mm}body{font:10.4pt/1.46 Helvetica,Arial,sans-serif;color:#1f2933;margin:0}h1{font-size:19pt;line-height:1.2;margin:0 0 4pt}h2{font-size:13pt;margin:15pt 0 4pt;color:#0b6b60;break-after:avoid}h3{font-size:10.8pt;margin:10pt 0 3pt;break-after:avoid}p{margin:0 0 6.5pt}ul,ol{margin:0 0 7pt;padding-left:16pt}li{margin-bottom:2.5pt}table{border-collapse:collapse;width:100%;margin:4pt 0 9pt;font-size:9.4pt;break-inside:avoid}td,th{text-align:left;padding:3.5pt 6pt;border-bottom:1px solid #dde3e8;vertical-align:top}th{border-bottom:1.5px solid #1f2933}img{width:86%;display:block;margin:4pt auto 6pt;break-inside:avoid}code{font-size:9.2pt}pre{background:#f3f6f5;padding:6pt 9pt}a{color:#0b6b60;text-decoration:none;overflow-wrap:anywhere}h2#references~ol{font-size:8.3pt;line-height:1.35}'
def pdf(md, to):
    import markdown
    html = markdown.markdown(md, extensions=['tables', 'fenced_code', 'toc']); html = re.sub(r'src="([^":]+)"', lambda m: f'src="{(HERE / m[1]).as_uri()}"', html)
    with tempfile.TemporaryDirectory() as f:
        h = pathlib.Path(f) / 'p.html'; h.write_text(f'<!doctype html><html lang=en><meta charset=utf-8><title>Knowing When to Look</title><style>{CSS}</style>{html}</html>')
        subprocess.run([CHROME, '--headless=new', '--disable-gpu', '--no-pdf-header-footer', f'--user-data-dir={f}/c', f'--print-to-pdf={to}', h.as_uri()], check=True, capture_output=True, timeout=90)

if __name__ == '__main__':
    N = numbers(); N['bands'] = bands_table(N); out = {HERE / 'figures/risk.svg': chart(N), HERE / 'numbers.json': json.dumps({k: v for k, v in N.items() if k != 'bands'}, indent=1, ensure_ascii=False)} | watch_charts(N)
    for t, to in (('PAPER.md', HERE / 'PAPER.md'), ('ACT-OR-WATCH.md', HERE / 'ACT-OR-WATCH.md'), ('SUFFICIENCY_RESULTS.md', AG / 'SUFFICIENCY_RESULTS.md'), ('WIDER_RESULTS.md', AG / 'WIDER_RESULTS.md'), ('PAST_RESULTS.md', AG / 'PAST_RESULTS.md')):
        if (HERE / 'src' / t).exists(): out[to] = fill((HERE / 'src' / t).read_text(), N)
    if '--check' in sys.argv:
        bad = [str(f.relative_to(ROOT)) for f, x in out.items() if not f.exists() or f.read_text() != x]; print('Different: ' + ', '.join(bad) if bad else f'All {len(out)} files match the data.'); sys.exit(bool(bad))
    for f, x in out.items(): f.parent.mkdir(exist_ok=True); f.write_text(x)
    if pathlib.Path(CHROME).exists() and (HERE / 'PAPER.md').exists(): pdf((HERE / 'PAPER.md').read_text(), HERE / 'Knowing-When-to-Look.pdf'); pdf((HERE / 'ACT-OR-WATCH.md').read_text(), HERE / 'Act-or-Watch.pdf')
    print('Built', ', '.join(str(f.relative_to(ROOT)) for f in out))
