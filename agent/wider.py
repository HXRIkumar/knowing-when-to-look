"""Does test 1 hold with a wider list of attacks? Rules: WIDER_RULES.md
python wider.py labels <catalogue.parquet>   write paper/data/wider.csv: the first report after publication, in days, for each reported CVE"""
import sys, pathlib
import numpy as np, pandas as pd
ROOT = pathlib.Path(__file__).resolve().parents[1]; FILE = ROOT / 'paper/data/wider.csv'; OPEN = ['cisa-kev', 'enisa-cnw-kev', 'shadowserver', 'circl']

def labels(path):
    d = pd.read_parquet(path); d.loc[d.origin == '1a89b78e', 'src'] = 'circl'; d = d[d.src.isin(OPEN) & d.expl & (d.why == 'confirmed')]
    s = pd.read_parquet(ROOT / 'paper/data/scores.parquet', columns=['cve', 'day0']); first = d.groupby('cve')['first'].min().dt.floor('D'); s['days'] = (s.cve.map(first) - s.day0).dt.days
    s = s[s.days.notna()]; s['sources'] = s.cve.map(d.groupby('cve').src.agg(lambda x: '|'.join(sorted(set(x))))); s[['cve', 'days', 'sources']].astype({'days': int}).to_csv(FILE, index=False); print(len(s), 'reported')

def relabel(P):
    """The same cases with the wider outcome. `new` marks attacks that the original outcome did not contain."""
    days = P.cve.map(pd.read_csv(FILE).set_index('cve').days); Q = P.assign(old=P.y, y=days.between(2, 90).astype(int)); Q['new'] = (Q.y == 1) & (Q.old == 0); return Q[~(days <= 1)]

if __name__ == '__main__': labels(sys.argv[2]) if sys.argv[1:2] == ['labels'] else print(__doc__)
