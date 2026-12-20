"""Checks that the live scorer gives the same scores as the tested pilot.
python test_live.py <model trained with: python train.py 2026-07-01 q3.joblib> <pilot preds.parquet>"""
import sys, joblib, numpy as np, pandas as pd
from common import *
b = joblib.load(sys.argv[1]); P = pd.read_parquet(sys.argv[2]); P = P[(P.age == 0) & (P.q == '2026Q3')].set_index('cve')
df = pd.read_parquet('data/snap.parquet'); df = df[(df.age == 0) & df.cve.isin(P.index)].copy(); df['day0'] = df['first'].dt.floor('D')
df = prepare(df, load_kev('data/kev.json')); s = b['m'].decision_function(matrix(df, b['tv'], b['cv'])); p = P.model.reindex(df.cve).values
print('CVEs', len(df), 'largest score difference', np.abs(s - p).max(), 'rank agreement', pd.Series(s).corr(pd.Series(p), method='spearman'))
assert pd.Series(s).corr(pd.Series(p), method='spearman') > .999
