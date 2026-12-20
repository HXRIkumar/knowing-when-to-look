"""Train on CVEs old enough (91+ days) to know whether they were attacked.  python train.py [cutoff-date] [output]"""
import sys, joblib, pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from common import *

cutoff = pd.Timestamp(sys.argv[1] if len(sys.argv) > 1 else pd.Timestamp.now('UTC').date())
out = sys.argv[2] if len(sys.argv) > 2 else 'data/model.joblib'
kev = load_kev('data/kev.json'); df = pd.read_parquet('data/snap.parquet'); df = df[df.age == 0]
df['day0'] = df['first'].dt.floor('D')
df = df[(df.day0 >= '2023-09-01') & (df.day0 < cutoff - pd.Timedelta(days=91))]
lag = (df.cve.map(kev.drop_duplicates('cveID').set_index('cveID').dateAdded) - df.day0).dt.days
df['y'] = ((lag > 1) & (lag <= 90)).astype(int); df = prepare(df[~(lag <= 1)], kev)
tv = TfidfVectorizer(ngram_range=(1, 2), min_df=5, sublinear_tf=True, max_features=200000).fit(df.txt)
cv = TfidfVectorizer(token_pattern=r'\S+', min_df=3, use_idf=False).fit(df['cat'])
m = LogisticRegression(C=10, class_weight={0: 1, 1: 50}, max_iter=400, solver='liblinear').fit(matrix(df, tv, cv), df.y)
meta = dict(cutoff=str(cutoff.date()), n=len(df), attacked=int(df.y.sum()), last_day=str(df.day0.max().date()))
joblib.dump(dict(tv=tv, cv=cv, m=m, meta=meta), out); print(meta)
