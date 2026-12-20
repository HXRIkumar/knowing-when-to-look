"""Score each CVE carried 0,1,3,7,14,30,60,90 days after EPSS first published a score for it."""
import glob,os,sys,gzip,pyarrow as pa,pyarrow.csv as pc,pyarrow.compute as C,pandas as pd
src,out=sys.argv[1:3]; AG={0,1,3,7,14,30,60,90}; start=None; first={}; rows=[]
fs=sorted(glob.glob(src+'/*.csv.gz'))
for f in fs:
    day=pd.Timestamp(os.path.basename(f)[:10])
    with gzip.open(f,'rt') as h: ver=h.readline().split(',')[0].split(':',1)[1]
    t=pc.read_csv(f,read_options=pc.ReadOptions(skip_rows=1)).select(['cve','epss'])
    if start is None: start=C.unique(t['cve']).combine_chunks() if isinstance(C.unique(t['cve']),pa.ChunkedArray) else C.unique(t['cve']); continue
    d=t.filter(C.invert(C.is_in(t['cve'],value_set=start))).to_pandas()
    for c in d.cve[~d.cve.isin(first.keys())]: first[c]=day
    a=(day-d.cve.map(first)).dt.days; rows.append(d[a.isin(AG)].assign(age=a,day=day,ver=ver))
r=pd.concat(rows); r.to_parquet(out); print(len(fs),fs[-1][-18:],len(first)); print(r.groupby('ver').size())
