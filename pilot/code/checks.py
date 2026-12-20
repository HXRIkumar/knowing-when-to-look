import sys,numpy as np,pandas as pd
B=sys.argv[1]; P=pd.read_parquet(B+'/preds.parquet'); D=P[P.age==0].copy(); rng=np.random.default_rng(0)
def pk(d,c,b=.05):
    x=d[c].fillna(-1); r=x.groupby(d.week); n=r.transform('size'); k=np.ceil(b*n); lo=r.rank(method='min',ascending=False); hi=r.rank(method='max',ascending=False); return ((k-lo+1)/(hi-lo+1)).clip(0,1)
print('no EPSS on its first day: all',round((D.epss0<0).mean(),3),'attacked',round((D.epss0[D.y==1]<0).mean(),3))
E=D[D.epss0>=0].copy()
for c in('epss0','cvss','model'): E['p_'+c]=pk(E,c)
print('only CVEs that have an EPSS score:',len(E),int(E.y.sum()),E[E.y==1][['p_epss0','p_cvss','p_model']].mean().mul(100).round(1).to_dict())
for c in('epss0','cvss','model'): D['p_'+c]=pk(D,c)
r=lambda s:s.rank(pct=True); D['combo']=r(D.model)+.5*r(D.cvss.fillna(0)); D['p_combo']=pk(D,'combo')
p=D[D.y==1]; g=p.groupby('v'); S=g[['p_epss0','p_cvss','p_model','p_combo']].sum().values; n=g.size().values
bs=[]
for _ in range(4000):
    i=rng.integers(0,len(n),len(n)); bs.append(S[i].sum(0)/n[i].sum())
bs=np.array(bs)
for j,c in enumerate(['epss','cvss','model','combo(not tuned)']): print(c,round(100*S[:,j].sum()/n.sum(),1),(100*np.percentile(bs[:,j],[2.5,97.5])).round(1))
print('model-cvss',round(100*(S[:,2]-S[:,1]).sum()/n.sum(),1),(100*np.percentile(bs[:,2]-bs[:,1],[2.5,97.5])).round(1),' model-epss',round(100*(S[:,2]-S[:,0]).sum()/n.sum(),1),(100*np.percentile(bs[:,2]-bs[:,0],[2.5,97.5])).round(1))
D['era']=np.where(D.day0>='2026-04-15','after NIST change','before'); print(D[D.y==1].groupby('era')[['p_epss0','p_cvss','p_model']].mean().mul(100).round(1).assign(n=D[D.y==1].groupby('era').size()))
print('top vendors among attacked',p.v.value_counts().head(8).to_dict())
o=np.argsort(-D.model.values); c=np.cumsum(D.y.values[o])/D.y.sum(); print('share reviewed for 80/90/95% recall',[round(100*(np.argmax(c>=q)+1)/len(D),1) for q in(.8,.9,.95)])
