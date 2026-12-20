import sys,numpy as np,pandas as pd,matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
B,A,out=sys.argv[1:4]; plt.rcParams.update({'font.family':'Helvetica','font.size':10,'axes.spines.top':False,'axes.spines.right':False})
P=pd.read_parquet(B+'/preds.parquet'); D=P[P.age==0].copy()
def pk(d,c,b=.05):
    x=d[c].fillna(-1); r=x.groupby(d.week); n=r.transform('size'); k=np.ceil(b*n); lo=r.rank(method='min',ascending=False); hi=r.rank(method='max',ascending=False); return ((k-lo+1)/(hi-lo+1)).clip(0,1)
v=[100*pk(D,c)[D.y==1].mean() for c in('epss0','cvss','model')]
fig,ax=plt.subplots(1,3,figsize=(11,3.3)); ink='#1f2933'; c1,c2='#9aa5b1','#1769aa'
b=ax[0].bar(['EPSS\n(industry)','CVSS\n(severity)','Our first\nmodel'],v,color=[c1,c1,c2],width=.62); ax[0].bar_label(b,[f'{x:.0f}%' for x in v],padding=3,color=ink,fontweight='bold'); ax[0].set_ylim(0,75); ax[0].set_yticks([]); ax[0].spines['left'].set_visible(False)
ax[0].set_title('Later attacks found on day 0\nwhen only 5% can be handled',loc='left',fontsize=10.5,fontweight='bold',color=ink)
p=D[D.y==1]; x=np.arange(0,91); ax[1].plot(x,[100*(p.lag<=i).mean() for i in x],color='#c2410c',lw=2.2); ax[1].set_ylim(0,102); ax[1].set_xlim(0,90); ax[1].set_xticks([0,7,30,60,90]); ax[1].set_xlabel('days since the vulnerability became public'); ax[1].set_yticks([0,50,100],['0%','50%','100%'])
for d in(7,30):
    y=100*(p.lag<=d).mean(); ax[1].plot(d,y,'o',color='#c2410c'); ax[1].annotate(f'{y:.0f}% by day {d}',(d,y),(d+4,y-9),color=ink)
ax[1].set_title('What waiting costs: attacks\nalready confirmed by each day',loc='left',fontsize=10.5,fontweight='bold',color=ink)
a=pd.read_parquet(A+'/snap.parquet',columns=['first','nvdcvss']); q=a.groupby(a['first'].dt.to_period('Q')).nvdcvss.agg(['size','mean']); q=q[(q.index>='2023Q4')&(q.index<='2026Q3')]; L=[f"{i.year%100:02d}Q{i.quarter}" for i in q.index]
ax[2].bar(L,q['size']/1000,color='#d5dbe1'); ax[2].set_ylabel('new CVEs per quarter (thousands)',color='#66727f'); ax[2].tick_params(axis='x',rotation=90,labelsize=8); t=ax[2].twinx(); t.plot(L,100*q['mean'],color=c2,lw=2.2); t.set_ylim(0,100); t.set_ylabel('scored by NIST (%)',color=c2); t.spines['right'].set_visible(False)
ax[2].set_title('More vulnerabilities, less\ninformation about each one',loc='left',fontsize=10.5,fontweight='bold',color=ink)
plt.tight_layout(w_pad=2.5); plt.savefig(out,dpi=200); print(v)
