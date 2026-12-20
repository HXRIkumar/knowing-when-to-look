"""Preliminary table from today's NVD files. Drops everything NIST or later editors add (CPE, NVD CVSS/CWE, references, KEV fields).
Descriptions could have been edited after day 0, so results from this table are provisional until repeated on the git history."""
import gzip,json,sys,re,pandas as pd
src,out,kevf=sys.argv[1:4]; rows=[]
kv=json.load(open(kevf))['vulnerabilities']
names=sorted({k['vendorProject'].lower() for k in kv if len(k['vendorProject'])>2},key=len,reverse=True)
alias={'ivanti':'ivanti','android':'android'}; rx=re.compile(r'(?<![a-z0-9])('+'|'.join(map(re.escape,names))+r')(?![a-z0-9])')
for y in (2023,2024,2025,2026):
    for v in json.load(gzip.open(f'{src}/{y}.json.gz'))['vulnerabilities']:
        c=v['cve']
        if c.get('vulnStatus')=='Rejected' or c['published']<'2023-09-01': continue
        d=' '.join(x['value'] for x in c['descriptions'] if x['lang']=='en'); b=vec=None
        for key in ('cvssMetricV40','cvssMetricV31','cvssMetricV30'):
            for m in c.get('metrics',{}).get(key,[]):
                if m['source']!='nvd@nist.gov' and m['source']==c['sourceIdentifier'] and b is None: b,vec=m['cvssData']['baseScore'],m['cvssData']['vectorString']
        cw=[x['value'] for w in c.get('weaknesses',[]) if w['source']==c['sourceIdentifier'] for x in w['description']]
        m=rx.findall(d.lower())
        rows.append(dict(cve=c['id'],age=0,first=c['published'],title='',desc=d,vendor=(m[0] if m else ''),product='',cwe='|'.join(cw),cvss=b,vec=vec,ssvc=None,nref=0,dom='',tags='',cna=c['sourceIdentifier'],status=c['vulnStatus'],nvdcvss=any(q['source']=='nvd@nist.gov' for k in c.get('metrics',{}).values() for q in k)))
df=pd.DataFrame(rows); df['first']=pd.to_datetime(df['first'],format='ISO8601'); df.to_parquet(out); print(len(df))
g=df.groupby(df['first'].dt.to_period('Q')); print(g.agg(n=('cve','size'),nvd_scored=('nvdcvss','mean'),cna_cvss=('cvss',lambda s:s.notna().mean())).round(3)); print(df.status.value_counts())
