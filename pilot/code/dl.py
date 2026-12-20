import datetime as D,os,subprocess,sys
from concurrent.futures import ThreadPoolExecutor
base=sys.argv[1].rstrip('/')+'/'  # folder that already contains an empty epss/ folder
days=[];d=D.date(2023,9,1)
while d<=D.date(2026,12,18): days.append(d.isoformat()); d+=D.timedelta(1)
jobs=[]
jobs+=[(f'{base}epss/{d}.csv.gz',f'https://epss.empiricalsecurity.com/epss_scores-{d}.csv.gz') for d in days]
def get(j):
    p,u=j
    if os.path.exists(p): return 'have'
    r=subprocess.run(['curl','-sSfL','--retry','3','-m','180','-o',p+'.part',u],capture_output=True,text=True)
    if r.returncode: return 'ERR '+os.path.basename(p)+' '+r.stderr.strip()[-60:]
    os.rename(p+'.part',p); return 'ok'
with ThreadPoolExecutor(6) as ex: out=list(ex.map(get,jobs))
print(len(jobs),'ok',sum(o in('ok','have') for o in out)); print('\n'.join(o for o in out if o.startswith('ERR'))[:4000])
