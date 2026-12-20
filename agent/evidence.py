"""Evidence the agent may ask for. Every tool takes the decision day and returns only what was known by then.

Nothing here reads today's web pages: a page edited after an attack would give away the answer.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'live'))
from common import *
from sklearn.feature_extraction.text import TfidfVectorizer

day = lambda d: pd.Timestamp(d).strftime('%d %b %Y')

class Evidence:
    def __init__(self, records, kev, epss=None, fit_before=None):
        """records: first-day CVE records with `day0`. fit_before: word weights are learned only from older records."""
        self.df = df = records.reset_index(drop=True); self.kev = kev.sort_values('dateAdded'); self.epss = epss if epss is not None else {}
        self.added = df.cve.map(kev.drop_duplicates('cveID').set_index('cveID').dateAdded)
        self.v = df.vendor.fillna('').str.split('|').str[0].map(norm); self.kev_product = kev['product'].map(norm)
        self.text = (df.vendor.fillna('') + ' ' + df['product'].fillna('') + ' ' + df.title.fillna('') + ' ' + df.desc.fillna('')).str.replace(r'CVE-\d+-\d+', ' ', regex=True)
        old = df.day0 < pd.Timestamp(fit_before or df.day0.max())
        self.X = TfidfVectorizer(min_df=3, sublinear_tf=True, stop_words='english').fit(self.text[old]).transform(self.text).tocsr()
        self.at = pd.Series(df.index, index=df.cve); self.by_vendor = df.groupby(self.v).groups
        self.days = df.day0.values

    def vendor_history(self, i):
        r, d, v = self.df.loc[i], self.df.day0[i], self.v[i]; k = self.kev[(self.kev.v == v) & (self.kev.dateAdded <= d)] if v else self.kev[:0]
        n = int((self.df.day0[self.by_vendor[v]] < d).sum()) if v else 0; p = norm(str(r['product']).split('|')[0])
        same = k[k['product'].map(norm) == p] if p else k[:0]; recent = k[k.dateAdded > d - pd.Timedelta(days=365)]
        out = f"{str(r.vendor).split('|')[0] or 'This company'}: {len(k)} of its vulnerabilities were confirmed as attacked before {day(d)}, {len(recent)} of them in the last 365 days. This exact product: {len(same)}. The company published {n} vulnerabilities since June 2023."
        if len(k): out += ' Latest: ' + '; '.join(f"{a} {b} ({day(c)})" for a, b, c in zip(k['product'][-3:], k.vulnerabilityName[-3:], k.dateAdded[-3:])) + '.'
        return out

    def similar_cases(self, i, n=50):
        d = np.datetime64(self.df.day0[i]); s = (self.X @ self.X[i].T).toarray().ravel()
        s[self.days > d - np.timedelta64(91, 'D')] = -1                          # only cases whose outcome was already known
        top = np.argsort(-s)[:n]; lag = (self.added[top] - self.df.day0[top]).dt.days; hit = [j for j in top if 1 < (self.added[j] - self.df.day0[j]).days <= 90] if lag.notna().any() else []
        out = f'Of the {n} most similar older vulnerabilities, {len(hit)} were attacked within 90 days.'
        for j in hit[:2]: out += f" Attacked example: {self.df.vendor[j]} {str(self.df['product'][j])[:60]}: {str(self.df.desc[j])[:160]}"
        return out

    def same_day_batch(self, i):
        d, v = self.df.day0[i], self.v[i]
        b = [j for j in (self.by_vendor[v] if v else []) if j != i and d - pd.Timedelta(days=1) <= self.df.day0[j] <= d]
        a = [j for j in b if self.added[j] <= d]
        return f'The same company published {len(b)} other vulnerabilities on this day or the day before. {len(a)} of those were already confirmed as attacked by the end of the day.'

    def first_forecast(self, i):
        e = self.epss.get(self.df.cve[i]); return 'No EPSS forecast yet.' if e is None or e != e else f'First EPSS forecast: {100 * e:.2f}% chance of attack activity in 30 days.'

    TOOLS = ('vendor_history', 'similar_cases', 'same_day_batch', 'first_forecast')
    def gather(self, cve, names=TOOLS):
        i = self.at[cve]; return {n: getattr(self, n)(i) for n in names if n in self.TOOLS}

    def record(self, cve):
        r = self.df.loc[self.at[cve]]; s = lambda x, n: '' if x is None or x != x else str(x)[:n]
        return dict(published=day(r.day0), company=s(r.vendor, 60), product=s(r['product'], 100), title=s(r.title, 160), description=s(r.desc, 900), weakness_type=s(r.cwe, 40) or 'missing',
                    severity=s(r.cvss, 5) or 'missing', severity_details=s(r.vec, 60) or 'missing', reported_by=s(r.cna, 40), cisa_exploit_check=s(r.ssvc, 10) or 'missing', link_types=s(r.tags, 80) or 'missing', number_of_links=int(r.nref))
