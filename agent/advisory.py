"""Read what the vendor itself wrote about a vulnerability, exactly as it stood at the end of the first day.

`dated(url, end)` is for the past. It returns text only when the version that existed by `end` can be proven:
a commit (it can't change), a mailing-list post, a file in Git history, or a page whose edit date is not later.
Everything else is refused, because a page edited after an attack would give away the answer.
`today(url)` is for new vulnerabilities, read on the day itself. Any public page is allowed there.
"""
import base64, functools, gzip, html.parser, http.client, ipaddress, json, re, socket, ssl, subprocess, urllib.parse
from datetime import datetime, timezone

PAGE, PAGES, RAW = 2500, 2, 400_000                # characters per page, pages per vulnerability, bytes downloaded at most
utc = lambda s: (lambda d: d if d.tzinfo else d.replace(tzinfo=timezone.utc))(datetime.fromisoformat(re.sub(r'\.\d+', '', str(s)).replace('Z', '+00:00')))
tidy = lambda s: re.sub(r'\s*\n\s*', '\n', re.sub(r'[ \t\r]+', ' ', re.sub(r'<[^>]{1,300}>', ' ', str(s or '')))).strip()

# ---- fetching -------------------------------------------------------------------------------------------------
class Pinned(http.client.HTTPSConnection):
    """Links come from public records, so anyone can write them. Connect only to public addresses, checked before connecting."""
    def connect(self):
        ip = socket.getaddrinfo(self.host, 443, type=socket.SOCK_STREAM)[0][4][0]
        if not ipaddress.ip_address(ip).is_global: raise OSError('not a public address')
        self.sock = ssl.create_default_context().wrap_socket(socket.create_connection((ip, 443), self.timeout), server_hostname=self.host)

def fetch(url, hops=4):
    """Plain GET: https only, no cookies, no scripts, limited size. Each redirect is checked again."""
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ('https', 'http') or not u.hostname or u.port not in (None, 443, 80) or u.username: raise OSError('link refused')
    c = Pinned(u.hostname, timeout=15)
    try:
        c.request('GET', urllib.parse.quote(u.path or '/', safe='/%:@!$&\'()*+,;=~') + ('?' + u.query if u.query else ''), headers={'User-Agent': 'Mozilla/5.0 (cve-triage-study)', 'Accept': 'text/html,application/json,text/plain', 'Accept-Encoding': 'identity'})
        r = c.getresponse()
        if r.status in (301, 302, 303, 307, 308) and hops: return fetch(urllib.parse.urljoin(url, r.getheader('Location', '')), hops - 1)
        if r.status != 200 or not re.search('html|json|text', r.getheader('Content-Type', '')): raise OSError(f'status {r.status}')
        return r.read(RAW).decode('utf-8', 'replace')
    finally: c.close()

def gh(path, *args):
    r = subprocess.run(['gh', 'api', path, *args], capture_output=True, text=True, timeout=60)
    if r.returncode: raise OSError(r.stderr.strip()[:120])
    return json.loads(r.stdout)

# ---- sources whose version on the day can be proven --------------------------------------------------------------
def commit(m, end):
    r = gh(f"repos/{m['o']}/{m['r']}/commits/{m['sha']}")                # named in the first-day record, so it existed by then
    return r['commit']['message'] + '\n' + '\n'.join(f"{f['filename']}\n" + '\n'.join(l[:160] for l in f.get('patch', '').splitlines() if l[:1] in '+-')[:500] for f in r.get('files', [])[:5])

def kernel(m, end): return commit(dict(o='gregkh', r='linux', sha=m['sha']), end)

def ghsa(m, end):
    r = gh(f"repos/{m['o']}/{m['r']}/security-advisories/{m['id']}")
    return r['summary'] + '\n' + (r['description'] or '') if utc(r['updated_at']) <= end else None

def discussion(m, end):
    kind = 'pullRequest' if m['kind'] == 'pull' else 'issue'
    r = gh('graphql', '-F', f"o={m['o']}", '-F', f"r={m['r']}", '-F', f"n={m['n']}", '-f', f'query=query($o:String!,$r:String!,$n:Int!){{repository(owner:$o,name:$r){{{kind}(number:$n){{title body createdAt lastEditedAt}}}}}}')['data']['repository'][kind]
    return r['title'] + '\n' + r['body'] if utc(r['lastEditedAt'] or r['createdAt']) <= end else None

def file(m, end):
    h = gh(f"repos/{m['o']}/{m['r']}/commits?path={urllib.parse.quote(urllib.parse.unquote(m['path']))}&until={end:%Y-%m-%dT%H:%M:%SZ}&per_page=1")
    if not h: return None
    b = gh(f"repos/{m['o']}/{m['r']}/contents/{urllib.parse.quote(urllib.parse.unquote(m['path']))}?ref={h[0]['sha']}"); t = base64.b64decode(b.get('content') or '').decode('utf-8', 'replace')
    if m['path'].endswith('.json') and '"csaf_version"' in t: return csaf_text(json.loads(t))
    if re.search(r'\.(md|txt|rst|adoc)$', m['path'], re.I): return t
    n = int(m['line'] or 0); L = t.splitlines(); return '\n'.join(L[max(0, n - 12):n + 25]) if n else None      # code: only the lines linked to

csaf_text = lambda d: d['document']['title'] + '\n' + '\n'.join(n.get('text', '') for n in d['document'].get('notes', []) if n.get('category') in ('summary', 'description', 'general')) + '\n'.join(x.get('details', '') for v in d.get('vulnerabilities', []) for x in v.get('remediations', [])[:3])
def siemens(m, end):
    d = json.loads(fetch(f"https://cert-portal.siemens.com/productcert/csaf/{m['id']}.json")); return csaf_text(d) if utc(d['document']['tracking']['current_release_date']) <= end else None

def mail(m, end):
    r = json.loads(fetch(f"https://lists.apache.org/api/thread.lua?id={m['id']}"))['thread']
    return r['subject'] + '\n' + r['body'] if r['epoch'] <= end.timestamp() else None

@functools.lru_cache
def msrc_month(month):
    c = http.client.HTTPSConnection('api.msrc.microsoft.com', timeout=120); c.request('GET', f'/cvrf/v3.0/cvrf/{month}', headers={'Accept': 'application/json', 'Accept-Encoding': 'gzip'}); r = c.getresponse(); b = r.read()
    if r.status != 200: raise OSError(f'status {r.status}')
    return {v['CVE']: v for v in json.loads(gzip.decompress(b) if b[:2] == b'\x1f\x8b' else b)['Vulnerability']}
def msrc(m, end):
    v = msrc_month(f'{end:%Y-%b}').get(m['id'])
    if not v or not v['RevisionHistory'] or max(utc(x['Date']) for x in v['RevisionHistory']) > end: return None
    return v['Title'].get('Value', '') + '\n' + '\n'.join(dict.fromkeys([*(x['Description'].get('Value', '') for x in v['Threats'] if x['Type'] in (1, 3)), *(n.get('Value', '') for n in v['Notes'] if n['Type'] in (2, 4))]))

R = r'https?://(?:www\.)?'; GH = R + r'github\.com/(?P<o>[\w.-]+)/(?P<r>[\w.-]+)/'
DATED = [(GH + r'security/advisories/(?P<id>GHSA-[\w-]+)', ghsa), (R + r'msrc\.microsoft\.com/update-guide/(?:en-US/)?(?:advisory|vulnerability)/(?P<id>CVE-\d+-\d+)', msrc),
         (R + r'cert-portal\.siemens\.com/productcert/(?:html|pdf|txt|csaf)/(?P<id>ssa-\d+)', siemens), (R + r'lists\.apache\.org/thread(?:\.html)?/(?P<id>\w+)', mail),
         (R + r'raw\.githubusercontent\.com/(?P<o>[\w.-]+)/(?P<r>[\w.-]+)/(?:refs/heads/)?[^/]+/(?P<path>[^#?]+)(?P<line>)', file), (GH + r'blob/[^/]+/(?P<path>[^#?]+)(?:\?[^#]*)?(?:#L(?P<line>\d+))?', file),
         (GH + r'(?P<kind>pull|issues)/(?P<n>\d+)/?(?:[#?].*)?$', discussion), (GH + r'(?:pull/\d+/)?commits?/(?P<sha>[0-9a-f]{7,40})', commit), (R + r'git\.kernel\.org/(?:stable/)?c/(?P<sha>[0-9a-f]{7,40})', kernel)]
order = lambda url: next((i for i, (p, _) in enumerate(DATED) if re.match(p, url)), len(DATED))

def dated(url, end):
    for p, f in DATED:
        if m := re.match(p, url): return tidy(f(m.groupdict(''), end)) or None

# ---- any page, read on the day itself ------------------------------------------------------------------------------
class Text(html.parser.HTMLParser):
    SKIP = {'script', 'style', 'noscript', 'nav', 'header', 'footer', 'svg', 'form', 'template'}
    def __init__(self): super().__init__(); self.skip, self.out = 0, []
    def handle_starttag(self, t, a): self.skip += t in self.SKIP
    def handle_endtag(self, t): self.skip = max(0, self.skip - (t in self.SKIP))
    def handle_data(self, d): self.skip or self.out.append(d)
def near(text, cve, size=PAGE):
    """Long pages list many flaws. Start where this one is first named."""
    i = text.find(cve); return text[max(0, i - 300):] if i > size - 500 else text
def today(url):
    if order(url) < len(DATED) and (t := dated(url, datetime.now(timezone.utc))): return t
    p = Text(); p.feed(fetch(url)); return tidy('\n'.join(p.out)) or None

def advisory(links, read):
    """The first readable pages, the vendor's own advisory before code. Returns the text for the agent and the list of pages used."""
    got = []
    for u in sorted(dict.fromkeys(links), key=order)[:8]:
        if len(got) == PAGES: break
        try: t = read(u)
        except Exception: continue
        if t and len(t) >= 80: got.append((u, t[:PAGE]))
    return '\n'.join(f'[{u}]\n{t}' for u, t in got), [u for u, _ in got]
