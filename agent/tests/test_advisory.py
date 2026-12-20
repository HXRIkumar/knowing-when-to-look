import pathlib, sys, pytest
from datetime import datetime, timezone
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import advisory as A
END = datetime(2026, 10, 16, tzinfo=timezone.utc)

def test_page_edited_after_the_day_is_refused(monkeypatch):
    page = lambda t: lambda *a: dict(summary='Flaw', description='now exploited', updated_at=t)
    url = 'https://github.com/a/b/security/advisories/GHSA-aaaa-bbbb-cccc'
    monkeypatch.setattr(A, 'gh', page('2026-10-19T00:00:00Z')); assert A.dated(url, END) is None
    monkeypatch.setattr(A, 'gh', page('2026-10-15T10:00:00Z')); assert 'Flaw' in A.dated(url, END)

def test_edited_discussion_is_refused(monkeypatch):
    r = dict(title='t', body='b', createdAt='2026-10-01T00:00:00Z', lastEditedAt='2026-10-20T00:00:00Z')
    monkeypatch.setattr(A, 'gh', lambda *a: {'data': {'repository': {'pullRequest': r}}})
    assert A.dated('https://github.com/a/b/pull/7', END) is None
    r['lastEditedAt'] = None; assert A.dated('https://github.com/a/b/pull/7', END) == 't\nb'

def test_microsoft_page_revised_later_is_refused(monkeypatch):
    v = dict(Title={'Value': 'T'}, Threats=[], Notes=[], RevisionHistory=[{'Date': '2026-10-13T07:00:00'}, {'Date': '2026-10-20T07:00:00'}])
    monkeypatch.setattr(A, 'msrc_month', lambda m: {'CVE-2026-1': v}); u = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1'
    assert A.dated(u, END) is None; v['RevisionHistory'].pop(); assert A.dated(u, END) == 'T'

def test_file_is_read_at_the_version_of_the_day(monkeypatch):
    seen = []
    def gh(p, *a): seen.append(p); return [{'sha': 'old'}] if 'commits?' in p else {'content': 'aGVsbG8='}
    monkeypatch.setattr(A, 'gh', gh); assert A.dated('https://github.com/a/b/blob/main/x/y.md', END) == 'hello'
    assert 'until=2026-10-16T00:00:00Z' in seen[0] and 'ref=old' in seen[1]

def test_undated_page_is_refused_for_the_past(): assert A.dated('https://vendor.example/advisory/1', END) is None

@pytest.mark.parametrize('u', ['https://127.0.0.1/', 'https://169.254.169.254/latest/meta-data', 'https://localhost/', 'file:///etc/passwd', 'https://10.0.0.1/', 'https://a:b@example.com/', 'https://example.com:22/'])
def test_private_addresses_are_never_opened(u):
    with pytest.raises(OSError): A.fetch(u)

def test_order_limit_and_failures():
    def read(u):
        if 'bad' in u: raise OSError
        return u * 60
    text, used = A.advisory(['https://x.example/1', 'https://github.com/a/b/commit/abcdef1', 'https://x.example/bad', 'https://github.com/a/b/security/advisories/GHSA-a-b-c'], read)
    assert used == ['https://github.com/a/b/security/advisories/GHSA-a-b-c', 'https://github.com/a/b/commit/abcdef1'] and len(text) < 2 * A.PAGE + 200

def test_html_keeps_text_only():
    p = A.Text(); p.feed('<p>Keep</p><script>drop()</script><nav>menu</nav><p>this</p>'); assert ''.join(p.out) == 'Keepthis'

def test_long_page_starts_at_this_flaw():
    page = 'cookies ' * 1000 + 'CVE-2026-5 heap overflow'; assert 'CVE-2026-5 heap' in A.near(page, 'CVE-2026-5')[:A.PAGE]
    assert A.near('short CVE-2026-5', 'CVE-2026-5') == 'short CVE-2026-5' and A.near(page, 'CVE-2026-9') == page
