"""Checks that do not depend on the model behaving well. `clean` and `data_block` are reused from Switchboard."""
import json, re, unicodedata
from html import escape

def clean(text):
    """Drop characters a person cannot see: zero-width, bidirectional controls, Unicode tag characters."""
    return ''.join(c for c in unicodedata.normalize('NFC', text) if c in '\n\t' or unicodedata.category(c) not in {'Cf', 'Cc', 'Co', 'Cn'})

def data_block(source, content):
    """Text from outside, marked as data. Escaping means the content cannot close the block."""
    text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False, separators=(',', ':'))
    return f'<data source="{source}">\n{escape(clean(text), quote=False)}\n</data>'

plain = lambda t: re.sub(r'[^a-z0-9]+', ' ', unicodedata.normalize('NFKD', t).encode('ascii', 'ignore').decode().lower()).strip()

def is_quoted(quote, *sources):
    """Is the quote really in one of the sources? An invented quote is dropped, never shown."""
    q = plain(quote); return len(q) >= 8 and any(q in plain(s) for s in sources)
