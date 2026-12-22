"""Ask the 2024 model. Reads prompts.jsonl and forms.json, writes raw.jsonl. There is no outcome in any of these files.
python past_local.py <model folder> <folder with prompts.jsonl> [number of cases]      needs `mlx-lm` and an Apple computer. A stopped run continues"""
import json, pathlib, sys, time
import mlx.core as mx
from mlx_lm import load
from mlx_lm.models.cache import make_prompt_cache, trim_prompt_cache
model, tok = load(sys.argv[1]); D = pathlib.Path(sys.argv[2]); P = [json.loads(l) for l in open(D / 'prompts.jsonl')]; F = json.load(open(D / 'forms.json')); P = P[:int(sys.argv[3]) if len(sys.argv) > 3 else None]
ids = lambda s: tok.encode(s, add_special_tokens=False); DIGIT = [ids(str(i))[0] for i in range(10)]; END = ids(',')[0]; ALLOWED = mx.array(DIGIT + [END]); TAIL = ids('<|im_end|>\n<|im_start|>assistant\n{"risk": ')

def system(form): return ids('<|im_start|>system\n' + F['rules'] + '\n\nAnswer only with JSON that follows this schema:\n' + json.dumps(F[form]) + '<|im_end|>\n<|im_start|>user\n')
def feed(cache, tokens): out = model(mx.array(tokens)[None], cache=cache)[0, -1]; mx.eval(out); return out
def risk(cache):
    """Greedy decoding of a whole number from 0 to 100."""
    used, text, out = len(TAIL), '', feed(cache, TAIL)
    while True:
        a = int(mx.argmax(out[ALLOWED if text else ALLOWED[:10]]).item())
        if a == 10 or len(text) == 3 or int(text + str(a)) > 100: break
        text += str(a)
        if text in ('0', '100'): break
        out = feed(cache, [DIGIT[a]]); used += 1
    trim_prompt_cache(cache, used); return int(text)

caches = {f: make_prompt_cache(model) for f in ('first', 'second')}
for f, c in caches.items(): feed(c, system(f))
raw = D / 'raw.jsonl'; have = {json.loads(l)['cve'] for l in open(raw)} if raw.exists() else set(); t = time.time(); n = 0
with open(raw, 'a') as out:
    for p in P:
        if p['cve'] in have: continue
        assert p['evidence'].startswith(p['record'] + '\n'); r, more = ids(p['record']), ids(p['evidence'][len(p['record']):])
        a = dict(cve=p['cve']); feed(caches['first'], r); a['first'] = risk(caches['first']); trim_prompt_cache(caches['first'], len(r))
        c = caches['second']; feed(c, r); a['again'] = risk(c); feed(c, more); a['evidence'] = risk(c); trim_prompt_cache(c, len(r) + len(more))
        out.write(json.dumps(a) + '\n'); out.flush(); n += 1
        if n % 25 == 0: print(n, 'of', len(P) - len(have), f'{(time.time() - t) / n:.1f} s each', flush=True)
print('ALL DONE', flush=True)
