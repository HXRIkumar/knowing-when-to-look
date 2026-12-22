"""Ask the 2024 model about the cases of the past test. Runs on GitHub's machines (.github/workflows/past-test.yml), needs only a llama.cpp server.
python past_runner.py <server address> <part> <number of parts> <output>      There is no outcome in any file it reads"""
import gzip, json, pathlib, sys, time, urllib.request
R = pathlib.Path(__file__).parent / 'results'; F = json.loads((R / 'past-forms.json').read_text()); url, part, parts, out = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
P = [json.loads(l) for l in gzip.open(R / 'past-A-prompts.jsonl.gz', 'rt')][part::parts]; NUMBER = 'root ::= ("100" | [1-9] [0-9] | [0-9]) ","'
def risk(form, text, slot):
    """The risk is the first field of the answer, so the model only has to finish the number. The start of the prompt is reused between calls."""
    prompt = f"<|im_start|>system\n{F['rules']}\n\nAnswer only with JSON that follows this schema:\n{json.dumps(F[form])}<|im_end|>\n<|im_start|>user\n{text}<|im_end|>\n<|im_start|>assistant\n" + '{"risk": '
    body = json.dumps(dict(prompt=prompt, n_predict=6, temperature=0, seed=0, grammar=NUMBER, cache_prompt=True, id_slot=slot)).encode()
    return int(json.load(urllib.request.urlopen(urllib.request.Request(url + '/completion', body, {'Content-Type': 'application/json'}), timeout=900))['content'].rstrip(', '))
t = time.time()
with open(out, 'w') as f:
    for n, p in enumerate(P, 1):
        a = dict(cve=p['cve'], first=risk('first', p['record'], 0), again=risk('second', p['record'], 1), evidence=risk('second', p['evidence'], 1)); f.write(json.dumps(a) + '\n'); f.flush(); print(n, 'of', len(P), a, f'{(time.time() - t) / n:.0f} s each', flush=True)
