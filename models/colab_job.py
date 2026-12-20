"""Runs on a Colab GPU. Input: /content/texts.parquet (public CVE text). Output: emb.npy, emb_ids.parquet, secbert.parquet"""
import pandas as pd, numpy as np, torch, time
from transformers import AutoTokenizer, AutoModel, AutoModelForSequenceClassification, get_linear_schedule_with_warmup
D = 'cuda'; t0 = time.time(); d = pd.read_parquet('/content/texts.parquet')
def batches(n, b, lens): o = np.argsort(-lens, kind='stable'); return [o[i:i + b] for i in range(0, n, b)]
tk = AutoTokenizer.from_pretrained('BAAI/bge-small-en-v1.5'); m = AutoModel.from_pretrained('BAAI/bge-small-en-v1.5', dtype=torch.float16).to(D).eval()
E = np.zeros((len(d), 384), 'float32'); L = d.emb_text.str.len().values
with torch.inference_mode():
    for i in batches(len(d), 512, L):
        x = tk(d.emb_text.iloc[i].tolist(), padding=True, truncation=True, max_length=192, return_tensors='pt').to(D)
        E[i] = torch.nn.functional.normalize(m(**x).last_hidden_state[:, 0].float(), dim=1).cpu().numpy()
np.save('/content/emb.npy', E); d[['cve']].to_parquet('/content/emb_ids.parquet'); print('EMB DONE', time.time() - t0, flush=True); del m
N = 'ehsanaghaei/SecureBERT'; tk = AutoTokenizer.from_pretrained(N); L = d.ft_text.str.len().values; out = []
for q in pd.period_range('2025Q1', '2026Q3', freq='Q'):
    rng = np.random.default_rng(0); torch.manual_seed(0); old = (d.day0 < q.start_time - pd.Timedelta(days=91)).values
    pos, neg = np.flatnonzero(old & (d.y == 1).values), np.flatnonzero(old & (d.y == 0).values); tr = np.r_[pos, rng.choice(neg, 40 * len(pos), replace=False)]
    te = np.flatnonzero((d.day0.dt.to_period('Q') == q).values); y = d.y.values
    m = AutoModelForSequenceClassification.from_pretrained(N, num_labels=1).to(D); opt = torch.optim.AdamW(m.parameters(), 2e-5, weight_decay=.01)
    steps = 3 * (len(tr) // 32); sch = get_linear_schedule_with_warmup(opt, steps // 10, steps); sc = torch.amp.GradScaler(); lossf = torch.nn.BCEWithLogitsLoss(pos_weight=torch.tensor(10., device=D)); m.train()
    for ep in range(3):
        p = rng.permutation(tr)
        for s in range(0, len(p) - 31, 32):
            i = p[s:s + 32]; x = tk(d.ft_text.iloc[i].tolist(), padding=True, truncation=True, max_length=256, return_tensors='pt').to(D)
            with torch.autocast('cuda', torch.float16): loss = lossf(m(**x).logits[:, 0].float(), torch.tensor(y[i], dtype=torch.float32, device=D))
            opt.zero_grad(); sc.scale(loss).backward(); sc.unscale_(opt); torch.nn.utils.clip_grad_norm_(m.parameters(), 1.); sc.step(opt); sc.update(); sch.step()
    m.eval(); r = np.zeros(len(te), 'float32')
    with torch.inference_mode(), torch.autocast('cuda', torch.float16):
        for b in batches(len(te), 256, L[te]):
            x = tk(d.ft_text.iloc[te[b]].tolist(), padding=True, truncation=True, max_length=256, return_tensors='pt').to(D); r[b] = m(**x).logits[:, 0].float().cpu().numpy()
    out.append(pd.DataFrame(dict(cve=d.cve.values[te], secbert=r))); pd.concat(out).to_parquet('/content/secbert.parquet'); print(q, len(pos), len(te), 'loss', round(loss.item(), 3), round(time.time() - t0), flush=True); del m
print('ALL DONE', flush=True)
