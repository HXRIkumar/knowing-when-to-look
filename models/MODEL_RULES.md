# Rules for the model comparison

Written on 20 December 2026, before any of these models were scored.

- Same data, same first-day records, same answer key and same 5% weekly budget as the pilot.
- Every quarter is predicted by a model trained only on older, mature examples (91 days).
- **Choosing period:** January to December 2025. The best candidate is chosen here only, by recall at 5%.
- **Confirming period:** January to 18 September 2026. Every candidate is reported, but the choice is not changed after seeing it.
- Honest limit: the pilot already showed us how the logistic regression and CVSS did in 2026, so this period is not fully untouched. The live ledger from 19 December 2026 is the only fully unseen test.
- Settings are fixed in `compare.py` and not tuned on the results.
- A new model counts as better only if the interval of its difference from logistic regression is above zero in the confirming period.

Candidates
1. `lr`: pilot model, TF-IDF words + categories + numbers, logistic regression
2. `trees`: gradient-boosted trees (scikit-learn HistGradientBoosting, the same idea as LightGBM) on structured fields, attack history and compressed text
3. `emb`: sentence embeddings (bge-small, released 2023) + logistic regression
4. `lr+`: logistic regression with extra history features (product, reporter, weakness type, recent vendor attacks)
5. `mix`: average rank of 2, 3 and 4
6. `mix+epss`: average rank of `mix` and first-day EPSS
7. `secbert`: SecureBERT (a language model released in 2022 and trained on cybersecurity text), fine-tuned each quarter on all past attacked CVEs and 40 random others per attacked one, 3 passes, one fixed seed
8. `mix2`: average rank of 2, 3, 4 and 7

Items 7 and 8 were added on 20 December 2026, still before any score was seen. The embeddings and item 7 run on a Colab T4.

## Choice, made on 2025 data only

Recorded on 20 December 2026, before the 2026 results of the new models were seen. **`lr`, the pilot's logistic regression, is kept.** It found 59.8% of the 97 later attacks in 2025. The next best was `mix` with 55.2%, and the fine-tuned `secbert` found 27.3%.
