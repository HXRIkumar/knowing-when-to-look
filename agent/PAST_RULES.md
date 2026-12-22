# Rules for the past test: predict with the outcome hidden, then look

Written on 22 December 2026, before any prediction in this test was made.

**Idea.** We go back to the day each vulnerability was published, show the agent only what was known then, lock its answers publicly, and only then compare them with what happened. No waiting is needed, because it has already happened.

**Two things could spoil this, and how each is prevented.**

1. **The model remembers the attack.** The main model here is Qwen2.5-14B-Instruct (official 4-bit GGUF version, `q4_k_m`). Its files were last changed on 20 September 2024. It can't know anything about 2025 or 2026. This is stronger than a stated knowledge cutoff.
2. **We see the answer and adjust.** The cases go to the model without outcomes. The answers are pushed to GitHub, with their fingerprint, before the scoring code reads any outcome. Nothing is rerun with another prompt.

## Part A: two years, a model that can't know

- **Period.** 1 January 2025 to 12 December 2026. Ranking scores come from models trained only on older cases, as in the earlier tests.
- **Studied group.** The ranking model's top 15% of each week, as always.
- **Cases.** Every later attack in the studied group, by CISA's list or by the wider list of [WIDER_RULES.md](WIDER_RULES.md), and 600 others drawn at random (seed 0). The file sent to the model has no outcome and is in random order.
- **Three answers for each case,** with the prompt and answer forms of `graph.py`, unchanged, at temperature 0. The forms are shown to the model as text. The risk is the first field of each form, so only the risk is generated:
  1. the first-day record (`first`),
  2. the record again, in the second answer form (`again`),
  3. the record with the four evidence tools as of that day (`evidence`).
- **Outcome.** Attacked 2 to 90 days after publication. The main outcome is CISA's list. The wider list is reported beside it. Cases after 19 September 2026 have had less than 90 days.

**Three questions, each with its own success rule: the whole 95% interval is above zero** (4,000 resamples of companies, seed 0). All use the AUC of the final order, which adds the ranking model's position and the LLM's.

| | Question | Comparison |
|---|---|---|
| **A1** | Does reading the record help? | order with `first`, minus the ranking model alone |
| **A2** | Does looking help when the agent chooses to look (first risk 20 or more)? | average of `first` and `evidence`, minus average of `first` and `again`, both only where it looks |
| **A3** | Does looking help near the edge of the budget? | `evidence` instead of `again` for the cases closest to the edge of the top third, as many as A2 reads, minus `again` for all |

A2 is the main question of the [forward test](FORWARD_RULES.md), with evidence tools instead of vendor pages. A3 tests the idea from the [sufficiency analysis](SUFFICIENCY_RESULTS.md) on new answers.

**Also reported:** CVSS and the first EPSS forecast on the same cases; always looking minus never looking; attacks in the top third; whether each look rule finds the decisions that looking changes, against random reading; results for each half-year; results without records that already speak of attacks; and results without the period of test 1.

## Part B: the tested agent on a period it was not fully tested on

- **Period.** 19 September to 12 December 2026, after the knowledge cutoff of gpt-6-luna (18 May 2026).
- **Cases.** Every later attack in the studied group, by either list, and 1,000 others drawn at random (seed 0).
- **Question B1.** Does reading the record beat the ranking model alone? Same comparison and success rule as A1.
- **Cost.** At most 5 cents. The project stays under its $0.95 cap.

## What was known when these rules were written

- **Results of the earlier tests**, and the number of attacks in each period. In particular, reading the record helped gpt-6-luna in test 1, and looking was not shown to help.
- **Part A:** no answer of Qwen2.5 to any of these cases existed. The ranking model's results on this period were known.
- **Part B is only partly new.** For 38 attacked and 276 other cases of this period, the first answer was recorded in the vendor page test. There, on 290 cases, the order with the record had an AUC of 0.818 and the ranking model alone 0.805.
- **Overlap:** part A contains the periods of tests 1 and 2, with a different model.

## Limits accepted in advance

- Qwen2.5 is smaller and older than gpt-6-luna. If it fails A1, that may be the model and not the idea.
- All attacks but only a sample of the others are used, so the results are orders (AUC), not real-world rates.
- CISA's and other lists miss attacks.

## Changes

- 22 December 2026, same day, before any prediction: 600 others instead of 1,500, to keep the run short.
- 22 December 2026, same day: the rented GPU was refused, so we switched to the 7-billion-parameter version on a laptop. That used too much memory and was stopped after a handful of the 869 cases. Four of them were printed in a speed check. Nothing was scored. We then returned to the planned 14-billion version, in its official GGUF format, running on GitHub's public machines. The 7-billion answers were deleted and are not used.
