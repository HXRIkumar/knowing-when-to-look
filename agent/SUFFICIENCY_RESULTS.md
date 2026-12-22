# Does the agent know when its information is enough?

**Not shown.** The agent's look rule was not measurably better than picking cases at random. Computed on 22 December 2026 under [SUFFICIENCY_RULES.md](SUFFICIENCY_RULES.md), from answers already recorded. No new AI calls.

**This analysis was done after the tests.** It explains them. It proves nothing new, and only the [forward test](FORWARD_RULES.md) can.

| | Test 1: evidence tools | Test 2: vendor pages |
|---|---:|---:|
| Cases, attacked later | 6,506, 45 | 290, 14 |
| Looking changed the decision | 838 | 38 |

## a) Does the look rule pick the cases where looking changed the decision?

| | Test 1 | Test 2 |
|---|---:|---:|
| Cases read by the rule (first risk 20 or more) | 1,515 | 37 |
| AUC of the first risk | 0.553 (0.499 to 0.631) | 0.594 (0.497 to 0.670) |
| Precision | 14.2% (10.7 to 18.4) | 16.2% (0.0 to 28.9) |
| Precision of random reading | 12.9% (11.5 to 14.7) | 13.1% (7.3 to 17.7) |
| Precision above random, points | +1.3 (−2.2 to +5.6) | +3.1 (−12.1 to +13.3) |
| Recall | 25.7% (17.1 to 34.9) | 15.8% (0.0 to 25.8) |
| Recall of random reading | 23.3% (15.1 to 27.9) | 12.8% (8.1 to 16.5) |

The rule fails the standard we set in both tests: both AUC intervals include 0.5 and both precision differences include zero. The AUC in test 1 is borderline. Resampling the companies in another order moves its lower limit from 0.499 to 0.502. The precision difference includes zero either way.

## b) Were the changes in the right direction?

| | Test 1 | Test 2 |
|---|---:|---:|
| Attacked cases moved into the top third | 0 | 0 |
| Attacked cases moved out | 5 | 0 |
| Other cases moved in, out | 419, 414 | 19, 19 |
| Attack rate of those moved in minus those moved out, points | −1.2 (−3.0 to −0.3) | 0 (no attacked case moved) |

In test 1 the extra evidence only did harm: it pushed 5 attacked cases out and brought none in.

## c) What did each page read bring?

| | Cases read | Attacks caught, never looking → policy | Attacks per 100 cases read | Change in AUC |
|---|---:|---:|---:|---:|
| Test 1, looking when needed | 1,515 | 37 → 38 | 0.07 (0.00 to 0.35) | −0.002 (−0.006 to +0.003) |
| Test 1, always | 6,506 | 37 → 32 | −0.08 (−0.20 to −0.02) | −0.032 (−0.066 to −0.001) |
| Test 2, looking when needed | 37 | 11 → 11 | 0 | +0.001 (−0.001 to +0.003) |
| Test 2, always | 290 | 11 → 11 | 0 | +0.028 (−0.007 to +0.083) |

AUC here is inside the studied group. Per 100 cases read, no change in AUC is larger than 0.010 (test 2, always: −0.002 to +0.029). Test 2 is a sample rich in attacks, so its rates per case are not real-world rates.

The one extra attack in test 1 may not come from the evidence. The rule also averages two answers, and asking twice can help on its own. The forward test separates the two.

## d) Do the risk numbers match real attack rates?

| First risk | Cases | Attacked later | Attack rate | 95% interval |
|---|---:|---:|---:|---:|
| 0–4 | 711 | 0 | 0.00% | 0 to 0.5 |
| 5–9 | 987 | 2 | 0.20% | 0.00 to 0.52 |
| 10–19 | 3,293 | 6 | 0.18% | 0.05 to 0.46 |
| 20–39 | 256 | 2 | 0.78% | 0.00 to 4.94 |
| 40–59 | 1 | 0 | 0.00% | 0 to 97.5 |
| 60–79 | 769 | 13 | 1.69% | 0.77 to 3.92 |
| 80–100 | 489 | 22 | 4.50% | 1.73 to 16.53 |

- **As a probability, no.** The average risk was 27.1% and the real rate 0.69%. The average gap (ECE) is 26.4% (19.9 to 30.0). The Brier score is 0.145 (0.096 to 0.171), against 0.007 (0.004 to 0.013) for always answering the average. We expected this, because the LLM was asked to use the whole range.
- **As an order, yes.** The rate rises from 0 in the lowest band to 4.5% in the highest. AUC 0.842 (0.786 to 0.910).
- Intervals for bands without attacks use the exact binomial limit.

## Checks

- **Much of the change is noise.** In test 2, reading the page changed 38 of 290 decisions (13.1%, 7.3 to 17.7). Asking about the same record twice, in two answer forms, changed 28 (9.7%, 5.2 to 13.0) with no new information.
- **The LLM's own opinion is almost useless.** It said its information was not enough in 95.3% and 94.5% of cases. AUC 0.511 (0.504 to 0.517) and 0.532 (0.516 to 0.554).
- **One case at a time.** If only the case itself is looked at, the look rule beats random reading in test 1 (precision 24.7% against 12.6%, difference +7.5 to +16.6 points) but not in test 2 (−10.5 to +13.9). The failure in test 1 therefore depends partly on how "changed" is defined.
- **Another rule finds far more changes.** Reading the cases closest to the edge of the top third has a precision of 36.8% (34.2 to 41.5) and 43.2% (25.0 to 58.3). This is partly built in: cases near the edge change easily, also by noise. It doesn't show that the decisions get better, so it enters the forward test only as a second measure.

## What this means

The advantage of looking when needed over always looking came mostly from **leaving cases alone**. We found no evidence that the agent knew which ones to look at. Never looking also beat always looking in test 1.

## Note on the intervals

The upper limit for test 2 in part (c) differs from the published +0.080 in the third decimal, because the companies are resampled in another order. The estimates are the same. The analysis ran once. We briefly tried the other order to match the published limits, saw that it moved the borderline value above, and went back to the first run.
