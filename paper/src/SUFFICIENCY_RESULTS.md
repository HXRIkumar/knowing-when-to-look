# Does the agent know when its information is enough?

**Not shown.** The agent's look rule was not measurably better than picking cases at random. Computed on 22 December 2026 under [SUFFICIENCY_RULES.md](SUFFICIENCY_RULES.md), from answers already recorded. No new AI calls.

**This analysis was done after the tests.** It explains them. It proves nothing new, and only the [forward test](FORWARD_RULES.md) can.

| | Test 1: evidence tools | Test 2: vendor pages |
|---|---:|---:|
| Cases, attacked later | {{s.test1.cases|i}}, {{s.test1.attacked}} | {{s.test2.cases}}, {{s.test2.attacked}} |
| Looking changed the decision | {{s.test1.changed}} | {{s.test2.changed}} |

## a) Does the look rule pick the cases where looking changed the decision?

| | Test 1 | Test 2 |
|---|---:|---:|
| Cases read by the rule (first risk 20 or more) | {{s.test1.a.read|i}} | {{s.test2.a.read}} |
| AUC of the first risk | {{s.test1.a.auc[0]|a}} ({{s.test1.a.auc|cia}}) | {{s.test2.a.auc[0]|a}} ({{s.test2.a.auc|cia}}) |
| Precision | {{s.test1.a.precision[0]|p100}} ({{s.test1.a.precision|ci100}}) | {{s.test2.a.precision[0]|p100}} ({{s.test2.a.precision|ci100}}) |
| Precision of random reading | {{s.test1.a.random_precision[0]|p100}} ({{s.test1.a.random_precision|ci100}}) | {{s.test2.a.random_precision[0]|p100}} ({{s.test2.a.random_precision|ci100}}) |
| Precision above random, points | {{100*s.test1.a.precision_gain[0]|pt}} ({{s.test1.a.precision_gain|ci1}}) | {{100*s.test2.a.precision_gain[0]|pt}} ({{s.test2.a.precision_gain|ci1}}) |
| Recall | {{s.test1.a.recall[0]|p100}} ({{s.test1.a.recall|ci100}}) | {{s.test2.a.recall[0]|p100}} ({{s.test2.a.recall|ci100}}) |
| Recall of random reading | {{s.test1.a.random_recall[0]|p100}} ({{s.test1.a.random_recall|ci100}}) | {{s.test2.a.random_recall[0]|p100}} ({{s.test2.a.random_recall|ci100}}) |

The rule fails the standard we set in both tests: both AUC intervals include 0.5 and both precision differences include zero. The AUC in test 1 is borderline. Resampling the companies in another order moves its lower limit from 0.499 to 0.502. The precision difference includes zero either way.

## b) Were the changes in the right direction?

| | Test 1 | Test 2 |
|---|---:|---:|
| Attacked cases moved into the top third | {{s.test1.b.attacked_in}} | {{s.test2.b.attacked_in}} |
| Attacked cases moved out | {{s.test1.b.attacked_out}} | {{s.test2.b.attacked_out}} |
| Other cases moved in, out | {{s.test1.b.others_in}}, {{s.test1.b.others_out}} | {{s.test2.b.others_in}}, {{s.test2.b.others_out}} |
| Attack rate of those moved in minus those moved out, points | {{s.test1.b.rate_gain[0]|pt}} ({{s.test1.b.rate_gain|cipt}}) | {{s.test2.b.rate_gain[0]|g}} (no attacked case moved) |

In test 1 the extra evidence only did harm: it pushed {{s.test1.b.attacked_out}} attacked cases out and brought none in.

## c) What did each page read bring?

| | Cases read | Attacks caught, never looking → policy | Attacks per 100 cases read | Change in AUC |
|---|---:|---:|---:|---:|
| Test 1, looking when needed | {{s.test1.c.needed.pages|i}} | {{s.test1.c.needed.caught_never|g}} → {{s.test1.c.needed.caught|g}} | {{s.test1.c.needed.attacks_per_100[0]|d2}} ({{s.test1.c.needed.attacks_per_100[1]|d2}} to {{s.test1.c.needed.attacks_per_100[2]|d2}}) | {{s.test1.c.needed.auc_gain[0]|da}} ({{s.test1.c.needed.auc_gain|cida}}) |
| Test 1, always | {{s.test1.c.always.pages|i}} | {{s.test1.c.always.caught_never|g}} → {{s.test1.c.always.caught|g}} | {{s.test1.c.always.attacks_per_100[0]|d2}} ({{s.test1.c.always.attacks_per_100[1]|d2}} to {{s.test1.c.always.attacks_per_100[2]|d2}}) | {{s.test1.c.always.auc_gain[0]|da}} ({{s.test1.c.always.auc_gain|cida}}) |
| Test 2, looking when needed | {{s.test2.c.needed.pages}} | {{s.test2.c.needed.caught_never|g}} → {{s.test2.c.needed.caught|g}} | {{s.test2.c.needed.attacks_per_100[0]|g}} | {{s.test2.c.needed.auc_gain[0]|da}} ({{s.test2.c.needed.auc_gain|cida}}) |
| Test 2, always | {{s.test2.c.always.pages}} | {{s.test2.c.always.caught_never|g}} → {{s.test2.c.always.caught|g}} | {{s.test2.c.always.attacks_per_100[0]|g}} | {{s.test2.c.always.auc_gain[0]|da}} ({{s.test2.c.always.auc_gain|cida}}) |

AUC here is inside the studied group. Per 100 cases read, no change in AUC is larger than {{s.test2.c.always.auc_per_100[0]|a}} (test 2, always: {{s.test2.c.always.auc_per_100|cida}}). Test 2 is a sample rich in attacks, so its rates per case are not real-world rates.

The one extra attack in test 1 may not come from the evidence. The rule also averages two answers, and asking twice can help on its own. The forward test separates the two.

## d) Do the risk numbers match real attack rates?

{{bands}}

- **As a probability, no.** The average risk was {{s.test1.d.average_risk|p}} and the real rate {{s.test1.d.rate|d2}}%. The average gap (ECE) is {{s.test1.d.ece[0]|p}} ({{s.test1.d.ece|ci}}). The Brier score is {{s.test1.d.brier[0]|a}} ({{s.test1.d.brier|cia}}), against {{s.test1.d.brier_average[0]|a}} ({{s.test1.d.brier_average|cia}}) for always answering the average. We expected this, because the LLM was asked to use the whole range.
- **As an order, yes.** The rate rises from {{s.test1.d.bands[0].rate[0]|g}} in the lowest band to {{s.test1.d.bands[6].rate[0]|p}} in the highest. AUC {{s.test1.d.auc[0]|a}} ({{s.test1.d.auc|cia}}).
- Intervals for bands without attacks use the exact binomial limit.

## Checks

- **Much of the change is noise.** In test 2, reading the page changed {{s.test2.changed}} of {{s.test2.cases}} decisions ({{s.test2.noise.with_page[0]|p}}, {{s.test2.noise.with_page|ci}}). Asking about the same record twice, in two answer forms, changed {{s.test2.noise.changed}} ({{s.test2.noise.share[0]|p}}, {{s.test2.noise.share|ci}}) with no new information.
- **The LLM's own opinion is almost useless.** It said its information was not enough in {{100*s.test1.llm_opinion.read/s.test1.cases|p}} and {{100*s.test2.llm_opinion.read/s.test2.cases|p}} of cases. AUC {{s.test1.llm_opinion.auc[0]|a}} ({{s.test1.llm_opinion.auc|cia}}) and {{s.test2.llm_opinion.auc[0]|a}} ({{s.test2.llm_opinion.auc|cia}}).
- **One case at a time.** If only the case itself is looked at, the look rule beats random reading in test 1 (precision {{s.test1.one_at_a_time.precision[0]|p100}} against {{s.test1.one_at_a_time.random_precision[0]|p100}}, difference {{s.test1.one_at_a_time.precision_gain|ci1}} points) but not in test 2 ({{s.test2.one_at_a_time.precision_gain|ci1}}). The failure in test 1 therefore depends partly on how "changed" is defined.
- **Another rule finds far more changes.** Reading the cases closest to the edge of the top third has a precision of {{s.test1.near_edge.precision[0]|p100}} ({{s.test1.near_edge.precision|ci100}}) and {{s.test2.near_edge.precision[0]|p100}} ({{s.test2.near_edge.precision|ci100}}). This is partly built in: cases near the edge change easily, also by noise. It doesn't show that the decisions get better, so it enters the forward test only as a second measure.

## What this means

The advantage of looking when needed over always looking came mostly from **leaving cases alone**. We found no evidence that the agent knew which ones to look at. Never looking also beat always looking in test 1.

## Note on the intervals

The upper limit for test 2 in part (c) differs from the published +0.080 in the third decimal, because the companies are resampled in another order. The estimates are the same. The analysis ran once. We briefly tried the other order to match the published limits, saw that it moved the borderline value above, and went back to the first run.
