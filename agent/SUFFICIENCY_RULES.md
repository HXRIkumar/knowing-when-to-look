# Rules for the sufficiency analysis

Written on 22 December 2026, before any number in this analysis was computed.

**This is an analysis done after the tests, not a new test.** Both tests were finished and their overall results were known. It can explain them and suggest a better rule. It can't prove one. Only the forward test can do that.

**Question.** Does the agent know when its first-day information is enough?

**Data.** Only answers already recorded. No new AI calls.

- **Test 1, the agent test:** all 6,506 studied cases of 19 May to 18 September 2026, 45 attacked later. "Looking" means the four evidence tools: company history, similar cases, same-day batch and first EPSS forecast.
- **Test 2, the vendor page test:** 290 cases of 19 September to 12 December 2026, 14 attacked later. "Looking" means reading the vendor's page. Attacked cases were all taken and others were sampled, so its rates are not real-world rates.

Every case has an answer both with and without looking, so the effect of looking is known even where the agent would not have looked.

## Definitions

- **Final order.** The ranking model's position plus the LLM's position, as tested. Inside each week's studied group in test 1, and across all 290 cases in test 2.
- **Top third.** The part of the studied group that fits the 5% budget. Equal scores are ordered by the ranking model, then by CVE number.
- **Looking changed the decision.** The case is in the top third of the final order when every case is looked at, and not in it when none is, or the reverse. Test 1 compares `risk_evidence` with `risk_record`. Test 2 compares `with_page` with `without`, which use the same answer form.
- **Look rule.** First risk of 20 or more, as fixed before both tests.
- **Random reading.** The same number of cases picked at random. Its precision is the share of all cases that changed. Its recall is the share of cases read.

## What is reported

**a) Does the look rule pick the cases where looking changed the decision?** AUC of the first risk, then precision and recall of the rule and their difference from random reading.
The rule *works* in a test if the AUC interval is wholly above 0.5 and the precision difference is wholly above zero. We say the agent knows when to look only if this holds in both tests.

**b) Were the changes in the right direction?** Attacked cases moved in and moved out. Attack rate of the cases moved in minus the rate of those moved out.

**c) Gain per page read.** For looking when needed and for always looking, against never looking: later attacks caught in the 5% budget and AUC, in total and per 100 cases read. The policies and the handling of equal scores are the ones in `analyse.py` and `advisory_test.py`, so the totals match the published ones.

**d) Do the risk numbers match real attack rates?** Test 1 only, because test 2 is a sample. Attack rate in the bands 0–4, 5–9, 10–19, 20–39, 40–59, 60–79 and 80–100, with a chart, the average gap between risk and rate (ECE) and the Brier score against always answering the average rate. The LLM was asked to use the whole range of 0 to 100, not to give a probability, so a large gap is expected. The more useful question is whether the rate rises with the risk.

**Intervals.** 95%, from 4,000 resamples of companies (seed 0), with each case's order kept fixed. Bands with no attack also get the exact binomial upper limit, because resampling can't show uncertainty there.

## Checks

- **Noise.** Test 2 asked about the record twice, in two answer forms (`first` and `without`). How often the decision changes between them shows how much change comes with no new information at all.
- **One case at a time.** The same as (a), but only the case itself is looked at and all others stay as they were.
- **The LLM's own opinion.** The LLM also answered whether its information was `enough`. The same measures as in (a) for looking when it said no.
- **Another rule.** Look at the cases closest to the edge of the top third, as many as the look rule reads. If this does better, it may enter the forward test as a second measure, never as the main one.

## Known limits before starting

- In test 1 the two answers use slightly different forms, so some changes come from the form.
- 45 and 14 attacks are few. Part (b) will probably be uncertain.
- The totals in (c) were already known.
