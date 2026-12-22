# Rules for the forward test

Written on 22 December 2026, before we had looked at the outcome of any case in it. Our copy of CISA's list was from 20 December, when no case could count yet. The test is run once, after 1 March 2027.

**Question.** On vulnerabilities published after everything here was built, does reading the vendor's page help the agent when it reads only where it decides to?

## Cases

- **Window.** Published from 19 December 2026 to 31 January 2027 (UTC days), with vendor pages saved by the end of the next day. A day without saved pages is left out completely and named in the report. 20 December is already missing, because the daily job did not exist yet.
- **Studied group.** The top 15% of each day under the ranking model trained on 19 December 2026, as written in `live/ledger/`. The model is not trained again.
- **Outcome.** Added to CISA's list at least 2 days after publication and no later than 1 March 2027. Cases listed earlier are left out.
- **Sample.** Every later attack in the studied group and 300 others drawn at random (seed 0), whether or not a page could be read.
- **What the LLM reads.** Only the first-day record and page text saved on this computer. Each must match its fingerprint in the ledger, or the test stops. Page fingerprints exist for every day, record fingerprints from 21 December.
- **LLM.** gpt-6-luna with the instructions in `graph.py`, unchanged. If it is no longer offered, or its stated knowledge cutoff (18 May 2026) has moved, the test is not run as planned and we say so.

## Main measure

**AUC of the final order when looking when needed, minus never looking.**

- *Looking when needed:* if the first risk is 20 or more, the LLM answers again with the vendor's page, and the two risks are averaged. Otherwise half of the first risk is kept.
- *Never looking:* the same, but the second answer sees the record only.

Both sides ask twice, so only the page differs. While testing this code on made-up data, we found that asking twice alone improved the order, even with a page that says nothing. The earlier tests did not separate the two.

**Success:** the whole 95% interval is above zero (4,000 resamples of companies, seed 0) and there are at least 10 later attacks. Otherwise we report that help was not shown. **Large enough to matter:** also at least +0.02, or at least one more attack in the top third.

## Second question, with its own success rule

**Does reading the record beat the ranking model alone, when attacks reported by others count too?** AUC of the final order without looking (one answer), minus the ranking model alone.

- **Outcome.** Reported by at least one of CISA, ENISA, Shadowserver and CIRCL at least 2 days after publication and no later than 1 March 2027. The list is defined in [WIDER_RULES.md](WIDER_RULES.md).
- **Cases.** The 300 others drawn for the main measure, and every attack on the wider list. Attacks that only the wider list has are added for this question. The main measure never uses them.
- **Success:** the whole interval is above zero and there are at least 10 attacks.
- **What to expect.** About 26 attacks, and a smallest detectable effect of 0.148. In test 1 the same comparison gave +0.140 on the same kind of sample (0.079 to 0.216). If the effect is that large again, the chance of success is about three in four.

It is reported next to the main measure, whatever either one shows, and can't replace it.

## Second measures

They can't turn a failed main measure into a success.

- Looking when needed against always looking, the ranking model alone, CVSS, and never looking with one answer.
- Always against never looking.
- **Another look rule:** reading the cases closest to the edge of the top third, as many as the main rule reads. It comes from the [sufficiency analysis](SUFFICIENCY_RESULTS.md) and has never been tested on new cases.
- Attacks in the top third for every method, and whether the look rule finds the decisions that change.
- The main measure without pages that already speak of attacks.

## What we expect, said in advance

- **Attacks:** about 20 to 27 in the studied group. The low figure uses the attack rate of 19 September to 12 December and a holiday drop in publications. The high one uses the rate of 19 May to 18 September. With the low figure, 13 to 28 is the likely range.
- **Smallest effects we could detect** with 20 attacks (80% chance, from the spread in the vendor page test):

| Comparison | Smallest effect | Seen in the vendor page test |
|---|---:|---:|
| Looking when needed minus never (main) | 0.001 | 0.000 |
| Reading near the edge minus never | 0.009 | +0.004 |
| Always minus never | 0.058 | +0.028 |
| Looking when needed minus the model alone | 0.112 | +0.014 |

- **The main measure will probably show nothing.** The look rule reads cases that are mostly in the top third already, where a new risk rarely changes the order. In the vendor page test the effect was exactly zero, so the 0.001 rests on almost no variation and should not be trusted.
- **Always minus never** is only detectable if the true effect is about twice what we saw.

## Running it

- `forward_test.py` was written and tested on made-up data before this file. It finds a real effect, rarely claims one that isn't there, and stops if a saved page was changed.
- It refuses to start before 2 March 2027 (UTC) and refuses to run twice.
- **Cost:** about 6 cents. $0.07 of the project's $0.95 cap is kept for it. If it would pass the cap, nothing is sent.
- Any change to this file after 22 December 2026 is listed below with its date and reason.

## Changes

- 22 December 2026, later the same day: the [past test](PAST_RESULTS.md) has answered these questions in part. The gain from reading was smaller there than in test 1, so the chance of success given above is probably too high. No rule changed.
- 22 December 2026, same day: **added the second question.** The main measure will probably show nothing, and a [check with a wider list of attacks](WIDER_RESULTS.md) supported the agent's reading of the record. We had not looked at any outcome of the forward cases. The main measure is unchanged.
- 22 December 2026, same day: two sentences made more exact (what we knew when writing, and where the look rule reads). No rule changed.
