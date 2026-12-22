# Act or watch: rules for the test on 2026

Written and published on 22 December 2026, before this method's 2026 results were computed.

## Question

A team can handle only a few new vulnerabilities per day. For each one it can act today, or keep watching and act when more evidence is public. **With the same budget, does watching catch more attacks before they are confirmed?**

## The simulation

- **Cases.** Every CVE published from 1 January to 18 September 2026 and not on CISA's list within a day. No sampling.
- **Budget.** Each day adds 5% of that day's new CVEs. Every method gets the same.
- **Choice.** At the end of each day a method spends its budget on any CVE from the last 90 days that it hasn't used it on and that CISA hasn't listed. Methods without watching can choose only that day's new CVEs.
- **Caught.** Only if the budget was spent before the day the attack was confirmed. An attack is a CVE added to CISA's list 2 to 90 days after publication.
- The simulation starts on 1 October 2025, so that it is running normally when the first case arrives, and ends 90 days after the last case.

## The method

"Act or watch" gives every open CVE a new risk each day and spends the budget on the highest. It is a logistic regression on 13 inputs:

- the position of our first-day ranking model's score among the last 28 days, the CVSS score, and earlier attacks on the vendor
- the age of the CVE
- whether exploit code, a scanner template or a Metasploit module is public, and whether that happened in the last 3 days
- whether CISA's analysts have noted "exploit exists" or "attack seen"

It predicts a listing within the next 90 days. It is trained again each quarter, only on situations whose next 90 days were already over.

**Every signal is dated by when it became public,** using the public git history of its source. EPSS is not used.

## Main test

Act or watch minus our first-day ranking model, 5% budget, CISA's list. **It passes if the 95% interval is above zero.** The target is at least 10 points. Intervals resample companies (4,000 times, seed 0).

## Also reported, whatever the result

1. The same model without watching. This separates the value of watching from the value of the extra inputs.
2. Two simple rules (exploit first, then our first-day model; exploit first, then CVSS), EPSS watched daily, EPSS's first score, and CVSS.
3. The wider attack list (CISA, ENISA, Shadowserver, CIRCL), where a case counts as caught only before the first report in any list, and the attacks that only the other lists contain.
4. Budgets from 1% to 10%, and the smallest tested budget with which act or watch catches as many as the first-day model does with 5%.
5. How the result changes with 0 to 60 days of watching.
6. Evidence that arrives 1, 2 or 3 days late, and each signal removed.
7. An LLM reading the first-day record, for CVEs from 19 May 2026. It uses the answers recorded in our first test, whose outcomes are known to us. Inside the group the LLM studied, the first-day position becomes the average of the model's and the LLM's position over the last 28 days.

## What we already knew

- The design was chosen on CVEs published in 2025: 76.3% caught against 56.7% ([results](results/choose-2025.txt)). Expect less on new data.
- An earlier version reached 84.4% on part of 2025. It counted exploit projects as listed today, and dated some signals by when they were written instead of when they became public. Those inputs were removed.
- We tried 30 days instead of 90, boosted trees, EPSS as an input, two more CISA notes, exploit activity and recent attacks on the vendor. None was clearly better on 2025 data, so the simplest version was kept.
- The 2026 results of the first-day model, EPSS and CVSS are known from our earlier tests. So are results over 2025 and 2026 together for models that decide after a fixed 7 or 30 days. This method and these signals have not been scored on 2026.

## Limits known in advance

- The day CISA lists an attack isn't the day it began. Some CVEs were attacked before the evidence appeared.
- Spending the budget on a CVE means starting to handle it, not that it's fixed.
- The simulation treats all CVEs as relevant. A real company has only some of the products.

`evaluate.py test` refuses to run unless these rules, the code and the data are on GitHub unchanged, and refuses to run twice.
