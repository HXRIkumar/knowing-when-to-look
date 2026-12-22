# Act or Watch: Spending a Fixed Security Budget as Evidence Arrives

*Draft of 22 December 2026.*

## Abstract

Security teams can handle only a small share of the vulnerabilities published each day, so they rank them. A common way is to decide once, on the first day, when little is known. We ask a different question: with the same daily budget, is it better to act today, or to keep watching some vulnerabilities and act when evidence appears?

We replay {{w.test.published|i}} vulnerabilities published from January to September 2026, day by day, using only what was public on each day. Every method may act on 5% of the daily volume. The rules, code and data were published before the single run. **Act or watch caught {{w.test.ours.cisa[0]|p}} of attacks before CISA confirmed them. Our best first-day model caught {{w.test.base.cisa[0]|p}}** (difference {{w.test.gain.base.cisa[0]|pt}} points, 95% interval {{w.test.gain.base.cisa|cipt}}), CVSS {{w.test.cvss.cisa[0]|p}} and daily EPSS {{w.test.epss.cisa[0]|p}}. The gain comes from watching: the same model without it caught {{w.test.nowatch.cisa[0]|p}}. With a budget of only 2%, act or watch caught {{w.test.budget.ours['0.02'][0]|p}}, about as many as the first-day model with 5%.

An analysis after the test shows what limits the rest. When an exploit was public before the attack was confirmed, the method caught {{w.after.test.public.ours}} of {{w.after.test.public.attacked}} attacks. When none was, it caught {{w.after.test.none.ours}} of {{w.after.test.none.attacked}}. The remaining problem is mostly missing public information, not ranking.

## 1. Question

A vulnerability record (CVE) is often nearly empty on the day it is published. Useful evidence comes later: someone publishes exploit code, a scanner learns to find the weakness, or an analyst adds a note. A team that decides only on the first day never sees it.

Simply waiting isn't the answer. In our earlier test, deciding everything on day 7 caught {{wait7.caught|p}} of attacks, against {{pilot.lr[0]|p}} on the first day, because {{wait7.gone|p}} were already confirmed by then. Waiting costs time on every vulnerability, but the evidence arrives for only a few.

This suggests a third option. **Act at once on the clear cases, keep the others under watch, and spend part of the budget the moment evidence appears.** We test whether this catches more attacks for the same work.

**Contributions**

1. A day-by-day evaluation of acting or watching over *all* published CVEs with one fixed budget. Effort spent on CVEs that are never attacked counts against every method.
2. A simple method that beat first-day ranking, CVSS and EPSS in a test fixed in advance.
3. A measurement of what watching is worth, by number of days, by size of budget and by type of evidence.
4. A split of the missed attacks into those with and without public evidence.
5. Open code and data in which every signal is dated by public history.

## 2. Related work

**Scores that change over time.** EPSS publishes a new exploitation forecast every day [1, 2]. Suciu and others predict whether a working exploit will be developed, and show that precision improves as evidence appears after disclosure [3]. SSVC gives a decision for each vulnerability, and one of its outcomes is to keep tracking it [4]. These works describe how risk changes. They don't measure what a team gains by holding budget back for it.

**Ranking with evidence valid at the time.** ThreatLens ranks CVEs each week with evidence valid at the cutoff and learns from later CISA listings [5]. It tests on pools with a sample of the unattacked CVEs, typically 500 for 10 attacked ones. Martinuz and Ceravolo compare CVSS and EPSS at a fixed 5% budget at one point in time [6].

**Limited capacity.** Gordeychik's UPS turns timestamped evidence into urgency phases and runs them through a patch queue. The phases are set by hand and the study uses CVEs that were later attacked [7]. Habibi Norouzlou trains a reinforcement-learning agent for limited weekly capacity, also only on CVEs known to be attacked [8]. We could read only the abstract of that paper. Shaffer and Voicu rank fixes by the hazard they remove per unit of effort, in a synthetic organisation [9].

**What we add.** Studies that contain only attacked CVEs can't show the main cost of watching, which is effort spent on the many that never are. We found no earlier study that compares acting on the first day with watching, over all published CVEs, with the same budget and learned from past data. Our search is not exhaustive.

## 3. Method

### 3.1 The simulation

Each day adds a budget of 5% of that day's new CVEs. At the end of the day a method spends it on any CVE from the last 90 days that it hasn't chosen yet and that CISA hasn't listed. A first-day method can choose only among today's CVEs. Unspent budget is carried over.

An attack is a CVE that CISA added to its list of exploited vulnerabilities 2 to 90 days after publication. It counts as caught only if the budget was spent on it **before the day of that listing**. CVEs listed within a day are left out, because no method could be earlier.

### 3.2 Evidence

| Signal | Source | Date used |
|---|---|---|
| Exploit code | [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) | first listed there |
| Scanner template | [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | merged into the main branch |
| Metasploit module | [metasploit-framework](https://github.com/rapid7/metasploit-framework) | merged into the main branch |
| CISA notes "exploit exists", "attack seen" | [vulnrichment](https://github.com/cisagov/vulnrichment) | first commit with the note |

**Dates matter.** Half of the Metasploit modules were written at least 14 days before they were merged, so using the date of writing would let evidence arrive too early. Our first version did this and also counted exploit projects as listed today. It scored 84% on part of the 2025 data, against 75% with provable dates. We use only the strict version.

### 3.3 Act or watch

Each day, every open CVE gets a new risk and the budget goes to the highest. The risk is a logistic regression on 13 inputs: the position of our first-day ranking model's score among recent CVEs, the CVSS score, earlier attacks on the vendor, the age of the CVE, and the signals above, including whether an exploit signal is less than four days old. It predicts a listing within the next 90 days. It is trained again each quarter, only on situations whose next 90 days were already over.

Nothing tells the method to wait. It waits when other CVEs are more urgent, and returns when the evidence changes. EPSS is not an input.

### 3.4 Choosing and testing

We chose the design on the {{w.choose.published|i}} CVEs of 2025. Boosted trees, a 30-day horizon, EPSS as an input and four other signals were not clearly better, so we kept the simplest version. The rules, code and data were then published, and the code ran once on 2026. The scoring refuses to run if any of them differ from the published version. On made-up attacks it showed no gain, as it should.

Intervals are 95%, from 4,000 resamples of companies.

## 4. Results

### 4.1 The test on 2026

{{w.test.published|i}} CVEs published from 1 January to 18 September 2026. {{w.test.attacked.cisa}} were attacked later.

| Method, 5% budget | Caught in time | 95% interval | Act or watch leads by, points |
|---|---:|---:|---:|
| **Act or watch** | **{{w.test.ours.cisa[0]|p}}** | {{w.test.ours.cisa|ci}} | |
| Simple rule: scanner or Metasploit first, then first-day model | {{w.test.rule.cisa[0]|p}} | {{w.test.rule.cisa|ci}} | {{w.test.gain.rule.cisa[0]|pt}} ({{w.test.gain.rule.cisa|cipt}}) |
| Simple rule: any exploit first, then CVSS | {{w.test.exploit.cisa[0]|p}} | {{w.test.exploit.cisa|ci}} | {{w.test.gain.exploit.cisa[0]|pt}} ({{w.test.gain.exploit.cisa|cipt}}) |
| First-day ranking model (main comparison) | {{w.test.base.cisa[0]|p}} | {{w.test.base.cisa|ci}} | {{w.test.gain.base.cisa[0]|pt}} ({{w.test.gain.base.cisa|cipt}}) |
| Act or watch, without watching | {{w.test.nowatch.cisa[0]|p}} | {{w.test.nowatch.cisa|ci}} | {{w.test.gain.nowatch.cisa[0]|pt}} ({{w.test.gain.nowatch.cisa|cipt}}) |
| CVSS | {{w.test.cvss.cisa[0]|p}} | {{w.test.cvss.cisa|ci}} | {{w.test.gain.cvss.cisa[0]|pt}} ({{w.test.gain.cvss.cisa|cipt}}) |
| EPSS, watched daily | {{w.test.epss.cisa[0]|p}} | {{w.test.epss.cisa|ci}} | {{w.test.gain.epss.cisa[0]|pt}} ({{w.test.gain.epss.cisa|cipt}}) |
| EPSS, first score | {{w.test.epss0.cisa[0]|p}} | {{w.test.epss0.cisa|ci}} | {{w.test.gain.epss0.cisa[0]|pt}} ({{w.test.gain.epss0.cisa|cipt}}) |

- **The main test passed.** The interval is above zero and the gain is larger than our target of 10 points. Act or watch caught {{w.test.gain.base.won}} attacks that the first-day model missed, and missed {{w.test.gain.base.lost}} that it caught.
- **Watching is what helps.** The same model without watching is no better than the first-day model.
- **Caught early.** Half of the caught attacks were chosen at least {{w.test.lead|g}} days before CISA listed them.
- **A simple rule comes close.** At this budget, act or watch is not shown to beat "scanner or Metasploit first". That rule watches too, so it supports the idea rather than our model.

On the 2025 data used for the design, the result was {{w.choose.ours.cisa[0]|p}} against {{w.choose.base.cisa[0]|p}}. The gain was {{w.choose.gain.base.cisa[0]|d1}} points there and {{w.test.gain.base.cisa[0]|d1}} on new data.

### 4.2 The same protection for less work

![Attacks caught by budget](figures/budget.svg)

With 2% of the daily volume, act or watch caught {{w.test.budget.ours['0.02'][0]|p}}. The first-day model needed 5% for {{w.test.base.cisa[0]|p}}. The difference is {{w.after.less[0]|pt}} points ({{w.after.less|cipt}}), so the two are about equal, with 60% less work. At 1% the lead is {{w.test.budget.ours['0.01'][0]|p}} against {{w.test.budget.base['0.01'][0]|p}}. At 10% it shrinks to {{w.test.budget.ours['0.1'][0]|p}} against {{w.test.budget.base['0.1'][0]|p}}.

### 4.3 How long to watch

![Attacks caught by days of watching](figures/days.svg)

Even one day of watching helps. In 2026 the gain kept growing for about a month, and in 2025 for about a week. Watching longer cost nothing, because an old CVE without new evidence rarely wins a place.

### 4.4 Which evidence, and how fresh

No signal is essential. With any one removed, act or watch still caught {{w.test.drop_low|p}} to {{w.test.drop_high|p}}. If all evidence arrives two days late it caught {{w.test.delay['2'][0]|p}}, and with three days {{w.test.delay['3'][0]|p}}.

### 4.5 A wider list of attacks

CISA's list is not complete. We also counted attacks reported by ENISA, the Shadowserver Foundation or CIRCL [10]. Here a case counts as caught only before the first report in any list.

| Method, 5% budget | All {{w.test.attacked.wide}} attacks | The {{w.test.attacked.other}} that only other lists contain |
|---|---:|---:|
| **Act or watch** | **{{w.test.ours.wide[0]|p}}** ({{w.test.ours.wide|ci}}) | {{w.test.ours.other[0]|p}} ({{w.test.ours.other|ci}}) |
| Scanner or Metasploit first, then first-day model | {{w.test.rule.wide[0]|p}} ({{w.test.rule.wide|ci}}) | {{w.test.rule.other[0]|p}} ({{w.test.rule.other|ci}}) |
| Any exploit first, then CVSS | {{w.test.exploit.wide[0]|p}} ({{w.test.exploit.wide|ci}}) | {{w.test.exploit.other[0]|p}} ({{w.test.exploit.other|ci}}) |
| First-day ranking model | {{w.test.base.wide[0]|p}} ({{w.test.base.wide|ci}}) | {{w.test.base.other[0]|p}} ({{w.test.base.other|ci}}) |
| EPSS, watched daily | {{w.test.epss.wide[0]|p}} ({{w.test.epss.wide|ci}}) | {{w.test.epss.other[0]|p}} ({{w.test.epss.other|ci}}) |
| CVSS | {{w.test.cvss.wide[0]|p}} ({{w.test.cvss.wide|ci}}) | {{w.test.cvss.other[0]|p}} ({{w.test.cvss.other|ci}}) |

The gain over the first-day model holds ({{w.test.gain.base.wide[0]|pt}} points, {{w.test.gain.base.wide|cipt}}). On attacks that only other lists contain, act or watch is *not* better than the simple rules or daily EPSS. It learned from CISA's list and inherits its view of what matters.

### 4.6 Does a language model add to it?

For CVEs from 19 May 2026, after the knowledge cutoff of gpt-6-luna, we let its reading of the first-day record adjust the first-day position. This caught {{w.test.llm.both.cisa[0]|p}} of {{w.test.llm.attacked.cisa}} attacks, act or watch alone {{w.test.llm.ours.cisa[0]|p}}, and the first-day model {{w.test.llm.base.cisa[0]|p}}. The step from act or watch is {{w.test.llm.gain.cisa[0]|pt}} points ({{w.test.llm.gain.cisa|cipt}}), so the added value of the language model is not shown.

This fits our [earlier study](PAPER.md): giving an agent more to read on the first day did not help. What helped was looking again on later days.

## 5. Analysis after the test: when is the information sufficient?

We split the attacks by one fact: was any exploit code, scanner template or Metasploit module public before CISA confirmed the attack?

| | 2025, design data | 2026, test |
|---|---:|---:|
| **Exploit public first:** attacks | {{w.after.choose.public.attacked}} | {{w.after.test.public.attacked}} |
| caught by act or watch | **{{w.after.choose.public.ours}}** ({{w.after.choose.public.share[0]|p}}, {{w.after.choose.public.share|ci}}) | **{{w.after.test.public.ours}}** ({{w.after.test.public.share[0]|p}}, {{w.after.test.public.share|ci}}) |
| caught by the first-day model | {{w.after.choose.public.base}} ({{w.after.choose.public.share_base[0]|p}}) | {{w.after.test.public.base}} ({{w.after.test.public.share_base[0]|p}}) |
| **No exploit public first:** attacks | {{w.after.choose.none.attacked}} | {{w.after.test.none.attacked}} |
| caught by act or watch | {{w.after.choose.none.ours}} ({{w.after.choose.none.share[0]|p}}) | {{w.after.test.none.ours}} ({{w.after.test.none.share[0]|p}}) |
| caught by the first-day model | {{w.after.choose.none.base}} ({{w.after.choose.none.share_base[0]|p}}) | {{w.after.test.none.base}} ({{w.after.test.none.share_base[0]|p}}) |

**When public evidence exists, the method uses nearly all of it.** This isn't automatic: {{w.after.test.others|p}} of the CVEs that were never attacked also had a public exploit, which is most of a 5% budget. **When it doesn't exist, watching has little to go on**, and act or watch does slightly worse than the first-day model, because it spends part of its budget elsewhere.

So of the {{w.after.missed}} attacks missed in 2026, {{w.after.missed_none}} had no public exploit beforehand. Better ranking can win little there. Earlier or private evidence, such as attack sightings, could win more.

We also compared the average over budgets from 1% to 5%. Act or watch leads the scanner rule by {{w.after.mean.rule.cisa[0]|d1}} points on CISA's list ({{w.after.mean.rule.cisa|ci}}), but on the wider list this is not shown ({{w.after.mean.rule.wide[0]|pt}}, {{w.after.mean.rule.wide|cipt}}).

## 6. Limits

- **The listing date isn't the attack date.** Some attacks began before CISA confirmed them, and before the evidence appeared. "Caught" means before confirmation.
- **Evidence and listing may be linked.** A public exploit can bring an attack to CISA's attention, which would favour every method that uses exploits.
- **{{w.test.attacked.cisa}} attacks in one test period.** The intervals are wide.
- **We already knew how the first-day model, CVSS and EPSS do on 2026,** and the combined result of fixed waiting over 2025 and 2026. This method and its signals had not been scored on 2026.
- **All CVEs are treated as relevant.** A real company uses some of the products, and patching takes time after the decision.
- **EPSS predicts a wider range of activity** than CISA's list, so this isn't a full judgement of EPSS.

## 7. Conclusion

Deciding once, on the first day, wastes information that arrives soon after. Keeping vulnerabilities under watch, and spending the same budget when evidence appears, caught {{w.test.ours.cisa[0]|p}} of attacks instead of {{w.test.base.cisa[0]|p}}, or about the same number with 60% less work. It needs no language model and no commercial data.

For a security team, the advice is concrete: don't drop a vulnerability because it looked harmless on day one. Look at it again when an exploit or a scanner template appears, and keep budget free for that. For research, the open problem has moved. Where evidence is public, nearly all attacks are caught. Where it isn't, someone has to find it earlier.

## Reproducing this paper

`python watch/evaluate.py again` repeats the test from the published data in about two minutes. `./paper/build.sh` rebuilds every table and chart, and `watch/collect.py` rebuilds the data from the public sources. Rules, published before the test: [watch/RULES.md](../watch/RULES.md). Code and data: [github.com/HXRIkumar/knowing-when-to-look](https://github.com/HXRIkumar/knowing-when-to-look).

## References

1. J. Jacobs, S. Romanosky, B. Edwards, I. Adjerid, M. Roytman. *Exploit Prediction Scoring System (EPSS).* Digital Threats: Research and Practice 2(3), 2021. [doi:10.1145/3436242](https://doi.org/10.1145/3436242)
2. J. Jacobs, S. Romanosky, O. Suciu, B. Edwards, A. Sarabi. *Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights.* 2023. [arXiv:2302.14172](https://arxiv.org/abs/2302.14172)
3. O. Suciu, C. Nelson, Z. Lyu, T. Bao, T. Dumitraș. *Expected Exploitability: Predicting the Development of Functional Vulnerability Exploits.* USENIX Security 2022. [arXiv:2102.07869](https://arxiv.org/abs/2102.07869)
4. J. M. Spring, A. Householder, E. Hatleback, A. Manion, M. Oliver, V. Sarvapalli, L. Tyzenhaus, C. Yarbrough. *Prioritizing Vulnerability Response: A Stakeholder-Specific Vulnerability Categorization (Version 2.0).* Software Engineering Institute, Carnegie Mellon University, 2021. [sei.cmu.edu](https://sei.cmu.edu/library/prioritizing-vulnerability-response-a-stakeholder-specific-vulnerability-categorization-version-20)
5. S. Motamedi Sedeh, P. Shahrivar, M. Qureshi, A. Devjiani, M. A. Tayebi. *ThreatLens: Evidence-Guided Ranking of High-Priority CVEs.* CIKM 2026. [arXiv:2608.22306](https://arxiv.org/abs/2608.22306)
6. G. Martinuz, P. Ceravolo. *Ties at the Top: A Point-in-Time Comparison of CVSS and EPSS at a Fixed Budget.* 2026. [arXiv:2611.24983](https://arxiv.org/abs/2611.24983)
7. S. Gordeychik. *UPS Meets Patch Queues: Evidence-timeline Prioritization under Limited Capacity, Cadence, and Compliance Gravity.* 2026. [preprints.ru/files/3291](https://preprints.ru/files/3291)
8. B. Habibi Norouzlou. *Adaptive Vulnerability Prioritization under Active Exploitation Using the CISA Known Exploited Vulnerabilities Catalog.* Workshop on Advances in Malware Analysis and Software Security, 47–58, 2026. [doi:10.1145/3807501.3808240](https://doi.org/10.1145/3807501.3808240)
9. S. Shaffer, L. Voicu. *Modeling Local Exploit Hazard: A Bayesian Framework for Quantifying Exploit Risk and Operational Efficiency.* 2026. [arXiv:2607.24618](https://arxiv.org/abs/2607.24618)
10. CIRCL. *Vulnerability-Lookup: Known Exploited Vulnerabilities catalogues.* Downloaded on 22 December 2026. [vulnerability.circl.lu](https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/)
