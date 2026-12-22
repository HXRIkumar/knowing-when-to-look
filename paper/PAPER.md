# Knowing When to Look: Does an AI Agent Know When First-Day Information Is Enough?

*Draft of 22 December 2026. The forward test is planned for March 2027, so its results are pending.*

## Abstract

When a software vulnerability becomes public, a security team must decide the same day whether it is urgent. We ask whether an AI agent knows when the public record is enough for that decision, and whether looking further helps only when the agent chooses to look. The agent re-orders the top 15% of a simple ranking model. We tested it on 43,307 vulnerabilities published after the language model's knowledge cutoff, 60 of them attacked later. With a 5% budget, the version that looks only when needed found 63.3% of the attacks, against 46.7% for the ranking model and 53.3% for the version that always looks. A second test, on vendor web pages as they stood on the first day, did not show that reading them helps (+0.028 AUC, −0.007 to +0.080).

An analysis made after both tests suggests why. **We found no evidence that the agent knew when to look.** In both tests, its rule was not measurably better than random reading at finding the decisions that looking would change. Its advantage over always looking came mostly from leaving cases alone. Much of the change after looking also appeared when the model was asked the same question twice. What did help was reading the record. With a wider list of attacks, the agent again beat the ranking model, by 17.4 points (8.7 to 26.8), and also on 31 attacks that no test had used. A forward test, fixed in advance on cases nobody has seen, will check both findings.

## 1. Question

New vulnerabilities (CVEs) are published faster than teams can handle them, and attackers use few of them. In our data, 116,709 were published from January 2025 to 18 September 2026. Of these, 191 were confirmed as attacked 2 to 90 days later. Another 125 were confirmed within a day, too early to predict.

Waiting for more information is not a way out. If we wait 30 days, 68.1% of the later attacks have already been confirmed. The share caught in time falls from 57.1% to 12.6%.

So the decision is made with first-day information. An agent can look further on that day, but each look costs time and can also mislead. This gives one question with two parts:

1. **Does the agent know when its first-day information is enough?** If it does, it should choose to look at the cases where looking changes the decision.
2. **Does looking help only when the agent chooses to look?** If it does, looking when needed should beat both never looking and always looking.

## 2. Related work

**Ranking vulnerabilities.** CVSS scores severity. EPSS estimates the probability of exploitation from data [1, 2]. SSVC replaces a single score with a decision tree for each kind of stakeholder, and one of its outcomes is to wait and watch [3]. ThreatLens ranks CVEs with evidence that was valid at a cutoff date and learns from later CISA listings [4]. Alpay and Alpay study how many evidence documents to use for each CVE under a fixed computing budget [5]. Martinuz and Ceravolo compare CVSS and EPSS at a fixed 5% budget [6]. AlBedah, Gashi and Howe show how much metadata is missing at publication [7]. These works ask which evidence helps. We ask whether the agent can tell *when* it needs any.

**Selective prediction and abstention.** A selective classifier may decline to answer when it is unsure, trading coverage for lower risk [8]. Wen and others survey abstention in language models [9]. Kadavath and others found that large models can often judge whether their own answers are right [10]. Our agent does not decline. It asks for more information, and we test that choice against later attacks.

**Active information gathering.** Howard defined the value of information by how much it improves a decision [11]. Active retrieval lets a language model decide when to search [12], Self-RAG trains a model to retrieve on demand [13], and Adaptive-RAG chooses a strategy by question difficulty [14]. MediQ tests whether a model asks follow-up questions when a clinical case is incomplete [15]. Joren and others define *sufficient context*, meaning enough information to answer a question, and find that large models often answer wrongly instead of abstaining when context is insufficient [16]. These studies mostly use questions with known answers. Our outcome is a real event that had not happened when the decision was made.

## 3. Data

- **Records.** The official CVE history, rebuilt as each record looked at the end of its first day. Later edits can't leak in.
- **Outcome.** The date a CVE was added to CISA's list of exploited vulnerabilities (KEV). "Attacked later" means 2 to 90 days after publication.
- **Vendor pages.** For past cases, a page is used only if we can prove what it said on day one: a code commit, a file in Git history, a mailing-list post, or a page whose own edit date is not later than that day. This matters. Siemens published one advisory on 15 October 2026 and added a note about active attacks four days later. A test that reads today's copy would hand the agent the answer.

## 4. Method

![How the system works](../docs/architecture.svg)

**Ranking model.** Logistic regression on the words of the record and simple fields, trained only on older cases whose outcome was known. We compared it with stronger models on 2025 data (97 attacks). It found 59.8%, text embeddings 47.4%, boosted trees 42.3% and a fine-tuned security language model 27.3%, so we kept it.

**Agent.** The agent studies the top 15% of the ranking. A small language model (gpt-6-luna, stated knowledge cutoff 18 May 2026) reads the record and gives a risk from 0 to 100. If the risk is 20 or more, the agent looks further and answers again, and the two risks are averaged. Otherwise it keeps half of the first risk. The final order adds two positions, the ranking model's and the agent's. The threshold was chosen on earlier practice cases. Every quote the model gives is checked against its source by code.

**What "looking" means.** In test 1, four evidence tools: the company's attack history, similar older cases, other CVEs of the same company that day, and the first EPSS forecast. In test 2, the vendor's own page.

**Measures.** Recall is the share of later attacks found when each method may pick 5% of each week's CVEs. AUC is the chance that a later attack is placed above another case, where 0.5 is guessing. Intervals are 95%, from 4,000 resamples of companies, because one company's vulnerabilities are not independent.

**Two kinds of results.** Section 5 reports tests whose rules were published before the scores, each run once. Section 6 reports an analysis made afterwards. We keep them apart because only the first kind can confirm a claim.

## 5. Tests fixed in advance

### 5.1 The agent with evidence tools

43,307 CVEs from 19 May to 18 September 2026, all published after the model's cutoff. 60 were attacked later, at 40 companies. 45 of them were in the studied group, so 75.0% is the most the agent could reach.

| Method, 5% budget | Later attacks found | 95% interval | Against the ranking model, points |
|---|---:|---:|---:|
| EPSS, first forecast | 25.0% | 11.5 to 40.0 | |
| CVSS | 46.9% | 34.0 to 61.0 | |
| Ranking model alone | 46.7% | 32.1 to 62.1 | |
| Agent, always looks (main version) | 53.3% | 37.7 to 69.8 | +6.7 (+0.0 to +15.9) |
| Agent, never looks | 61.7% | 46.8 to 76.7 | +15.0 (+5.3 to +25.8) |
| **Agent, looks when needed** | **63.3%** | 48.4 to 78.4 | +16.7 (+6.7 to +27.8) |

- **The main version missed its target.** We had asked for at least 10 points with an interval above zero.
- **Looking when needed passed the same target.** It was fixed before the test as the second version. It also beat CVSS by 16.4 points (+1.3 to +31.4).
- **More information made the agent worse.** Always looking lost 10.0 points against looking when needed (3.3 to 17.9).
- **Looking itself was not shown to help.** Looking when needed gained only 1.7 points over never looking (+0.0 to +5.7), which is one attack. Most of the gain came from the model reading the record.

### 5.2 The agent with vendor pages

CVEs from 19 September to 12 December 2026, a period not used before. We took every later attack in the studied group and 300 others at random, and compared the 290 cases whose page could be read as of day one. 14 of them were attacked later.

| Order | AUC | 95% interval | Attacks in the top third |
|---|---:|---:|---:|
| Ranking model alone | 0.805 | 0.657 to 0.945 | 12 of 14 |
| Final order, record only | 0.863 | 0.733 to 0.995 | 11 of 14 |
| Final order, record and page | 0.891 | 0.782 to 0.996 | 11 of 14 |

- **Help was not shown.** The page added +0.028 AUC (−0.007 to +0.080). The interval includes zero.
- **No further attack was caught**, and the ranking model alone had one more in its top third.
- **The past can't settle this.** For 24 of the 38 later attacks, no page could be proven unchanged since day one.
- 4 pages already spoke of attacks, and all 4 cases were attacked later. Without them the difference is +0.037 (−0.012 to +0.104).
- 15 of 580 quotes were not exact and were not counted.

## 6. Analysis after the tests: does the agent know when to look?

In both tests, every case was answered with and without looking. So we know whether looking would have changed the decision, even where the agent would not have looked. A decision *changed* if the case moved into or out of the top third of the final order, the part that fits the budget. The definitions were written and published before this analysis, but after both test results were known.

### 6.1 The look rule was not shown to beat random reading

| | Test 1, evidence tools | Test 2, vendor pages |
|---|---:|---:|
| Decisions changed by looking | 838 of 6,506 | 38 of 290 |
| Cases the rule looks at | 1,515 | 37 |
| AUC of the first risk for a changed decision | 0.553 (0.499 to 0.631) | 0.594 (0.497 to 0.670) |
| Precision of the rule | 14.2% (10.7 to 18.4) | 16.2% (0.0 to 28.9) |
| Precision of random reading | 12.9% (11.5 to 14.7) | 13.1% (7.3 to 17.7) |
| Recall of the rule | 25.7% (17.1 to 34.9) | 15.8% (0.0 to 25.8) |
| Recall of random reading | 23.3% (15.1 to 27.9) | 12.8% (8.1 to 16.5) |

The precision above random was +1.3 points (−2.2 to +5.6) and +3.1 points (−12.1 to +13.3). The AUC in test 1 is borderline.

One check disagrees. If only the case itself is looked at and all others stay as they were, the rule beats random reading in test 1 (24.7% against 12.6%), but not in test 2. The result for test 1 therefore depends partly on the definition.

The model's own opinion was worse still. Asked whether its information was enough, it said no in 95.3% of cases in test 1 and 94.5% in test 2.

### 6.2 The changes did not go in the right direction

In test 1, looking moved 0 attacked cases into the top third and 5 out of it. Cases moved in were attacked less often than cases moved out (−1.2 points, −3.0 to −0.3). Most evidence says that few similar cases were attacked, which lowers the risk of the cases that later were. In test 2, no attacked case moved either way.

### 6.3 What each look brought

| Against never looking | Cases read | Attacks caught | Attacks per 100 cases read | Change in AUC |
|---|---:|---:|---:|---:|
| Test 1, when needed | 1,515 | 37 → 38 | 0.07 (0.00 to 0.35) | −0.002 (−0.006 to +0.003) |
| Test 1, always | 6,506 | 37 → 32 | −0.08 (−0.20 to −0.02) | −0.032 (−0.066 to −0.001) |
| Test 2, when needed | 37 | 11 → 11 | 0 | +0.001 (−0.001 to +0.003) |
| Test 2, always | 290 | 11 → 11 | 0 | +0.028 (−0.007 to +0.080) |

Attacks caught are those inside the budget in test 1 and in the top third in test 2. Test 2 is a sample rich in attacks, so its rates are not real-world rates.

### 6.4 Much of the change was noise

In test 2 the model answered about the same record twice, in two answer forms, with no new information. That alone changed 28 of 290 decisions (9.7%). Reading the page changed 38 (13.1%). An agent that looks further and changes its mind has not necessarily learned something.

### 6.5 The risk numbers order cases well but are not probabilities

![Attack rate by risk band](figures/risk.svg)

The attack rate rises with the first risk (AUC 0.842, 0.786 to 0.910). As probabilities the numbers are far too high: 27.1% on average, against a real rate of 0.69%. The average gap is 26.4% (19.9 to 30.0). We had told the model to use the whole range, so this was expected.

| First risk | Cases | Attacked later | Attack rate | 95% interval |
|---|---:|---:|---:|---:|
| 0–4 | 711 | 0 | 0.00% | 0 to 0.5 |
| 5–9 | 987 | 2 | 0.20% | 0.00 to 0.52 |
| 10–19 | 3,293 | 6 | 0.18% | 0.05 to 0.46 |
| 20–39 | 256 | 2 | 0.78% | 0.00 to 4.94 |
| 40–59 | 1 | 0 | 0.00% | 0 to 97.5 |
| 60–79 | 769 | 13 | 1.69% | 0.77 to 3.92 |
| 80–100 | 489 | 22 | 4.50% | 1.73 to 16.53 |

### 6.6 A better place to look?

A look can only change a decision if the case is near the edge of the budget. The rule looks at the highest risks instead. Of the cases it reads, 80.6% in test 1 and 73.0% in test 2 are inside the budget already. Reading the same number of cases closest to the edge found changed decisions far more often: precision 36.8% (34.2 to 41.5) in test 1 and 43.2% (25.0 to 58.3) in test 2.

This is partly built in, because cases near the edge also change through noise. It does not show that the decisions get better. We therefore treat it as an idea for the forward test, not as a result.

### 6.7 The agent's gain holds with a wider list of attacks

CISA's list is not the only record of attacks. We scored test 1 again, unchanged, and also counted attacks reported by ENISA, the Shadowserver Foundation's honeypots or CIRCL [17]. The rules were published before this scoring. This gives 86 attacks, 31 of them never used before.

| Method, 5% budget | Wider list, 86 attacks | New attacks only, 31 |
|---|---:|---:|
| EPSS, first forecast | 27.9% (16.5 to 39.8) | 32.3% (16.1 to 50.0) |
| CVSS | 42.1% (31.0 to 53.3) | 32.3% (17.3 to 50.5) |
| Ranking model alone | 36.0% (25.3 to 48.1) | 12.9% (3.2 to 25.0) |
| Agent, never looks | 52.3% (40.0 to 64.7) | 35.5% (19.4 to 51.6) |
| Agent, looks when needed | 53.5% (41.4 to 65.6) | 35.5% (19.4 to 51.6) |

- **The agent still beats the ranking model**, by 17.4 points (8.7 to 26.8), and by 22.6 on the new attacks (9.7 to 35.7).
- **Looking adds nothing measurable here either:** 1.2 points (0.0 to 3.9), and 0 on the new attacks.
- **On the new attacks the agent is not shown to beat CVSS or EPSS.** The ranking model is weak there, probably because it learned from CISA's list.
- A honeypot sees attempts, not victims, so these reports are weaker evidence.

## 7. Forward test (results pending)

The rules were published on 22 December 2026, before we had looked at any outcome.

- **Cases.** CVEs published from 19 December 2026 to 31 January 2027, with vendor pages saved by the end of the next day. Every later attack in the studied group and 300 others. A day without saved pages is left out and named. 20 December is already missing.
- **Outcome.** Added to CISA's list at least 2 days after publication, as of 1 March 2027.
- **Main measure.** AUC when looking when needed, minus never looking. Success needs an interval wholly above zero and at least 10 attacks.
- **A flaw we removed.** On made-up data, looking when needed beat never looking even when the page said nothing, because the model answered twice and the answers were averaged. Now both sides answer twice whenever the rule says to look, and only the page differs. Test 1 did not separate the two, so its one extra attack may have this cause.
- **Second question.** Does reading the record beat the ranking model alone, with the wider list of section 6.7? It has its own success rule. If the effect is as large as in test 1, the chance of success is about three in four.
- **Second measures.** Against always looking, the ranking model alone and CVSS, and the edge rule of section 6.6.
- **What it can show.** We expect 20 to 27 attacks. With 20, always looking must add about 0.058 AUC to be detected, twice what test 2 showed. The main measure will probably show nothing: in test 2 the same comparison gave exactly 0, because the rule reads cases that are already near the top.

The code was tested on made-up data, checks each page against its published fingerprint, and refuses to run early or twice.

## 8. Limits

- **Few attacks.** 60 and 14 attacked cases give wide intervals. Absence of proof here is not proof of absence.
- **No list of attacks is complete.** Section 6.7 uses four, but some attacks are never reported, and some are reported late.
- **One small model, one prompt.** A larger model might judge its own information better.
- **The knowledge cutoff is the provider's statement.** We can't check it.
- **The top third stands for the decision.** Another budget would move the edge.
- **Test 1 compared slightly different answer forms**, so part of its changes comes from the form.
- **EPSS predicts a wider range of activity** than this list, so this is not a full judgement of EPSS.
- **Our literature search is not exhaustive.** It will be repeated before submission.

## 9. Conclusion

An agent that looks only when needed beat one that always looks. It is tempting to conclude that it knew when to look. Our analysis does not support this. Its choices were not measurably better than random, the extra evidence pushed attacked cases down, and a good part of the changes was noise. The useful part was reading the record well and then leaving most cases alone, and that gain held on attacks from other sources. The forward test will check this on cases nobody has seen. Whether first-day vendor pages help is still open.

## Reproducing this paper

`./paper/build.sh` recomputes every measured result, table and chart from files in the repository, and `./paper/build.sh --check` fails if anything differs. It makes no AI calls. Both tests together with development and daily use cost $0.85 in total. Code, rules and dated predictions: [github.com/HXRIkumar/knowing-when-to-look](https://github.com/HXRIkumar/knowing-when-to-look).

## References

1. J. Jacobs, S. Romanosky, B. Edwards, I. Adjerid, M. Roytman. *Exploit Prediction Scoring System (EPSS).* Digital Threats: Research and Practice 2(3), 2021. [doi:10.1145/3436242](https://doi.org/10.1145/3436242)
2. J. Jacobs, S. Romanosky, O. Suciu, B. Edwards, A. Sarabi. *Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights.* 2023. [arXiv:2302.14172](https://arxiv.org/abs/2302.14172)
3. J. M. Spring, A. Householder, E. Hatleback, A. Manion, M. Oliver, V. Sarvapalli, L. Tyzenhaus, C. Yarbrough. *Prioritizing Vulnerability Response: A Stakeholder-Specific Vulnerability Categorization (Version 2.0).* Software Engineering Institute, Carnegie Mellon University, 2021. [sei.cmu.edu](https://sei.cmu.edu/library/prioritizing-vulnerability-response-a-stakeholder-specific-vulnerability-categorization-version-20)
4. S. Motamedi Sedeh, P. Shahrivar, M. Qureshi, A. Devjiani, M. A. Tayebi. *ThreatLens: Evidence-Guided Ranking of High-Priority CVEs.* CIKM 2026. [arXiv:2608.22306](https://arxiv.org/abs/2608.22306)
5. F. Alpay, T. Alpay. *Compute-Budgeted Exploitability Evidence Graphs for Prospective Vulnerability Triage.* 2026. [arXiv:2606.19076](https://arxiv.org/abs/2606.19076)
6. G. Martinuz, P. Ceravolo. *Ties at the Top: A Point-in-Time Comparison of CVSS and EPSS at a Fixed Budget.* 2026. [arXiv:2611.24983](https://arxiv.org/abs/2611.24983)
7. E. Albedah, I. Gashi, J. M. Howe. *Vulnerability Metadata Availability Gap.* ISSRE 2026. [City Research Online](https://openaccess.city.ac.uk/id/eprint/38379/)
8. Y. Geifman, R. El-Yaniv. *Selective Classification for Deep Neural Networks.* 2017. [arXiv:1705.08500](https://arxiv.org/abs/1705.08500)
9. B. Wen, J. Yao, S. Feng, C. Xu, Y. Tsvetkov, B. Howe, L. L. Wang. *Know Your Limits: A Survey of Abstention in Large Language Models.* TACL. [arXiv:2407.18418](https://arxiv.org/abs/2407.18418)
10. S. Kadavath and others. *Language Models (Mostly) Know What They Know.* 2022. [arXiv:2207.05221](https://arxiv.org/abs/2207.05221)
11. R. A. Howard. *Information Value Theory.* IEEE Transactions on Systems Science and Cybernetics 2(1), 22–26, 1966. [doi:10.1109/TSSC.1966.300074](https://doi.org/10.1109/TSSC.1966.300074)
12. Z. Jiang and others. *Active Retrieval Augmented Generation.* EMNLP 2023. [arXiv:2305.06983](https://arxiv.org/abs/2305.06983)
13. A. Asai, Z. Wu, Y. Wang, A. Sil, H. Hajishirzi. *Self-RAG: Learning to Retrieve, Generate, and Critique through Self-Reflection.* 2023. [arXiv:2310.11511](https://arxiv.org/abs/2310.11511)
14. S. Jeong, J. Baek, S. Cho, S. J. Hwang, J. C. Park. *Adaptive-RAG: Learning to Adapt Retrieval-Augmented Large Language Models through Question Complexity.* NAACL 2024. [arXiv:2403.14403](https://arxiv.org/abs/2403.14403)
15. S. S. Li and others. *MediQ: Question-Asking LLMs and a Benchmark for Reliable Interactive Clinical Reasoning.* 2024. [arXiv:2406.00922](https://arxiv.org/abs/2406.00922)
16. H. Joren, J. Zhang, C.-S. Ferng, D.-C. Juan, A. Taly, C. Rashtchian. *Sufficient Context: A New Lens on Retrieval Augmented Generation Systems.* 2024. [arXiv:2411.06037](https://arxiv.org/abs/2411.06037)
17. CIRCL. *Vulnerability-Lookup: Known Exploited Vulnerabilities catalogues.* Downloaded on 22 December 2026. [vulnerability.circl.lu](https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/)
