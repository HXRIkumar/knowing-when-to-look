# Knowing When to Look: Does an AI Agent Know When First-Day Information Is Enough?

*Draft of 22 December 2026.*

## Abstract

When a software vulnerability becomes public, a security team must decide the same day whether it is urgent. We ask whether an AI agent knows when the public record is enough for that decision, and whether looking further helps. The agent re-orders the top 15% of a simple ranking model.

In a first test, on {{t1.cases|i}} vulnerabilities published after the language model's knowledge cutoff, the agent that looks only when needed found {{t1.needed[0]|p}} of later attacks with a 5% budget. The ranking model found {{t1.lr[0]|p}}, and an agent that always looks {{t1.always[0]|p}}. A second test, on vendor web pages as they stood on the first day, did not show that reading them helps.

A third test looked back over two years. We used a language model published in September 2024, which can't know later attacks, and published its answers before opening the outcomes. **Looking further made the order worse** ({{past['A cisa'].always[0]|da}} AUC, {{past['A cisa'].always|cida}}, on {{past['A cisa'].attacked}} attacks, and {{past['A wide'].always[0]|da}}, {{past['A wide'].always|cida}}, on a wider list of {{past['A wide'].attacked}}).

We found no evidence that the agent knows when to look: its choices were not measurably better than random. What helped was reading the record itself, but the gain depends on the model and the period. Over both periods of the tested agent it caught {{luna.cisa.agent|g}} of {{luna.cisa.attacked}} attacks it could reach, against {{luna.cisa.model|g}} for the ranking model. It was not shown for the older model.

## 1. Question

New vulnerabilities (CVEs) are published faster than teams can handle them, and attackers use few of them. In our data, {{pilot.cases|i}} were published from January 2025 to 18 September 2026. Of these, {{pilot.attacked}} were confirmed as attacked 2 to 90 days later. Another {{pilot.early}} were confirmed within a day, too early to predict.

Waiting for more information is not a way out. If we wait 30 days, {{wait30.gone|p}} of the later attacks have already been confirmed. The share caught in time falls from {{pilot.lr[0]|p}} to {{wait30.caught|p}}.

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

**Ranking model.** Logistic regression on the words of the record and simple fields, trained only on older cases whose outcome was known. We compared it with stronger models on 2025 data ({{models.attacked}} attacks). It found {{models.lr|p}}, text embeddings {{models.emb|p}}, boosted trees {{models.trees|p}} and a fine-tuned security language model {{models.secbert|p}}, so we kept it.

**Agent.** The agent studies the top 15% of the ranking. A small language model (gpt-6-luna, stated knowledge cutoff 18 May 2026) reads the record and gives a risk from 0 to 100. If the risk is 20 or more, the agent looks further and answers again, and the two risks are averaged. Otherwise it keeps half of the first risk. The final order adds two positions, the ranking model's and the agent's. The threshold was chosen on earlier practice cases. Every quote the model gives is checked against its source by code.

**What "looking" means.** In test 1, four evidence tools: the company's attack history, similar older cases, other CVEs of the same company that day, and the first EPSS forecast. In test 2, the vendor's own page.

**Measures.** Recall is the share of later attacks found when each method may pick 5% of each week's CVEs. AUC is the chance that a later attack is placed above another case, where 0.5 is guessing. Intervals are 95%, from 4,000 resamples of companies, because one company's vulnerabilities are not independent.

**Two kinds of results.** Section 5 reports tests whose rules were published before the scores, each run once. Section 6 reports an analysis made afterwards. We keep them apart because only the first kind can confirm a claim.

## 5. Tests fixed in advance

### 5.1 The agent with evidence tools

{{t1.cases|i}} CVEs from 19 May to 18 September 2026, all published after the model's cutoff. {{t1.attacked}} were attacked later, at {{t1.companies}} companies. {{t1.in_group}} of them were in the studied group, so {{100*t1.in_group/t1.attacked|p}} is the most the agent could reach.

| Method, 5% budget | Later attacks found | 95% interval | Against the ranking model, points |
|---|---:|---:|---:|
| EPSS, first forecast | {{t1.epss[0]|p}} | {{t1.epss|ci}} | |
| CVSS | {{t1.cvss[0]|p}} | {{t1.cvss|ci}} | |
| Ranking model alone | {{t1.lr[0]|p}} | {{t1.lr|ci}} | |
| Agent, always looks (main version) | {{t1.always[0]|p}} | {{t1.always|ci}} | {{t1.always_lr[0]|pt}} ({{t1.always_lr|cipt}}) |
| Agent, never looks | {{t1.never[0]|p}} | {{t1.never|ci}} | {{t1.never_lr[0]|pt}} ({{t1.never_lr|cipt}}) |
| **Agent, looks when needed** | **{{t1.needed[0]|p}}** | {{t1.needed|ci}} | {{t1.needed_lr[0]|pt}} ({{t1.needed_lr|cipt}}) |

- **The main version missed its target.** We had asked for at least 10 points with an interval above zero.
- **Looking when needed passed the same target.** It was fixed before the test as the second version. It also beat CVSS by {{t1.needed_cvss[0]|d1}} points ({{t1.needed_cvss|cipt}}).
- **More information made the agent worse.** Always looking lost {{t1.needed_always[0]|d1}} points against looking when needed ({{t1.needed_always|ci}}).
- **Looking itself was not shown to help.** Looking when needed gained only {{t1.needed_never[0]|d1}} points over never looking ({{t1.needed_never|cipt}}), which is one attack. Most of the gain came from the model reading the record.

### 5.2 The agent with vendor pages

CVEs from 19 September to 12 December 2026, a period not used before. We took every later attack in the studied group and 300 others at random, and compared the {{t2.cases}} cases whose page could be read as of day one. {{t2.attacked}} of them were attacked later.

| Order | AUC | 95% interval | Attacks in the top third |
|---|---:|---:|---:|
| Ranking model alone | {{t2.model[0]|a}} | {{t2.model|cia}} | {{t2.caught.model|g}} of {{t2.attacked}} |
| Final order, record only | {{t2.never[0]|a}} | {{t2.never|cia}} | {{t2.caught.never|g}} of {{t2.attacked}} |
| Final order, record and page | {{t2.always[0]|a}} | {{t2.always|cia}} | {{t2.caught.always|g}} of {{t2.attacked}} |

- **Help was not shown.** The page added {{t2.gain[0]|da}} AUC ({{t2.gain|cida}}). The interval includes zero.
- **No further attack was caught**, and the ranking model alone had one more in its top third.
- **The past can't settle this.** For {{t2.unproven}} of the {{t2.unproven+t2.attacked}} later attacks, no page could be proven unchanged since day one.
- {{t2.spoken}} pages already spoke of attacks, and all {{t2.spoken_attacked}} cases were attacked later. Without them the difference is {{t2.gain_calm[0]|da}} ({{t2.gain_calm|cida}}).
- {{t2.bad}} of {{t2.quotes}} quotes were not exact and were not counted.

### 5.3 The past test: two years, outcomes hidden

To test on far more attacks without waiting, we went back to January 2025. Two things could spoil such a test: a model that remembers the attack, and researchers who adjust after seeing the answer. We prevented the first by using Qwen2.5-14B-Instruct, whose files were last changed on 20 September 2024. We prevented the second by publishing the answers before the scoring code could read any outcome. The cases are every later attack in the studied group and 600 others. In part B, gpt-6-luna read {{past['B cisa'].cases|i}} cases from 19 September to 12 December 2026, after its own cutoff.

| Change in AUC | CISA's list (main) | Wider list of section 6.7 |
|---|---:|---:|
| **2024 model, {{past['A cisa'].attacked}} and {{past['A wide'].attacked}} attacks** | | |
| Reading the record, minus the ranking model alone | {{past['A cisa'].A1[0]|da}} ({{past['A cisa'].A1|cida}}) | {{past['A wide'].A1[0]|da}} ({{past['A wide'].A1|cida}}) |
| Looking when needed, minus asking twice | {{past['A cisa'].A2[0]|da}} ({{past['A cisa'].A2|cida}}) | {{past['A wide'].A2[0]|da}} ({{past['A wide'].A2|cida}}) |
| Always looking, minus never | {{past['A cisa'].always[0]|da}} ({{past['A cisa'].always|cida}}) | {{past['A wide'].always[0]|da}} ({{past['A wide'].always|cida}}) |
| **gpt-6-luna, {{past['B cisa'].attacked}} and {{past['B wide'].attacked}} attacks** | | |
| Reading the record, minus the ranking model alone | {{past['B cisa'].A1[0]|da}} ({{past['B cisa'].A1|cida}}) | {{past['B wide'].A1[0]|da}} ({{past['B wide'].A1|cida}}) |

- **Looking further made the order worse**, as in test 1, but now with another model, over two years and on many more attacks. On CISA's list the interval only just excludes zero, and outside the period of test 1 it includes zero ({{past['A cisa'].not_test1.always[0]|da}}, {{past['A cisa'].not_test1.always|cida}}). On the wider list it is clear in both cases.
- **Reading the record was not shown to help the older model.** For gpt-6-luna it was shown on the wider list, not on CISA's list alone.
- **Both rules for choosing where to look failed.** The older model gives high risks, so the rule fixed in advance made it look at {{100*past['A cisa'].read/past['A cisa'].cases|p}} of the cases. This part therefore says little about choosing.
- **Both periods of gpt-6-luna together,** put together afterwards: {{luna.cisa.agent|g}} of {{luna.cisa.attacked}} attacks in the studied groups were inside the budget, against {{luna.cisa.model|g}} for the ranking model ({{luna.cisa.gain[0]|pt}} points, {{luna.cisa.gain|cipt}}). Most of that gain comes from test 1.

## 6. Analysis after the tests: does the agent know when to look?

This section covers tests 1 and 2. Every case there was answered with and without looking. So we know whether looking would have changed the decision, even where the agent would not have looked. A decision *changed* if the case moved into or out of the top third of the final order, the part that fits the budget. The definitions were written and published before this analysis, but after both test results were known.

### 6.1 The look rule was not shown to beat random reading

| | Test 1, evidence tools | Test 2, vendor pages |
|---|---:|---:|
| Decisions changed by looking | {{s.test1.changed}} of {{s.test1.cases|i}} | {{s.test2.changed}} of {{s.test2.cases}} |
| Cases the rule looks at | {{s.test1.a.read|i}} | {{s.test2.a.read}} |
| AUC of the first risk for a changed decision | {{s.test1.a.auc[0]|a}} ({{s.test1.a.auc|cia}}) | {{s.test2.a.auc[0]|a}} ({{s.test2.a.auc|cia}}) |
| Precision of the rule | {{s.test1.a.precision[0]|p100}} ({{s.test1.a.precision|ci100}}) | {{s.test2.a.precision[0]|p100}} ({{s.test2.a.precision|ci100}}) |
| Precision of random reading | {{s.test1.a.random_precision[0]|p100}} ({{s.test1.a.random_precision|ci100}}) | {{s.test2.a.random_precision[0]|p100}} ({{s.test2.a.random_precision|ci100}}) |
| Recall of the rule | {{s.test1.a.recall[0]|p100}} ({{s.test1.a.recall|ci100}}) | {{s.test2.a.recall[0]|p100}} ({{s.test2.a.recall|ci100}}) |
| Recall of random reading | {{s.test1.a.random_recall[0]|p100}} ({{s.test1.a.random_recall|ci100}}) | {{s.test2.a.random_recall[0]|p100}} ({{s.test2.a.random_recall|ci100}}) |

The precision above random was {{100*s.test1.a.precision_gain[0]|pt}} points ({{s.test1.a.precision_gain|ci1}}) and {{100*s.test2.a.precision_gain[0]|pt}} points ({{s.test2.a.precision_gain|ci1}}). The AUC in test 1 is borderline.

One check disagrees. If only the case itself is looked at and all others stay as they were, the rule beats random reading in test 1 ({{s.test1.one_at_a_time.precision[0]|p100}} against {{s.test1.one_at_a_time.random_precision[0]|p100}}), but not in test 2. The result for test 1 therefore depends partly on the definition.

The model's own opinion was worse still. Asked whether its information was enough, it said no in {{100*s.test1.llm_opinion.read/s.test1.cases|p}} of cases in test 1 and {{100*s.test2.llm_opinion.read/s.test2.cases|p}} in test 2.

### 6.2 The changes did not go in the right direction

In test 1, looking moved {{s.test1.b.attacked_in}} attacked cases into the top third and {{s.test1.b.attacked_out}} out of it. Cases moved in were attacked less often than cases moved out ({{s.test1.b.rate_gain[0]|pt}} points, {{s.test1.b.rate_gain|cipt}}). Most evidence says that few similar cases were attacked, which lowers the risk of the cases that later were. In test 2, no attacked case moved either way.

### 6.3 What each look brought

| Against never looking | Cases read | Attacks caught | Attacks per 100 cases read | Change in AUC |
|---|---:|---:|---:|---:|
| Test 1, when needed | {{s.test1.c.needed.pages|i}} | {{s.test1.c.needed.caught_never|g}} → {{s.test1.c.needed.caught|g}} | {{s.test1.c.needed.attacks_per_100[0]|d2}} ({{s.test1.c.needed.attacks_per_100[1]|d2}} to {{s.test1.c.needed.attacks_per_100[2]|d2}}) | {{s.test1.c.needed.auc_gain[0]|da}} ({{s.test1.c.needed.auc_gain|cida}}) |
| Test 1, always | {{s.test1.c.always.pages|i}} | {{s.test1.c.always.caught_never|g}} → {{s.test1.c.always.caught|g}} | {{s.test1.c.always.attacks_per_100[0]|d2}} ({{s.test1.c.always.attacks_per_100[1]|d2}} to {{s.test1.c.always.attacks_per_100[2]|d2}}) | {{s.test1.c.always.auc_gain[0]|da}} ({{s.test1.c.always.auc_gain|cida}}) |
| Test 2, when needed | {{s.test2.c.needed.pages}} | {{s.test2.c.needed.caught_never|g}} → {{s.test2.c.needed.caught|g}} | {{s.test2.c.needed.attacks_per_100[0]|g}} | {{s.test2.c.needed.auc_gain[0]|da}} ({{s.test2.c.needed.auc_gain|cida}}) |
| Test 2, always | {{s.test2.c.always.pages}} | {{s.test2.c.always.caught_never|g}} → {{s.test2.c.always.caught|g}} | {{s.test2.c.always.attacks_per_100[0]|g}} | {{t2.gain[0]|da}} ({{t2.gain|cida}}) |

Attacks caught are those inside the budget in test 1 and in the top third in test 2. Test 2 is a sample rich in attacks, so its rates are not real-world rates.

### 6.4 Much of the change was noise

In test 2 the model answered about the same record twice, in two answer forms, with no new information. That alone changed {{s.test2.noise.changed}} of {{s.test2.cases}} decisions ({{s.test2.noise.share[0]|p}}). Reading the page changed {{s.test2.changed}} ({{s.test2.noise.with_page[0]|p}}). An agent that looks further and changes its mind has not necessarily learned something.

### 6.5 The risk numbers order cases well but are not probabilities

![Attack rate by risk band](figures/risk.svg)

The attack rate rises with the first risk (AUC {{s.test1.d.auc[0]|a}}, {{s.test1.d.auc|cia}}). As probabilities the numbers are far too high: {{s.test1.d.average_risk|p}} on average, against a real rate of {{s.test1.d.rate|d2}}%. The average gap is {{s.test1.d.ece[0]|p}} ({{s.test1.d.ece|ci}}). We had told the model to use the whole range, so this was expected.

### 6.6 A better place to look?

A look can only change a decision if the case is near the edge of the budget. The rule looks at the highest risks instead. Of the cases it reads, {{s.inside.test1|p}} in test 1 and {{s.inside.test2|p}} in test 2 are inside the budget already. Reading the same number of cases closest to the edge found changed decisions far more often: precision {{s.test1.near_edge.precision[0]|p100}} ({{s.test1.near_edge.precision|ci100}}) in test 1 and {{s.test2.near_edge.precision[0]|p100}} ({{s.test2.near_edge.precision|ci100}}) in test 2.

This is partly built in, because cases near the edge also change through noise. It does not show that the decisions get better. The past test tried this rule and it did not help, but that model looked almost everywhere, so the idea is still open.

### 6.7 The agent's gain holds with a wider list of attacks

CISA's list is not the only record of attacks. We scored test 1 again, unchanged, and also counted attacks reported by ENISA, the Shadowserver Foundation's honeypots or CIRCL [17]. The rules were published before this scoring. This gives {{wide.attacked}} attacks, {{wide.new}} of them never used before.

| Method, 5% budget | Wider list, {{wide.attacked}} attacks | New attacks only, {{wide.new}} |
|---|---:|---:|
| CVSS | {{wide.cvss[0]|p}} ({{wide.cvss|ci}}) | {{wide.fresh.cvss[0]|p}} ({{wide.fresh.cvss|ci}}) |
| Ranking model alone | {{wide.lr[0]|p}} ({{wide.lr|ci}}) | {{wide.fresh.lr[0]|p}} ({{wide.fresh.lr|ci}}) |
| Agent, never looks | {{wide.never[0]|p}} ({{wide.never|ci}}) | {{wide.fresh.never[0]|p}} ({{wide.fresh.never|ci}}) |
| Agent, looks when needed | {{wide.needed[0]|p}} ({{wide.needed|ci}}) | {{wide.fresh.needed[0]|p}} ({{wide.fresh.needed|ci}}) |

- **The agent still beats the ranking model**, by {{wide.needed_lr[0]|d1}} points ({{wide.needed_lr|ci}}), and by {{wide.fresh.needed_lr[0]|d1}} on the new attacks ({{wide.fresh.needed_lr|ci}}).
- **Looking adds nothing measurable here either:** {{wide.needed_never[0]|d1}} points ({{wide.needed_never|ci}}), and {{wide.fresh.needed_never[0]|g}} on the new attacks.
- **On the new attacks the agent is not shown to beat CVSS or EPSS.** The ranking model is weak there, probably because it learned from CISA's list.
- A honeypot sees attempts, not victims, so these reports are weaker evidence.

## 7. A further test on the future

The conclusions above do not depend on this test. Its rules were published on 22 December 2026, before we had looked at any outcome.

- **Cases.** CVEs published from 19 December 2026 to 31 January 2027, with vendor pages saved by the end of the next day. Every later attack in the studied group and 300 others. A day without saved pages is left out and named. 20 December is already missing.
- **Outcome.** Added to CISA's list at least 2 days after publication, as of 1 March 2027.
- **Main measure.** AUC when looking when needed, minus never looking. Success needs an interval wholly above zero and at least 10 attacks.
- **A flaw we removed.** On made-up data, looking when needed beat never looking even when the page said nothing, because two answers were averaged. In this test and the past test, both sides answer twice. Test 1 did not separate the two.
- **Second question.** Does reading the record beat the ranking model alone, with the wider list of section 6.7? It has its own success rule. If the effect is as large as in test 1, the chance of success is about three in four. The past test suggests a smaller effect, so the real chance is probably lower.
- **Second measures.** Against always looking, the ranking model alone and CVSS, and the edge rule of section 6.6.
- **What it can show.** We expect {{fwd.expected_low|i}} to {{fwd.expected|i}} attacks. With {{fwd.expected_low|i}}, always looking must add about {{fwd.smallest['always minus never']|a}} AUC to be detected, twice what test 2 showed. The main measure will probably show nothing: in test 2 the same comparison gave exactly {{fwd.seen_in_test2['needed minus never']|g}}, because the rule reads cases that are already near the top.

The code was tested on made-up data, checks each page against its published fingerprint, and refuses to run early or twice.

## 8. Limits

- **Few attacks.** Tests 1 and 2 had {{t1.attacked}} and {{t2.attacked}} attacked cases, so their intervals are wide. The past test had more, but uses only a sample of the other cases.
- **No list of attacks is complete.** Section 6.7 uses four, but some attacks are never reported, and some are reported late.
- **Two models, one prompt.** A larger model might judge its own information better or use evidence better.
- **The knowledge cutoff is the provider's statement.** We can't check it.
- **The top third stands for the decision.** Another budget would move the edge.
- **Test 1 compared slightly different answer forms**, so part of its changes comes from the form.
- **EPSS predicts a wider range of activity** than this list, so this is not a full judgement of EPSS.
- **Our literature search is not exhaustive.** It will be repeated before submission.

## 9. Conclusion

More information did not make this agent better. Extra evidence made its order worse in two tests, with two models, over two years of real attacks, and vendor pages were not shown to help. We found no evidence that the agent knows when it needs more: the version that looks only when needed did well mainly because it left most cases alone.

What did help was reading the first-day record. Over its two periods together, the tested agent caught more attacks than the ranking model. But the gain was large in the first period and small in the second, and it was not shown for an older open model. For a security team, the practical advice is modest: let a current model read the record, do not assume that more evidence helps, and measure it on attacks that came later.

## Reproducing this paper

`./paper/build.sh` recomputes every measured result, table and chart from files in the repository, and `./paper/build.sh --check` fails if anything differs. It makes no AI calls. All tests together with development and daily use cost ${{cost|d2}} in total. Code, rules and dated predictions: [github.com/HXRIkumar/knowing-when-to-look](https://github.com/HXRIkumar/knowing-when-to-look).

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
