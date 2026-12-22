# The past test: predict with the outcome hidden, then look

Run once on 22 December 2026 under [PAST_RULES.md](PAST_RULES.md). The answers were published on GitHub before the outcomes were opened: part B in commit `7966e63` at 06:54 IST, part A in commit `6a8f0ed` at 08:13 IST. The part A answers come from a [public run](https://github.com/HXRIkumar/knowing-when-to-look/actions/runs/50944928557) on GitHub's machines.

**In short**

- **Looking further made the order worse.** This is the clearest result, on {{past['A cisa'].attacked}} to {{past['A wide'].attacked}} attacks over two years, with a model that can't know any of them.
- **Reading the record was not shown to help the older model.** It helped the tested agent on the wider list of attacks, but not provably on CISA's list alone.
- **Neither way of choosing where to look helped.**

## Part A: two years, a model from September 2024

{{past['A cisa'].cases}} cases from January 2025 to 12 December 2026, {{past['A cisa'].attacked}} of them attacked later by CISA's list. With the wider list, {{past['A wide'].cases}} cases and {{past['A wide'].attacked}} attacks. All numbers are for the studied group, the ranking model's top 15%.

| Order | AUC, CISA's list | AUC, wider list |
|---|---:|---:|
| EPSS, first forecast | {{past['A cisa'].auc['EPSS, first forecast'][0]|a}} | {{past['A wide'].auc['EPSS, first forecast'][0]|a}} |
| CVSS | {{past['A cisa'].auc.CVSS[0]|a}} | {{past['A wide'].auc.CVSS[0]|a}} |
| Ranking model alone | {{past['A cisa'].auc['ranking model alone'][0]|a}} | {{past['A wide'].auc['ranking model alone'][0]|a}} |
| Agent, reads the record | {{past['A cisa'].auc['reads the record'][0]|a}} | {{past['A wide'].auc['reads the record'][0]|a}} |
| Agent, always looks further | {{past['A cisa'].auc['always looks'][0]|a}} | {{past['A wide'].auc['always looks'][0]|a}} |

| Question | CISA's list (main) | Wider list | Verdict |
|---|---:|---:|---|
| **A1** Does reading the record help? | {{past['A cisa'].A1[0]|da}} ({{past['A cisa'].A1|cida}}) | {{past['A wide'].A1[0]|da}} ({{past['A wide'].A1|cida}}) | Not shown |
| **A2** Does looking help where the agent chooses to? | {{past['A cisa'].A2[0]|da}} ({{past['A cisa'].A2|cida}}) | {{past['A wide'].A2[0]|da}} ({{past['A wide'].A2|cida}}) | Not shown. Worse on the wider list |
| **A3** Does looking help near the edge? | {{past['A cisa'].A3[0]|da}} ({{past['A cisa'].A3|cida}}) | {{past['A wide'].A3[0]|da}} ({{past['A wide'].A3|cida}}) | No. Worse on both |
| Always looking, minus never | {{past['A cisa'].always[0]|da}} ({{past['A cisa'].always|cida}}) | {{past['A wide'].always[0]|da}} ({{past['A wide'].always|cida}}) | Worse on both |

- **The evidence moved more attacked cases out of the top third than in:** {{past['A cisa'].attacked_out}} out and {{past['A cisa'].attacked_in}} in by CISA's list, {{past['A wide'].attacked_out}} and {{past['A wide'].attacked_in}} by the wider one.
- **On CISA's list the harm is only just clear.** The interval ends at zero. It includes zero without records that already spoke of attacks ({{past['A cisa'].not_spoken.always[0]|da}}, {{past['A cisa'].not_spoken.always|cida}}) and outside the period of test 1 ({{past['A cisa'].not_test1.always[0]|da}}, {{past['A cisa'].not_test1.always|cida}}). On the wider list it stays clear in both checks ({{past['A wide'].not_spoken.always[0]|da}} and {{past['A wide'].not_test1.always[0]|da}}).
- **A2 and A3 say little about choosing.** This model gives high risks, so the rule fixed in advance looks at {{100*past['A cisa'].read/past['A cisa'].cases|p}} of the cases. Both rules are then almost the same as always looking, and the rule for A3 can't be judged separately.
- **A1 in each half-year** (CISA's list): {{past['A cisa'].parts['2025 first half'].A1[0]|da}}, {{past['A cisa'].parts['2025 second half'].A1[0]|da}}, {{past['A cisa'].parts['2026 first half'].A1[0]|da}} and {{past['A cisa'].parts['2026 second half'].A1[0]|da}}. All point upwards, and none is clear alone.

## Part B: the tested agent, 19 September to 12 December 2026

{{past['B cisa'].cases|i}} cases for gpt-6-luna, all after its knowledge cutoff. Cost: 2.7 cents.

| Order | AUC, CISA's list ({{past['B cisa'].attacked}} attacks) | AUC, wider list ({{past['B wide'].attacked}}) |
|---|---:|---:|
| CVSS | {{past['B cisa'].auc.CVSS[0]|a}} | {{past['B wide'].auc.CVSS[0]|a}} |
| Ranking model alone | {{past['B cisa'].auc['ranking model alone'][0]|a}} | {{past['B wide'].auc['ranking model alone'][0]|a}} |
| Agent, reads the record | {{past['B cisa'].auc['reads the record'][0]|a}} | {{past['B wide'].auc['reads the record'][0]|a}} |
| **B1** Agent minus ranking model | **{{past['B cisa'].A1[0]|da}}** ({{past['B cisa'].A1|cida}}) | **{{past['B wide'].A1[0]|da}}** ({{past['B wide'].A1|cida}}) |

- **On CISA's list, help was not shown.** The agent had {{past['B cisa'].caught['reads the record']|g}} attacks in its top third, the ranking model {{past['B cisa'].caught['ranking model alone']|g}}.
- **On the wider list it was shown,** with {{past['B wide'].caught['reads the record']|g}} against {{past['B wide'].caught['ranking model alone']|g}}. Without records that already spoke of attacks, that interval includes zero.

## Both periods of the tested agent together

Put together afterwards, so this is a summary and not a test. Of the {{luna.cisa.attacked}} later attacks in the studied groups from May to December 2026 (CISA's list), the ranking model caught {{luna.cisa.model|g}} within the budget and the agent {{luna.cisa.agent|g}}. That is {{luna.cisa.gain[0]|pt}} points ({{luna.cisa.gain|cipt}}). With the wider list it is {{luna.wide.model|g}} and {{luna.wide.agent|g}} of {{luna.wide.attacked}} ({{luna.wide.gain[0]|pt}}, {{luna.wide.gain|cipt}}). Most of the gain comes from the first period: {{luna.cisa.test1[0]|g}} to {{luna.cisa.test1[1]|g}} there, {{luna.cisa.later[0]|g}} to {{luna.cisa.later[1]|g}} in the second.

## Limits

- The studied group is where the ranking model is already confident, so there is less room to improve.
- The two models differ in size, age and period. We can't say which of these explains the smaller gain in part A.
- Only a sample of the cases that were not attacked is used, so these are not real-world rates.
- Part of the second period had been seen before: 38 attacked and 276 other cases in the vendor page test.
