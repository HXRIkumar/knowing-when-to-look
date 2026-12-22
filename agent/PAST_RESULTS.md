# The past test: predict with the outcome hidden, then look

Run once on 22 December 2026 under [PAST_RULES.md](PAST_RULES.md). The answers were published on GitHub before the outcomes were opened: part B in commit `7966e63` at 06:54 IST, part A in commit `6a8f0ed` at 08:13 IST. The part A answers come from a [public run](https://github.com/HXRIkumar/knowing-when-to-look/actions/runs/50944928557) on GitHub's machines.

**In short**

- **Looking further made the order worse.** This is the clearest result, on 189 to 259 attacks over two years, with a model that can't know any of them.
- **Reading the record was not shown to help the older model.** It helped the tested agent on the wider list of attacks, but not provably on CISA's list alone.
- **Neither way of choosing where to look helped.**

## Part A: two years, a model from September 2024

789 cases from January 2025 to 12 December 2026, 189 of them attacked later by CISA's list. With the wider list, 859 cases and 259 attacks. All numbers are for the studied group, the ranking model's top 15%.

| Order | AUC, CISA's list | AUC, wider list |
|---|---:|---:|
| EPSS, first forecast | 0.528 | 0.536 |
| CVSS | 0.693 | 0.710 |
| Ranking model alone | 0.766 | 0.739 |
| Agent, reads the record | 0.777 | 0.765 |
| Agent, always looks further | 0.741 | 0.708 |

| Question | CISA's list (main) | Wider list | Verdict |
|---|---:|---:|---|
| **A1** Does reading the record help? | +0.011 (−0.031 to +0.059) | +0.026 (−0.015 to +0.072) | Not shown |
| **A2** Does looking help where the agent chooses to? | −0.011 (−0.031 to +0.006) | −0.023 (−0.040 to −0.006) | Not shown. Worse on the wider list |
| **A3** Does looking help near the edge? | −0.036 (−0.072 to −0.000) | −0.058 (−0.090 to −0.026) | No. Worse on both |
| Always looking, minus never | −0.035 (−0.072 to −0.000) | −0.057 (−0.089 to −0.025) | Worse on both |

- **The evidence moved more attacked cases out of the top third than in:** 23 out and 16 in by CISA's list, 36 and 22 by the wider one.
- **On CISA's list the harm is only just clear.** The interval ends at zero. It includes zero without records that already spoke of attacks (−0.033, −0.072 to +0.006) and outside the period of test 1 (−0.020, −0.053 to +0.014). On the wider list it stays clear in both checks (−0.058 and −0.053).
- **A2 and A3 say little about choosing.** This model gives high risks, so the rule fixed in advance looks at 97.2% of the cases. Both rules are then almost the same as always looking, and the rule for A3 can't be judged separately.
- **A1 in each half-year** (CISA's list): +0.033, +0.012, +0.024 and +0.017. All point upwards, and none is clear alone.

## Part B: the tested agent, 19 September to 12 December 2026

1,038 cases for gpt-6-luna, all after its knowledge cutoff. Cost: 2.7 cents.

| Order | AUC, CISA's list (38 attacks) | AUC, wider list (42) |
|---|---:|---:|
| CVSS | 0.718 | 0.733 |
| Ranking model alone | 0.722 | 0.696 |
| Agent, reads the record | 0.767 | 0.774 |
| **B1** Agent minus ranking model | **+0.045** (−0.011 to +0.112) | **+0.078** (+0.010 to +0.157) |

- **On CISA's list, help was not shown.** The agent had 28 attacks in its top third, the ranking model 27.
- **On the wider list it was shown,** with 31 against 28. Without records that already spoke of attacks, that interval includes zero.

## Both periods of the tested agent together

Put together afterwards, so this is a summary and not a test. Of the 83 later attacks in the studied groups from May to December 2026 (CISA's list), the ranking model caught 55 within the budget and the agent 65. That is +12.0 points (+3.5 to +21.2). With the wider list it is 59 and 76 of 100 (+17.0, +8.1 to +26.2). Most of the gain comes from the first period: 28 to 37 there, 27 to 28 in the second.

## Limits

- The studied group is where the ranking model is already confident, so there is less room to improve.
- The two models differ in size, age and period. We can't say which of these explains the smaller gain in part A.
- Only a sample of the cases that were not attacked is used, so these are not real-world rates.
- Part of the second period had been seen before: 38 attacked and 276 other cases in the vendor page test.
