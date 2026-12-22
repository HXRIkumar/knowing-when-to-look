# Agent test results

Run once on 20 December 2026 under [AGENT_RULES.md](AGENT_RULES.md). 43,307 vulnerabilities published from 19 May to 18 September 2026, after the LLM's knowledge cutoff. 60 were attacked 2 to 90 days later. Each method may pick 5% per week. The test used 13,012 LLM calls and cost 56 cents.

| Method | Attacks found | 95% interval | Against the ranking model |
|---|---:|---:|---:|
| EPSS, first forecast | 25.0% | 11.5 to 40.0 | −21.7 |
| CVSS | 46.9% | 34.0 to 61.0 | +0.3 |
| Ranking model alone | 46.7% | 32.1 to 62.1 | |
| **Main version:** LLM always gets the extra evidence | 53.3% | 37.7 to 69.8 | +6.7 (0.0 to 15.9) |
| LLM reads the record only | 61.7% | 46.8 to 76.7 | +15.0 (5.3 to 25.8) |
| **Looks only when needed** | **63.3%** | 48.4 to 78.4 | **+16.7 (6.7 to 27.8)** |

## What this means

- **The main version missed its target.** We asked for at least 10 points with an interval above zero. It gained 6.7, with an interval touching zero.
- **The version that looks only when needed passed.** It was fixed before the test as the second version. It also beat CVSS by 16.4 points (1.3 to 31.4).
- **More information made the agent worse.** Always adding evidence lost 10.0 points against looking only when needed (3.3 to 17.9). Most evidence says "few similar cases were attacked", which pulls down the risk of cases that really were attacked.
- **Most of the gain comes from the LLM reading the record.** Looking for evidence in 23% of cases added only 1.7 points over never looking (0.0 to 5.7). We can't yet claim that looking helps. A later test of [reading the vendor's own page](ADVISORY_RESULTS.md) didn't settle it either. An [analysis of both tests](SUFFICIENCY_RESULTS.md) found no evidence that the agent picks the right cases to look at.

## Checks made after the result

Full output: [robustness.txt](results/robustness.txt)

- Without the 35 records that already mention attacks: 63.8% against 46.6% for the ranking model.
- One case per company and day: 68.0% against 52.0%.
- Budgets of 2%, 3% and 10%: the agent stays ahead each time.
- The agent found 11 attacks the ranking model missed and lost 1.
- **The gain is uneven.** It is large in June (66.7% against 33.3%) and absent in July (64.3% for both).
- 42 of 13,014 quotes were not exact and were removed by code.

## A bigger LLM

On 539 cases after June 2026 (39 attacked), GPT-6.1 Terra separated attacked cases slightly better than GPT-6 Luna when both read the record: AUC 0.892 against 0.851. The interval of the difference includes zero (−0.003 to 0.086), and Terra costs ten times more, so Luna stays.

## Limits

- 60 attacked cases from 40 companies is a small number, so the intervals are wide.
- The agent can only re-order the 15% the ranking model passes on. 45 of the 60 attacked cases were in that group, so 75% is its ceiling.
- The knowledge cutoff is the provider's own statement.
- One run with one small model. The next test is the live ledger, which nobody can have seen.
