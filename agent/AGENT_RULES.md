# Rules for testing the agent

Written on 20 December 2026, before the agent was scored on the test period.

**Question.** With the same 5% weekly budget, does an agent that can look for more evidence catch more later attacks than the simple model?

- **Test period:** 19 May to 18 September 2026. The LLM, gpt-6-luna, has a knowledge cutoff of 18 May 2026, so it can't remember these cases. There are 43,307 vulnerabilities and 60 of them were attacked 2 to 90 days later.
- **Practice period:** 1 January to 14 April 2026, used to fix the prompt and the way scores are combined. The LLM may remember these cases, so practice results are never reported as evidence.
- **Two stages.** The ranking model picks the top 15% of each week. The agent studies only those and re-orders them. Everything else keeps its place below them. All vulnerabilities of the test period are counted, with no sampling.
- **Evidence.** The agent sees the first-day record. It can ask for the company's attack history, similar older cases, the company's other vulnerabilities that day and the first EPSS forecast, each exactly as known on that day. It can't open web pages in the test, because a page archived early is itself a sign of a famous vulnerability.
- **Compared:** CVSS, EPSS, ranking model alone, LLM with the record only, LLM with all evidence always, and the agent that decides for itself when to look.
- **Success:** at least 10 points above the pilot's simple model, with an interval above zero. Otherwise we report that it did not work.
- **Run once.** The prompt and the combination rule are fixed before the test run, and the test run isn't repeated with a changed prompt.
- **Cost:** under $1 in total, enforced in code.

## Fixed after practice, before the test run

Practice used 523 cases (23 attacked) and cost under 5 cents. The prompt was not changed afterwards.

- **Main score:** average of two positions inside the week's top 15%: the ranking model's and the agent's risk with evidence.
- **Saving effort:** a second version looks for evidence only when the risk from the record alone is 20 or more. Otherwise it keeps half of the record risk. In practice this looked at 12% of cases.
- **Ranking model:** the one chosen on 2025 data under `models/MODEL_RULES.md`. The pilot's logistic regression with the same agent is also reported.
- Ties are resolved by expected value, as in the pilot.
