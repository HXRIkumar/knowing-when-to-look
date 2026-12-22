# Rules for the check with a wider list of attacks

Written on 22 December 2026, before any method was scored with this list.

**Why.** All our results rest on one list of attacks, CISA's, and test 1 had only 60 of them. That leaves two doubts: the intervals are wide, and the agent may only predict what CISA chooses to list.

**Question.** Does the main result of test 1 hold when attacks reported by others count too?

- **Wider list.** A CVE counts as attacked if at least one of four catalogues reports it as confirmed: CISA, ENISA with the EU's national teams, the Shadowserver Foundation's honeypots, and CIRCL. Source: the open catalogue interface of CIRCL's Vulnerability-Lookup, downloaded on 22 December 2026. The earliest date in the four is used.
- **Left out: Previdian.** It is the largest catalogue, but its terms don't clearly allow this use, and its feed doesn't say which entries rest on its own observation.
- **Outcome.** First reported 2 to 90 days after publication, as before. Cases reported earlier are left out.
- **Same cases, same answers.** Test 1, 19 May to 18 September 2026. The recorded answers and orders are used unchanged. No new AI calls.

## Measures

1. **Main:** share of later attacks found with a 5% weekly budget, agent that looks when needed minus the ranking model alone. **The result holds** if the interval is wholly above zero.
2. **New attacks only:** the same, only for attacks that were not in the outcome of test 1. No test here has used them, so they are the most independent check. They are few, so we report the direction and the interval and set no target.
3. Never and always looking against the ranking model, and looking when needed against both.
4. Attacked cases that looking moved into or out of the top third.
5. The ranking model against CVSS and EPSS, January 2025 to September 2026.

95% intervals from 4,000 resamples of companies (seed 0), as in the tests.

## Known before starting

- The results with CISA's list, and the counts with the wider list: 86 later attacks in test 1, 58 of them in the studied group. 55 are among the original 60. The other 5 were reported earlier elsewhere.
- **A honeypot sees attempts, not victims.** Shadowserver reports attacks aimed at its sensors. This is weaker evidence than CISA's, and it favours flaws that can be attacked over the internet without a login.
- The ranking model learned from CISA's list, and the agent was asked about CISA's list. Neither was built for the wider one.
- This is a check made after the test. It can weaken or support the result. It is not a new test on new cases.
