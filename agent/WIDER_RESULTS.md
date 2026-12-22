# Does the main result hold with a wider list of attacks?

**Yes.** Computed on 22 December 2026 under [WIDER_RULES.md](WIDER_RULES.md). The rules were published first, and the recorded answers were used unchanged. No new AI calls.

Test 1 counted the 60 attacks on CISA's list. Here, attacks reported by ENISA, the Shadowserver Foundation's honeypots or CIRCL count too. That gives 86 attacks at 64 companies, 31 of them never used in any of our tests.

| Method, 5% budget | CISA's list (60) | Wider list (86) | New attacks only (31) |
|---|---:|---:|---:|
| EPSS, first forecast | 25.0% | 27.9% (16.5 to 39.8) | 32.3% (16.1 to 50.0) |
| CVSS | 46.9% | 42.1% (31.0 to 53.3) | 32.3% (17.3 to 50.5) |
| Ranking model alone | 46.7% | 36.0% (25.3 to 48.1) | 12.9% (3.2 to 25.0) |
| Agent, always looks | 53.3% | 47.1% (35.3 to 59.3) | 30.6% (16.1 to 45.2) |
| Agent, never looks | 61.7% | 52.3% (40.0 to 64.7) | 35.5% (19.4 to 51.6) |
| **Agent, looks when needed** | **63.3%** | **53.5%** (41.4 to 65.6) | **35.5%** (19.4 to 51.6) |

## What this means

- **The result holds.** With the wider list, the agent that looks when needed beats the ranking model by 17.4 points (8.7 to 26.8). This was the main measure.
- **It holds on attacks we had never used**, by 22.6 points (9.7 to 35.7). The agent does not only predict what CISA lists.
- **Reading the record is what helps.** Never looking gains 16.3 points over the ranking model (7.8 to 25.5). Looking when needed adds 1.2 to that (0.0 to 3.9), and exactly 0 on the new attacks.
- **Looking still did harm.** It moved 1 attacked case into the top third and 5 out. Always looking stays behind looking when needed by 6.4 points (0.6 to 12.8).

## Read this too

- **On the new attacks, the agent is not shown to beat CVSS or EPSS.** It found 35.5%, and each of them found 32.3%. The intervals overlap almost completely.
- **The ranking model is weak on them** (12.9%), probably because it learned from CISA's list. That makes it easier to beat there.
- **All methods find fewer of the new attacks**, except EPSS, which was built for a wider range of activity.
- A honeypot sees attempts, not victims, so this evidence is weaker than CISA's.
- 11 cases reported within a day of publication are left out.
- For all vulnerabilities from January 2025 to September 2026, the ranking model finds 49.2% of 299 attacks on the wider list, CVSS 37.5% and EPSS 27.8%. It stays 11.7 points ahead of CVSS (3.9 to 19.9).
