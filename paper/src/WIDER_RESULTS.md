# Does the main result hold with a wider list of attacks?

**Yes.** Computed on 22 December 2026 under [WIDER_RULES.md](WIDER_RULES.md). The rules were published first, and the recorded answers were used unchanged. No new AI calls.

Test 1 counted the {{t1.attacked}} attacks on CISA's list. Here, attacks reported by ENISA, the Shadowserver Foundation's honeypots or CIRCL count too. That gives {{wide.attacked}} attacks at {{wide.companies}} companies, {{wide.new}} of them never used in any of our tests.

| Method, 5% budget | CISA's list ({{t1.attacked}}) | Wider list ({{wide.attacked}}) | New attacks only ({{wide.new}}) |
|---|---:|---:|---:|
| EPSS, first forecast | {{t1.epss[0]|p}} | {{wide.epss[0]|p}} ({{wide.epss|ci}}) | {{wide.fresh.epss[0]|p}} ({{wide.fresh.epss|ci}}) |
| CVSS | {{t1.cvss[0]|p}} | {{wide.cvss[0]|p}} ({{wide.cvss|ci}}) | {{wide.fresh.cvss[0]|p}} ({{wide.fresh.cvss|ci}}) |
| Ranking model alone | {{t1.lr[0]|p}} | {{wide.lr[0]|p}} ({{wide.lr|ci}}) | {{wide.fresh.lr[0]|p}} ({{wide.fresh.lr|ci}}) |
| Agent, always looks | {{t1.always[0]|p}} | {{wide.always[0]|p}} ({{wide.always|ci}}) | {{wide.fresh.always[0]|p}} ({{wide.fresh.always|ci}}) |
| Agent, never looks | {{t1.never[0]|p}} | {{wide.never[0]|p}} ({{wide.never|ci}}) | {{wide.fresh.never[0]|p}} ({{wide.fresh.never|ci}}) |
| **Agent, looks when needed** | **{{t1.needed[0]|p}}** | **{{wide.needed[0]|p}}** ({{wide.needed|ci}}) | **{{wide.fresh.needed[0]|p}}** ({{wide.fresh.needed|ci}}) |

## What this means

- **The result holds.** With the wider list, the agent that looks when needed beats the ranking model by {{wide.needed_lr[0]|d1}} points ({{wide.needed_lr|ci}}). This was the main measure.
- **It holds on attacks we had never used**, by {{wide.fresh.needed_lr[0]|d1}} points ({{wide.fresh.needed_lr|ci}}). The agent does not only predict what CISA lists.
- **Reading the record is what helps.** Never looking gains {{wide.never_lr[0]|d1}} points over the ranking model ({{wide.never_lr|ci}}). Looking when needed adds {{wide.needed_never[0]|d1}} to that ({{wide.needed_never|ci}}), and exactly {{wide.fresh.needed_never[0]|g}} on the new attacks.
- **Looking still did harm.** It moved {{wide.moved[0]}} attacked case into the top third and {{wide.moved[1]}} out. Always looking stays behind looking when needed by {{wide.needed_always[0]|d1}} points ({{wide.needed_always|ci}}).

## Read this too

- **On the new attacks, the agent is not shown to beat CVSS or EPSS.** It found {{wide.fresh.needed[0]|p}}, and each of them found {{wide.fresh.cvss[0]|p}}. The intervals overlap almost completely.
- **The ranking model is weak on them** ({{wide.fresh.lr[0]|p}}), probably because it learned from CISA's list. That makes it easier to beat there.
- **All methods find fewer of the new attacks**, except EPSS, which was built for a wider range of activity.
- A honeypot sees attempts, not victims, so this evidence is weaker than CISA's.
- {{wide.early}} cases reported within a day of publication are left out.
- For all vulnerabilities from January 2025 to September 2026, the ranking model finds {{wide.ranking.lr[0]|p}} of {{wide.ranking.attacked}} attacks on the wider list, CVSS {{wide.ranking.cvss[0]|p}} and EPSS {{wide.ranking.epss[0]|p}}. It stays {{wide.ranking.lr_cvss[0]|d1}} points ahead of CVSS ({{wide.ranking.lr_cvss|ci}}).
