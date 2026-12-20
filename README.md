# Knowing When to Look

**When a software weakness becomes public, is the available information enough to decide whether it is urgent, or should an AI agent look further first?**

About 400 new weaknesses are published every day and attackers use roughly 1 in 600. This project ranks them on their first day, using only what was public that day, and tests the ranking against attacks confirmed later by CISA.

[Open the live page](https://hxrikumar.github.io/knowing-when-to-look/) · [Agent test rules](agent/AGENT_RULES.md) · [Model comparison rules](models/MODEL_RULES.md)

![How the system works](docs/architecture.svg)

## Results

<!-- RESULTS -->
Share of later attacks found when only 5% of each week's weaknesses can be checked. 116,709 weaknesses, January 2025 to September 2026, 191 of them attacked 2 to 90 days after publication.

| Method | Attacks found | 95% interval |
|---|---:|---:|
| EPSS, first forecast | 25.7% | 18.5 to 32.7 |
| CVSS | 39.1% | 31.4 to 47.6 |
| First model (text and logistic regression) | 57.1% | 48.1 to 66.0 |

After 15 April 2026, when NIST stopped adding detail to most records, the first model only ties with CVSS: 47.7% against 46.4%, on 65 attacks.
<!-- /RESULTS -->

## How the test stays honest

- Records are rebuilt from the official change history, exactly as they looked at the end of their first day.
- Every quarter is predicted by a model trained only on older cases whose outcome was already known.
- The LLM is tested only on weaknesses published after its knowledge cutoff.
- The agent's evidence tools return only what was known on the decision day. Tests check this.
- Rules are written before results: [pilot](pilot/PILOT_RULES.md), [models](models/MODEL_RULES.md), [agent](agent/AGENT_RULES.md).

## Run it

You need Python 3.12 or newer. The live page also opens without any setup.

```bash
git clone https://github.com/HXRIkumar/knowing-when-to-look && cd knowing-when-to-look
mkdir -p live/data && gh release download data-v1 -D live/data
./live/run.sh
```

The agent needs an OpenAI key in `.env` as `OPENAI_API_KEY=...`. Spending stops at $0.95.

```bash
python -m venv .venv && .venv/bin/pip install -r live/requirements.txt -r agent/requirements.txt pytest
.venv/bin/python -m pytest agent/tests
.venv/bin/python agent/live.py 2026-12-19
```

## What is in the repository

| Folder | Contents |
|---|---|
| `live/` | Daily download, scoring, dated prediction ledger and the review page |
| `agent/` | The evidence agent, its tests and its evaluation |
| `models/` | Comparison of stronger ranking models |
| `pilot/` | The first study, with its rules and raw results |

The agent's model client, spending cap, saved responses and input guards come from [Switchboard](https://github.com/HXRIkumar/switchboard). The idea of checking every claim against its source also follows [Loopwise](https://github.com/HXRIkumar/loopwise).

## Limits

- CISA's list doesn't contain every attack.
- EPSS predicts a wider range of activity than this list, so this is not a full judgement of EPSS.
- Few weaknesses are attacked, so the intervals are wide.
- The agent doesn't open vendor web pages yet.

## Closest work

- AlBedah, Gashi and Howe, *Vulnerability Metadata Availability Gap*, ISSRE 2026. Shows how little detail exists at publication and how EPSS behaves then.
- *ThreatLens*, CIKM 2026, [arXiv:2608.22306](https://arxiv.org/abs/2608.22306). Ranks high-priority CVEs with evidence on a sampled pool.
- *Ties at the Top*, [arXiv:2611.24983](https://arxiv.org/abs/2611.24983). Compares CVSS and EPSS at a fixed budget.

Data: CVE Program, CISA KEV, FIRST EPSS. Code: MIT.
