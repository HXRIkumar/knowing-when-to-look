# Knowing When to Look

**A security team can handle only a few new software weaknesses a day. Should it decide on the first day, or keep watching and act when evidence appears?**

Watching wins. I replayed 68,358 weaknesses published in 2026 day by day, using only what was public on each day. With the same 5% budget, **act or watch caught 70.2% of attacks before CISA confirmed them, against 55.3%** for my best first-day model, 41.5% for CVSS and 31.9% for daily EPSS. The rules, code and data were published before the test, and it ran once.

![Attacks caught by budget](paper/figures/budget.svg)

[Read the paper](paper/ACT-OR-WATCH.md) ([PDF](paper/Act-or-Watch.pdf)) · [Test rules](watch/RULES.md) · [All results](watch/results/test-2026.txt) · [Live page](https://hxrikumar.github.io/knowing-when-to-look/) · [Earlier paper on the AI agent](paper/PAPER.md)

## Main result

- **+14.9 points over the first-day model** (95% interval 5.1 to 25.6), on 94 attacks. It caught 16 that the first-day model missed and missed 2 that it caught.
- **The gain comes from watching.** The same model without watching caught 54.3%.
- **Less work for the same protection.** With 2% of the daily volume it caught 56.4%, about what the first-day model needs 5% for.
- **What limits the rest is missing information.** When an exploit was public before the attack was confirmed, it caught 50 of 54 attacks. When none was, 16 of 40. This split was made after the test, and 2025 shows the same pattern (55 of 60, and 19 of 37).
- **What it doesn't show.** A simple rule that also watches, "scanner template or Metasploit first", comes close (63.8%), and the lead over it isn't proven at this budget. On attacks that only other lists contain, act or watch isn't better than simple rules or daily EPSS. A language model on top added 3.3 points, which isn't proven either.

## How it works

Every day, each weakness from the last 90 days gets a new risk from its first-day rank and the evidence so far: exploit code, a scanner template, a Metasploit module or a note by CISA's analysts. The day's budget goes to the highest. Each signal is dated by when it became public, using the public git history of its source.

```bash
live/.venv/bin/python watch/evaluate.py again    # repeats the 2026 test from the published data, about 2 minutes
```

## The earlier study: an AI agent on the first day

The project began with a different question: is first-day information enough, or should an AI agent look further on that day? The answer was mostly no gain from looking further, which led to the idea of looking again *later*.

![How the system works](docs/architecture.svg)

### Results of the earlier study

<!-- RESULTS -->
**With the agent.** 43,307 weaknesses published from 19 May to 18 September 2026, after the LLM's knowledge cutoff. 60 were attacked 2 to 90 days later. Each method may pick 5% per week.

| Method | Attacks found | 95% interval |
|---|---:|---:|
| EPSS, first forecast | 25.0% | 11.5 to 40.0 |
| CVSS | 46.9% | 34.0 to 61.0 |
| Ranking model alone | 46.7% | 32.1 to 62.1 |
| Agent that always gets extra evidence (main version) | 53.3% | 37.7 to 69.8 |
| **Agent that looks only when needed** | **63.3%** | 48.4 to 78.4 |

- Looking only when needed beat the ranking model by 16.7 points (6.7 to 27.8) and CVSS by 16.4 (1.3 to 31.4).
- The main version missed its 10-point target. Always adding evidence cost 10.0 points against looking only when needed.
- Most of the gain comes from the LLM reading the record. Looking for evidence added 1.7 points (0.0 to 5.7), which is not proof that it helps.
- [Full results, checks and limits](agent/RESULTS.md). The test cost 56 cents.

**Reading the vendor's page.** On 290 newer cases, 14 of them attacked later, adding the vendor's own page raised the AUC from 0.863 to 0.891. The interval of the difference includes zero (−0.007 to +0.080), so this is [not proof that it helps](agent/ADVISORY_RESULTS.md). The agent now saves these pages every day, so a larger test is possible.

**Does the agent know when to look? Not shown.** In [an analysis made after both tests](agent/SUFFICIENCY_RESULTS.md), its rule was not measurably better than random reading at finding the decisions that looking would change (precision 14.2% against 12.9%, and 16.2% against 13.1%). Looking when needed beat always looking mostly by leaving cases alone.

**The gain holds on attacks from other sources.** Counting attacks reported by ENISA, Shadowserver or CIRCL as well (86 instead of 60), the agent beats the ranking model by 17.4 points (8.7 to 26.8). On the 31 attacks no test had used, it leads by 22.6 (9.7 to 35.7), but is not shown to beat CVSS or EPSS there. [Results](agent/WIDER_RESULTS.md), [rules](agent/WIDER_RULES.md).

**A test on two years of the past, with the outcomes hidden.** We used an open model published in September 2024, which can't know later attacks, and put its answers on GitHub before opening the outcomes.

- **Looking further made the order worse:** −0.035 AUC (−0.072 to −0.000) on 189 attacks, and −0.057 (−0.089 to −0.025) on a wider list of 259.
- Reading the record was not shown to help that older model (+0.011, −0.031 to +0.059).
- For the tested agent, on 1,038 newer cases, it was shown on the wider list (+0.078, +0.010 to +0.157) but not on CISA's list alone (+0.045, −0.011 to +0.112).
- Over both of its periods, the agent caught 65 of 83 attacks it could reach, the ranking model 55. Most of that gain comes from the first period.
- [Results](agent/PAST_RESULTS.md), [rules](agent/PAST_RULES.md), [public run](https://github.com/HXRIkumar/knowing-when-to-look/actions/runs/50944928557).

**Also planned: a test on the future.** The [rules and code](agent/FORWARD_RULES.md) for vulnerabilities published from 19 December 2026 to 31 January 2027 are fixed. It runs once, after 1 March 2027.

**Ranking alone.** 116,709 weaknesses from January 2025 to September 2026, 191 attacked later: EPSS 25.7%, CVSS 39.1%, our model 57.1% (48.1 to 66.0).

**Bigger ranking models did worse.** On 2025 data, used to choose, logistic regression found 59.8%, embeddings 47.4%, boosted trees 42.3% and a fine-tuned security language model 27.3%. The order held on 2026 data: [all.txt](models/results/all.txt).
<!-- /RESULTS -->

## How the test stays honest

- Records are rebuilt from the official change history, exactly as they looked at the end of their first day.
- Every quarter is predicted by a model trained only on older cases whose outcome was already known.
- The LLM is tested only on weaknesses published after its knowledge cutoff.
- The agent's evidence tools return only what was known on the decision day. Tests check this.
- In tests, a vendor page counts only if we can prove what it said on day one. One Siemens page got a note about active attacks four days later.
- Rules are written before results: [pilot](pilot/PILOT_RULES.md), [models](models/MODEL_RULES.md), [agent](agent/AGENT_RULES.md), [vendor pages](agent/ADVISORY_RULES.md), [sufficiency analysis](agent/SUFFICIENCY_RULES.md), [past test](agent/PAST_RULES.md), [forward test](agent/FORWARD_RULES.md).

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
.venv/bin/python -m pytest agent/tests watch/tests
.venv/bin/python agent/live.py 2026-12-19
.venv/bin/python agent/read.py 2026-12-19   # only works on the day after
```

Rebuild every number, table and chart in the paper, or check that they match. No AI calls:

```bash
./paper/build.sh
./paper/build.sh --check
```

Save the vendor pages every day at 06:00 (macOS), see missed days, or stop:

```bash
./live/schedule.sh install
./live/schedule.sh status
./live/schedule.sh remove
```

## What is in the repository

| Folder | Contents |
|---|---|
| `watch/` | Act or watch: the simulation, its rules, data and results |
| `live/` | Daily download, scoring, dated prediction ledger and the review page |
| `agent/` | The evidence agent, its tests and its evaluation |
| `paper/` | Both paper drafts, their data and the command that rebuilds it |
| `models/` | Comparison of stronger ranking models |
| `pilot/` | The first study, with its rules and raw results |

The agent's model client, spending cap, saved responses and input guards come from [Switchboard](https://github.com/HXRIkumar/switchboard). The idea of checking every claim against its source also follows [Loopwise](https://github.com/HXRIkumar/loopwise).

## Limits

- No list contains every attack. The main tests use CISA's.
- EPSS predicts a wider range of activity than this list, so this is not a full judgement of EPSS.
- Few weaknesses are attacked, so the intervals are wide.
- The agent reads vendor pages, but this doesn't change its order until a test shows that it helps. Pages that need JavaScript or a login can't be read.

## Closest work

- AlBedah, Gashi and Howe, *Vulnerability Metadata Availability Gap*, ISSRE 2026. Shows how little detail exists at publication and how EPSS behaves then.
- *ThreatLens*, CIKM 2026, [arXiv:2608.22306](https://arxiv.org/abs/2608.22306). Ranks high-priority CVEs with evidence on a sampled pool.
- *Ties at the Top*, [arXiv:2611.24983](https://arxiv.org/abs/2611.24983). Compares CVSS and EPSS at a fixed budget.

Data: CVE Program, CISA KEV, FIRST EPSS. Code: MIT.
