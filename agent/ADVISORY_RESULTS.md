# Does reading the vendor's advisory help?

**Not shown.** Run once on 20 December 2026 under [ADVISORY_RULES.md](ADVISORY_RULES.md), on vulnerabilities published from 19 September to 12 December 2026. Cost: 4.6 cents.

We compared the same LLM, with the same instructions, with and without the page, on 290 cases whose page could be read exactly as it stood on day one. 14 of them were attacked later.

| Order | AUC, record only | AUC, record and page | Difference (95% interval) |
|---|---:|---:|---:|
| **Final order (main measure)** | 0.863 | 0.891 | **+0.028 (−0.007 to +0.080)** |
| LLM alone | 0.847 | 0.890 | +0.043 (−0.010 to +0.109) |
| Page read only when the first risk is 20 or more | 0.818 | 0.819 | +0.001 (−0.001 to +0.003) |

AUC is the chance that a later attack is placed above another case. 0.5 is guessing, 1 is perfect.

## What this means

- **The direction is positive, but it may be chance.** The interval includes zero, so the test missed its own target.
- **No extra attack was caught.** With or without the page, 11 of the 14 were in the top third. The ranking model alone had 12.
- **Reading only when the first risk is 20 or more changed almost nothing.** 37 of the 290 cases reached that level.
- **The past can't settle this question.** For 24 of the 38 later attacks, no page could be proven to say the same on day one. Vendors had edited it, or it carries no reliable edit date.
- **Today's copy of a page is unsafe for such tests.** The Siemens page for CVE-2026-110936 appeared on 15 October 2026. Four days later Siemens added a link about active attacks. A test that reads the current page would hand the agent the answer.

## What we do now

Since 19 December 2026, `read.py` opens the pages for every studied vulnerability each day and keeps them, with a fingerprint and the time in `live/ledger/pages-*.csv`. Any public vendor page counts there, because it is read on the day. When enough of these cases have been attacked, the same comparison can be repeated. Until then, the new risk is shown on the live page but doesn't change the order.

## Other checks

- Four of the 290 pages already spoke of attacks, and all four were attacked later. Without them the difference is +0.037 (−0.012 to +0.105).
- 15 of 580 quotes were not exact and were not counted as valid.
- The report first crashed on a column name, after the answers were saved and before any score was shown. It was fixed and rerun on the saved answers.
- In this group many attacks were already ranked high by the model alone (AUC 0.805), which leaves little room to improve.

Case list and scores: [advisory.csv](results/advisory.csv). Full output, from the replay: [advisory.txt](results/advisory.txt). Page texts belong to the vendors and are not published here.
