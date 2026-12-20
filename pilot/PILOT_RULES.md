# Pilot rules, written before any score was computed (19 Dec 2026)

Question: on the day a vulnerability is made public, is the public record enough to tell whether it needs action, and what is gained or lost by waiting?

- Population: every CVE whose record first became PUBLISHED on or after 2023-09-01 in the official git history. No sampling of negatives.
- Evidence: the record as it stood at the end of its first UTC day, and 7 and 30 days later. Nothing from today's NVD.
- Positive: added to CISA KEV more than 1 day and at most 90 days after first publication. CVEs already in KEV within 1 day are counted separately and excluded from prediction.
- Test: calendar quarters from 2025Q1 to 2026Q3 (cut at 18 Sep 2026 so every CVE has 90 days of follow-up). For each quarter, train only on CVEs whose 90-day label was already known at the start of that quarter.
- Budget: 5% of the CVEs first published in the same ISO week. Also 1% and 10%. Ties are resolved in expectation.
- Baselines: EPSS (first score it ever published for the CVE, so EPSS may see slightly more than day 0), CVSS in the record, vendor history alone.
- Headline: recall of positives at 5%. 95% interval from bootstrap over vendors.
- Kill rule: if the day-0 model does not beat first-day EPSS by at least 10 percentage points of recall at 5%, or the interval of the difference includes 0, the prediction claim is dropped.
- Waiting rule: a positive counts as caught by a day-t decision only if its KEV date is later than day t.
