# Pilot

The rules in PILOT_RULES.md were written before any score was computed. main.txt is the strict result. provisional-nvd-version.txt is an earlier run on today's NVD text and is kept only for comparison.

## Read this before quoting numbers

- The answer key is the date a CVE was added to CISA KEV. The real attack may have started earlier.
- "Attacked later" means added to KEV 2 to 90 days after publication.
- The 5% is taken from each calendar week, so a vulnerability is compared with others from the same week. It is the same for every method.
- EPSS uses the first score it ever published for each CVE.
- In the waiting test, the day 7 and day 30 models had fewer attacked cases to learn from. Part of their drop may come from that.
- policy.txt: the best split of the budget was to spend all of it on day 0. Chosen on past data only, waiting caught 71 of 138 and acting at once caught 75.
- The chart's NIST line is how many CVEs carry a NIST score today. Recent quarters could still rise.
- The model is TF-IDF text plus simple fields with logistic regression. Nothing was tuned on the test period.

## Run it again

Needs about 8 GB of disk. Python 3.12 with numpy, pandas, pyarrow, scikit-learn, scipy and matplotlib.

1. `mkdir -p data/epss B` and `python code/dl.py data`
2. `git clone --bare https://github.com/CVEProject/cvelistV5.git data/cvelist.git`
3. Save [CISA's KEV file](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) as `B/kev.json`
4. `python code/extract.py data/cvelist.git B/snap.parquet`
5. `python code/epss_reduce.py data/epss B/epss.parquet`
6. `python code/pilot.py B`, then `python code/checks.py B` and `python code/policy.py B`
