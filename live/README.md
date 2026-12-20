# Live page: which new weaknesses should we check first?

Open `index.html`. It works without internet.

To update it, run `./run.sh` once a day after 05:30 IST, when the UTC day ends. The first run takes longer because it installs the Python packages.

| File | What it does |
|---|---|
| `daily.py` | Downloads the day's new CVEs, scores them, saves the ledger and rebuilds the page |
| `train.py` | Trains the model on weaknesses at least 91 days old |
| `common.py` | Turns a CVE record into the numbers the model uses |
| `test_live.py` | Checks that live scores match the pilot that gave the 57% result |
| `ledger/` | One file per finished day, never overwritten, with a checksum in `SHA256SUMS` |
| `data/snap.parquet` | First-day, day-7 and day-30 records rebuilt from the official history |

## Say this honestly
- The score comes from a simple text model (TF-IDF and logistic regression). There is no LLM or agent yet.
- "Look deeper" means at least two of six checklist items are missing. This rule has not been tested.
- The page picks 5% of each day. The 57% result was measured picking 5% of each week.
- Days scored late are marked as a replay. They are not live predictions.
- Live downloads use the record as it looks when you run the script, so run it soon after the day ends.
- Checksums on your own laptop do not prove the date to others. Pushing the ledger to GitHub every day will.
