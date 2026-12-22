# Live page: which new weaknesses should we check first?

Open `index.html`. It works without internet.

To update it, run `./run.sh` once a day after 05:30 IST, when the UTC day ends. The first run takes longer because it installs the Python packages.

| File | What it does |
|---|---|
| `daily.py` | Downloads the day's new CVEs, scores them, saves the ledger and rebuilds the page |
| `train.py` | Trains the model on weaknesses at least 91 days old |
| `common.py` | Turns a CVE record into the numbers the model uses |
| `test_live.py` | Checks that live scores match the pilot that gave the 57% result |
| `schedule.sh`, `job.sh` | Run the update every day at 06:00, with later tries at 10:00, 14:00 and 20:00 if the day isn't saved. Works in its own folder, `~/knowing-when-to-look-daily`, without an OpenAI key. Pushes only new files in `ledger/`, never page texts |
| `missed.py` | Lists saved and missed days. `python missed.py collect` brings the daily job's files into this folder |
| `ledger/` | One file per finished day for the model, the agent, the vendor pages saved and the risk after reading them, never overwritten, with a checksum in `SHA256SUMS` |
| `data/snap.parquet` | First-day, day-7 and day-30 records rebuilt from the official history |

## Say this honestly
- Vendor pages are saved only on the day after publication. A missed day can't be recovered, because vendors edit their pages.
- The risk after reading a vendor page is shown but doesn't change the order. See `../agent/ADVISORY_RESULTS.md`.
- The daily job doesn't use the AI, to keep money for the forward test. Those days show the ranking model only.
- 20 December 2026 was missed, because the job did not exist yet.
- The ranking model picks the top 15% of each day and the agent re-orders them. The page shows the best 5%. See `../agent/RESULTS.md`.
- "Look deeper" on days without the agent means at least two of six checklist items are missing. That rule has not been tested.
- The page picks 5% of each day. The tested results pick 5% of each week.
- Days scored late are marked as a replay. They are not live predictions.
- Live downloads use the record as it looks when you run the script, so run it soon after the day ends.
- Checksums on your own laptop do not prove the date to others. Pushing the ledger to GitHub every day will.
