#!/bin/sh
# What the daily job runs. Does nothing if yesterday's pages are already saved, so it is safe to start often.
cd "$(dirname "$0")" || exit 1
day=$(date -u -v-1d +%F)
[ -f "ledger/pages-$day.csv" ] && exit 0
echo "=== $(date '+%F %T') saving $day"
caffeinate -i ./run.sh "$day"; echo "run.sh finished with code $?"
.venv/bin/python missed.py || osascript -e 'display notification "A day of vendor pages is missing. See live/job.log." with title "Knowing When to Look"' 2>/dev/null
exit 0
