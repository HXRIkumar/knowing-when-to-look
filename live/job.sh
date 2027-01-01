#!/bin/sh
# What the daily job runs: save yesterday's pages once, then push the new ledger files. Safe to start often.
cd "$(dirname "$0")" || exit 1
PATH=/opt/homebrew/bin:/usr/local/bin:$PATH      # macOS starts this job with its own old Python first
day=$(date -u -v-1d +%F)
if [ ! -f "ledger/pages-$day.csv" ]; then
echo "=== $(date '+%F %T') saving $day"
caffeinate -i ./run.sh "$day"; echo "run.sh finished with code $?"
.venv/bin/python missed.py || osascript -e 'display notification "A day of vendor pages is missing. See live/job.log." with title "Knowing When to Look"' 2>/dev/null
fi
result=$(.venv/bin/python missed.py publish 2>&1); [ "$result" = "Nothing new to push." ] || echo "$(date '+%F %T') $result"
exit 0
