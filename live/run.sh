#!/bin/sh
# Once a day, after 05:30 IST (when the UTC day ends). First run creates the Python environment.
cd "$(dirname "$0")" || exit 1
PY=.venv/bin/python
[ -d .venv ] || python3 -m venv .venv || exit 1
$PY -c "import sklearn, langgraph, openai, pydantic_settings" 2>/dev/null || $PY -m pip install -q --disable-pip-version-check -r requirements.txt -r ../agent/requirements.txt || exit 1
[ -f data/model.joblib ] || $PY -W ignore train.py || exit 1
[ $# -gt 0 ] || set -- $($PY -c "import datetime as d; t = d.datetime.now(d.timezone.utc).date(); print(t - d.timedelta(1), t)")
$PY -W ignore daily.py "$@" || exit 1
export TRIAGE_BUDGET_USD="${TRIAGE_BUDGET_USD:-0.88}"      # the rest of the $0.95 is kept for the forward test
if [ -f ../.env ]; then $PY -W ignore ../agent/live.py "$@" || echo "The agent stopped (see above). Vendor pages are still saved."; else echo "No ../.env file with an OpenAI key, so the agent was skipped."; fi
$PY -W ignore ../agent/read.py "$@"; $PY -W ignore daily.py page
[ ! -t 1 ] || open index.html 2>/dev/null || echo "Open live/index.html in your browser."
