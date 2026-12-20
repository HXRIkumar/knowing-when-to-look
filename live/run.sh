#!/bin/sh
# Once a day, after 05:30 IST (when the UTC day ends). First run creates the Python environment.
cd "$(dirname "$0")" || exit 1
[ -d .venv ] || { python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt; } || exit 1
[ -f data/model.joblib ] || .venv/bin/python -W ignore train.py || exit 1
.venv/bin/python -W ignore daily.py "$@" && open index.html
