#!/bin/sh
# Rebuild every number, table and chart in the paper.   ./paper/build.sh [--check]
cd "$(dirname "$0")/.." || exit 1
PY=live/.venv/bin/python; [ -d live/.venv ] || python3 -m venv live/.venv || exit 1
$PY -c "import sklearn, langgraph, openai, pydantic_settings, markdown" 2>/dev/null || $PY -m pip install -q --disable-pip-version-check -r live/requirements.txt -r agent/requirements.txt markdown || exit 1
exec $PY -W ignore paper/build.py "$@"
