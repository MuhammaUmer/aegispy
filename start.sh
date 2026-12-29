#!/usr/bin/env bash
# Demo-safe start: deps only if missing, no LangGraph, wait-for-health
# then open browser (launch.py). Second run is fast and offline.
set -e
cd "$(dirname "$0")"
echo "AegisPy demo system - local Python core"
if [ ! -d .venv ]; then
  echo "Creating virtual environment (first time only)"
  python3 -m venv .venv
fi
if ! .venv/bin/python -c "import cryptography, pydantic" 2>/dev/null; then
  echo "Installing cryptography and pydantic (first time only)"
  .venv/bin/python -m pip install cryptography pydantic
fi
export PYTHONPATH="$PWD/src"
exec .venv/bin/python launch.py
