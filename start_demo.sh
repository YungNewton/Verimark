#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export APP_DEMO_MODE=1
export APP_DB_PATH="${APP_DB_PATH:-./data/verimark-demo.sqlite3}"
python -m app.seed_demo --allow-demo
printf '\nVeriMark demo running at http://127.0.0.1:8000\n'
printf 'Demo login: admin@verimark.edu / DemoPass!2026\n\n'
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
