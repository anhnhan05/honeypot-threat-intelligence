#!/bin/bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="$HOME/.venvs/honeypot-pipeline/bin/python"

cd "$PROJECT_DIR"

if [ "$#" -lt 1 ]; then
    echo "Usage: $0 TEST_IP [MISP options]"
    exit 1
fi

TEST_IP="$1"
shift

echo "===== Step 1: Download Cowrie logs ====="

bash scripts/pull_logs.sh

echo "===== Step 2: Analyze logs ====="

"$PYTHON" src/analyze_cloud.py --exclude-ip "$TEST_IP"

echo "===== Step 3: Enrich indicators ====="
"$PYTHON" src/enrich_indicators.py

echo "===== Step 4: Process MISP candidates ====="

"$PYTHON" src/import_misp.py "$@"

echo "===== Pipeline completed ====="
