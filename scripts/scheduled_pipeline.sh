#!/bin/bash
set -euo pipefail
umask 077

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

source "$PROJECT_DIR/config.local.sh"

LOG_DIR="$PROJECT_DIR/data/processed/scheduled-runs"

mkdir -p "$LOG_DIR"

LOG_FILE="$LOG_DIR/pipeline-$(date -u +%Y%m%dT%H%M%SZ).log"

echo "Started: $(date)" > "$LOG_FILE"

bash "$PROJECT_DIR/scripts/run_pipeline.sh" \
    "$TEST_IP" >> "$LOG_FILE" 2>&1

echo "Completed: $(date)" >> "$LOG_FILE"