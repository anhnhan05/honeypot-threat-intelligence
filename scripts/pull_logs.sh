#!/bin/bash
set -euo pipefail
umask 077

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUTPUT_DIR="$PROJECT_DIR/data/raw/cloud"

source "$PROJECT_DIR/config.local.sh"

mkdir -p "$OUTPUT_DIR"

TIMESTAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUTPUT="$OUTPUT_DIR/cowrie-$TIMESTAMP.jsonl"

ssh -T \
    -p "$SSH_PORT" \
    -o BatchMode=yes \
    -o IdentitiesOnly=yes \
    -i "$SSH_KEY" \
    "$VM_USER@$VM_IP" \
    'sudo -n docker exec -i cowrie-cloud /cowrie/cowrie-env/bin/python3 -' \
    > "$OUTPUT.part" <<'PY'
from pathlib import Path
import gzip
import sys

directory = Path("/cowrie/cowrie-git/var/log/cowrie")
current = directory / "cowrie.json"

files = sorted(
    p for p in directory.glob("cowrie.json*")
    if p.is_file() and p != current
)

if current.is_file():
    files.append(current)

if not files:
    raise SystemExit("No Cowrie logs found")

for path in files:
    if path.suffix == ".gz":
        source = gzip.open(path, "rb")
    else:
        source = path.open("rb")

    with source:
        for line in source:
            if line.endswith(b"\n"):
                sys.stdout.buffer.write(line)
PY

mv "$OUTPUT.part" "$OUTPUT"

echo "Logs saved to: $OUTPUT"
echo "Total records: $(wc -l < "$OUTPUT")"
