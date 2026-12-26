import json
from pathlib import Path
from datetime import datetime, timezone

PROJECT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_DIR / "data" / "processed"

summary = json.loads(
    (DATA_DIR / "cloud-summary.json").read_text()
)

misp = json.loads(
    (DATA_DIR / "misp-export.json").read_text()
)

if summary["collection_start"] != misp["collection_start"]:
    raise SystemExit("Collection dates do not match.")

events = summary.get("event_counts", {})
stats = summary.get("statistics", {})
generated = datetime.now(timezone.utc).isoformat()

report = f"""# Honeypot Threat Intelligence Report

## 1. Executive Summary

This report summarizes SSH activity observed by a
Cowrie honeypot hosted on Microsoft Azure.

Collection started: {summary["collection_start"]}
Report generated: {generated}
MISP export time: {misp["exported_at"]}

## 2. Activity Statistics

| Metric | Count |
|---|---:|
| Raw records examined | {stats.get("total_records", 0)} |
| Unique public source IPs | {summary["unique_public_ips"]} |
| Unique sessions | {summary["unique_sessions"]} |
| SSH connection events | {events.get("cowrie.session.connect", 0)} |
| Failed logins | {events.get("cowrie.login.failed", 0)} |
| Successful honeypot logins | {events.get("cowrie.login.success", 0)} |
| Commands entered | {events.get("cowrie.command.input", 0)} |
| MISP candidates | {summary["misp_candidates"]} |
| Exported MISP indicators | {misp["indicator_count"]} |

## 3. MISP Integration

Export status: {misp["status"]}

## 4. Observed Event Types

| Event Type | Count |
|---|---:|
"""

for event_type, count in sorted(events.items()):
    report += f"| {event_type} | {count} |\n"

report += "\n## 5. Findings and Limitations\n\n"

if summary["unique_public_ips"] == 0:
    report += (
        "No qualifying external source IPs were identified "
        "in the analyzed collection snapshot.\n\n"
    )

if misp["status"] != "exported":
    report += (
        "No matching MISP event was available during export. "
        "Real indicator ingestion has not yet been verified.\n\n"
    )

report += (
    "Observed source IPs are not proof of attacker identity. "
    "Successful honeypot logins do not imply a compromise "
    "of the underlying Azure VM.\n"
)

output = DATA_DIR / "threat-report.md"
output.write_text(report, encoding="utf-8")

print("Report generated successfully!")
print("Saved to:", output)
