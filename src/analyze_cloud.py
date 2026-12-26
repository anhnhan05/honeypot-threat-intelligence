import argparse
import hashlib
import ipaddress
import json

from pathlib import Path
from datetime import datetime
from collections import Counter, defaultdict


parser = argparse.ArgumentParser()
parser.add_argument("--exclude-ip", action="append", default=[])

args = parser.parse_args()

excluded_ips = set(args.exclude_ip)

ROOT = Path(__file__).resolve().parents[1]

RAW_DIR = ROOT / "data/raw/cloud"
OUTPUT_DIR = ROOT / "data/processed"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

start = datetime.fromisoformat(
    (RAW_DIR / "collection-start-utc.txt").read_text().strip()
)

seen = set()
sessions = set()

stats = Counter()
event_counts = Counter()
ip_activity = defaultdict(Counter)
ip_times = {}

for logfile in sorted(RAW_DIR.glob("*.jsonl")):

    with logfile.open("rb") as file:

        for line in file:

            stats["total_records"] += 1

            digest = hashlib.sha256(line.strip()).hexdigest()

            if digest in seen:
                stats["duplicates"] += 1
                continue

            seen.add(digest)

            try:
                event = json.loads(line)
                timestamp = datetime.fromisoformat(event["timestamp"])
                ip = ipaddress.ip_address(event["src_ip"])
                event_type = event["eventid"]

            except (ValueError, KeyError, TypeError):
                stats["invalid_records"] += 1
                continue

            if timestamp < start:
                stats["before_collection"] += 1
                continue

            if str(ip) in excluded_ips:
                stats["controlled_tests"] += 1
                continue

            if not ip.is_global or ip.is_multicast:
                stats["non_public_ips"] += 1
                continue

            stats["live_events"] += 1

            event_counts[event_type] += 1
            ip_activity[str(ip)][event_type] += 1
            source_ip = str(ip)

            if source_ip not in ip_times:
                ip_times[source_ip] = [timestamp, timestamp]
            else:
                ip_times[source_ip][0] = min(
                    ip_times[source_ip][0], timestamp
                )

                ip_times[source_ip][1] = max(
                    ip_times[source_ip][1], timestamp
                )

            if event.get("session"):
                sessions.add((
                    event.get("sensor"),
                    event["session"]
                ))


candidates = []

for ip, activity in ip_activity.items():

    failures = activity["cowrie.login.failed"]
    commands = activity["cowrie.command.input"]

    reasons = []

    if failures >= 5:
        reasons.append("Repeated failed SSH logins")

    if commands > 0:
        reasons.append("Commands executed in honeypot session")

    if reasons:
        candidates.append({
            "type": "ip-src",
            "value": ip,
            "failed_logins": failures,
            "commands": commands,
            "reasons": reasons,
            "to_ids": False
        })

source_details = []

for ip, activity in ip_activity.items():

    source_details.append({
        "ip": ip,
        "total_events": sum(activity.values()),
        "connections": activity["cowrie.session.connect"],
        "failed_logins": activity["cowrie.login.failed"],
        "successful_logins": activity["cowrie.login.success"],
        "commands": activity["cowrie.command.input"],
        "first_seen": ip_times[ip][0].isoformat(),
        "last_seen": ip_times[ip][1].isoformat()
    })

source_details.sort(
    key=lambda item: item["connections"],
    reverse=True
)

summary = {
    "collection_start": start.isoformat(),
    "statistics": dict(stats),
    "unique_public_ips": len(ip_activity),
    "unique_sessions": len(sessions),
    "event_counts": dict(event_counts),
    "source_ips": source_details,
    "misp_candidates": len(candidates)
}

with (OUTPUT_DIR / "cloud-summary.json").open("w") as file:
    json.dump(summary, file, indent=4)

with (OUTPUT_DIR / "misp-candidates.json").open("w") as file:
    json.dump(candidates, file, indent=4)

print(json.dumps(summary, indent=4))
