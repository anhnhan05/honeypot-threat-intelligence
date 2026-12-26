import argparse
import json
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path
from uuid import uuid5, NAMESPACE_URL

from pymisp import PyMISP, MISPEvent

parser = argparse.ArgumentParser()
parser.add_argument("--insecure-local", action="store_true")
args = parser.parse_args()

PROJECT_DIR = Path(__file__).resolve().parents[1]
PROCESSED_DIR = PROJECT_DIR / "data" / "processed"

MISP_URL = "http://localhost:8080"

summary = json.loads(
    (PROCESSED_DIR / "cloud-summary.json").read_text()
)

collection_start = summary["collection_start"]

event_uuid = str(
    uuid5(
        NAMESPACE_URL,
        "cowrie-azure-collection:" + collection_start
    )
)

api_key = getpass("Enter your MISP API key: ")

misp = PyMISP(
    MISP_URL,
    api_key,
    ssl=not args.insecure_local
)

results = misp.search(
    controller="events",
    uuid=event_uuid,
    pythonify=True
)

if not isinstance(results, list):
    raise SystemExit("MISP search failed. Check API access.")

export = {
    "exported_at": datetime.now(timezone.utc).isoformat(),
    "collection_start": collection_start,
    "event_uuid": event_uuid,
    "status": "event_not_found",
    "indicator_count": 0,
    "indicators": []
}

matches = [
    event for event in results
    if isinstance(event, MISPEvent)
    and str(event.uuid) == event_uuid
]

if matches:
    event = misp.get_event(event_uuid, pythonify=True)

    if not isinstance(event, MISPEvent):
        raise SystemExit("Unable to retrieve MISP event.")

    if str(event.distribution) != "0" or event.published:
        raise SystemExit("Expected a private, unpublished event.")

    indicators = []

    for attribute in event.attributes:
        if attribute.type != "ip-src":
            continue

        if getattr(attribute, "deleted", False):
            continue

        indicators.append({
            "type": attribute.type,
            "value": attribute.value,
            "category": attribute.category,
            "to_ids": attribute.to_ids,
            "comment": attribute.comment
        })

    export.update({
        "status": "exported",
        "event_id": str(event.id),
        "event_name": event.info,
        "indicator_count": len(indicators),
        "indicators": indicators
    })

output = PROCESSED_DIR / "misp-export.json"

output.write_text(json.dumps(export, indent=4))

print("MISP export status:", export["status"])
print("Exported indicators:", export["indicator_count"])
print("Saved to:", output)
