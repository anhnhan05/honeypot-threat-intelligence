import argparse
import getpass
import ipaddress
import json

from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid5, NAMESPACE_URL

from pymisp import PyMISP, MISPEvent, MISPAttribute


parser = argparse.ArgumentParser()

parser.add_argument(
    "--url",
    default="https://localhost:8443"
)

parser.add_argument(
    "--apply",
    action="store_true"
)

parser.add_argument(
    "--insecure-local",
    action="store_true"
)

args = parser.parse_args()

ROOT = Path(__file__).resolve().parents[1]

candidates_path = ROOT / "data/processed/misp-candidates.json"
summary_path = ROOT / "data/processed/cloud-summary.json"

candidates = json.loads(candidates_path.read_text())
summary = json.loads(summary_path.read_text())

valid = {}

for candidate in candidates:
    try:
        ip = ipaddress.ip_address(candidate["value"])

        if (
            candidate["type"] == "ip-src"
            and ip.is_global
            and not ip.is_multicast
        ):
            valid[str(ip)] = candidate

    except (ValueError, KeyError, TypeError):
        continue


if not valid:
    print("No candidate indicators. Nothing sent to MISP.")
    raise SystemExit(0)


collection_start = summary["collection_start"]

event_uuid = str(uuid5(
    NAMESPACE_URL,
    "cowrie-azure-collection:" + collection_start
))

event_name = (
    "Azure Cowrie Honeypot - "
    + collection_start[:10]
)

print("MISP event:", event_name)
print("Candidate IPs:", len(valid))

if not args.apply:
    print("Dry run only. No changes made to MISP.")
    raise SystemExit(0)


if urlparse(args.url).hostname not in {
    "localhost", "127.0.0.1", "::1"
}:
    raise SystemExit("Only the local MISP instance is allowed.")


api_key = getpass.getpass("Enter your MISP API key: ")

misp = PyMISP(
    args.url,
    api_key,
    ssl=not args.insecure_local
)

matches = misp.search(
    controller="events",
    uuid=event_uuid,
    pythonify=True
)

if not isinstance(matches, list):
    raise SystemExit("Unable to search MISP events.")


if not matches:

    event = MISPEvent()

    event.uuid = event_uuid
    event.info = event_name
    event.distribution = 0
    event.threat_level_id = 4
    event.analysis = 1
    event.published = False

    result = misp.add_event(
        event,
        pythonify=True
    )

    if not isinstance(result, MISPEvent):
        raise SystemExit("Unable to create MISP event.")

    print("Created MISP event:", result.id)


event = misp.get_event(
    event_uuid,
    pythonify=True
)

if not isinstance(event, MISPEvent):
    raise SystemExit("Unable to retrieve MISP event.")

if (
    int(event.distribution) != 0
    or str(event.published).lower() in {"true", "1"}
):
    raise SystemExit("Event is not private and unpublished.")


existing = {
    attribute.value
    for attribute in event.attributes
    if attribute.type == "ip-src"
}

added = 0

for ip, candidate in valid.items():

    if ip in existing:
        continue

    attribute = MISPAttribute()

    attribute.from_dict(
        type="ip-src",
        category="Network activity",
        value=ip,
        distribution=0,
        to_ids=False,
        comment=(
            f"Cowrie observation: "
            f"{candidate['failed_logins']} failed logins; "
            f"{candidate['commands']} commands. "
            "Requires analyst review."
        )
    )

    result = misp.add_attribute(
        event_uuid,
        attribute,
        pythonify=True
    )

    if not isinstance(result, MISPAttribute):
        raise SystemExit("Attribute import failed.")

    added += 1

print("New attributes added:", added)
print("MISP event ID:", event.id)
