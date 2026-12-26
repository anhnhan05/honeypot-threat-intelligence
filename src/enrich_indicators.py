import argparse
import ipaddress
import json
import time

from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import URLError


parser = argparse.ArgumentParser()
parser.add_argument("--rdap", action="store_true")
args = parser.parse_args()

ROOT = Path(__file__).resolve().parents[1]
PROCESSED = ROOT / "data/processed"

candidates = json.loads(
    (PROCESSED / "misp-candidates.json").read_text()
)

cache_path = PROCESSED / "rdap-cache.json"

cache = (
    json.loads(cache_path.read_text())
    if cache_path.exists()
    else {}
)


def lookup_rdap(ip):

    request = Request(
        f"https://rdap.org/ip/{ip}",
        headers={"Accept": "application/rdap+json"}
    )

    try:
        with urlopen(request, timeout=10) as response:
            data = json.load(response)

        return {
            "network_name": data.get("name"),
            "network_handle": data.get("handle"),
            "registered_country": data.get("country"),
            "start_address": data.get("startAddress"),
            "end_address": data.get("endAddress")
        }

    except (URLError, TimeoutError, ValueError):
        return None


enriched = []

for candidate in candidates:

    try:
        ip = ipaddress.ip_address(candidate["value"])
    except (ValueError, KeyError):
        continue

    if not ip.is_global or ip.is_multicast:
        continue

    ip = str(ip)
    techniques = []

    if candidate["failed_logins"] >= 5:
        techniques.append({
            "id": "T1110",
            "name": "Brute Force",
            "confidence": "Possible"
        })

    if candidate["commands"] > 0:
        techniques.append({
            "id": "T1059.004",
            "name": "Unix Shell",
            "confidence": "Observed in emulated shell"
        })

    if args.rdap and ip not in cache:
        result = lookup_rdap(ip)

        if result:
            cache[ip] = result

        time.sleep(1)

    enriched.append({
        **candidate,
        "mitre_attack": techniques,
        "rdap": cache.get(ip)
    })


with cache_path.open("w") as file:
    json.dump(cache, file, indent=4)

with (PROCESSED / "enriched-candidates.json").open("w") as file:
    json.dump(enriched, file, indent=4)

print(f"Enriched indicators: {len(enriched)}")
