import json
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="Honeypot Intelligence",
    layout="wide"
)

PROJECT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_DIR / "data" / "processed"


def load_json(filename, default):
    path = DATA_DIR / filename

    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, json.JSONDecodeError):
        st.error(f"Unable to read {filename}")
        st.stop()


st.title("🛡️ Honeypot Intelligence Dashboard")

st.button("Refresh data")

summary = load_json("cloud-summary.json", {})
candidates = load_json("misp-candidates.json", [])
enriched = load_json("enriched-candidates.json", [])
misp_export = load_json("misp-export.json", {})

if not summary:
    st.warning("Run the honeypot pipeline first.")
    st.stop()

events = summary.get("event_counts", {})
stats = summary.get("statistics", {})

updated = datetime.fromtimestamp(
    (DATA_DIR / "cloud-summary.json").stat().st_mtime,
    tz=timezone.utc
)

st.caption(f"Collection started: {summary['collection_start']}")
st.caption(f"Summary updated: {updated.isoformat()}")

# Main metrics

col1, col2, col3, col4 = st.columns(4)

col1.metric(
    "Unique Public IPs",
    summary.get("unique_public_ips", 0)
)

col2.metric(
    "SSH Sessions",
    summary.get("unique_sessions", 0)
)

col3.metric(
    "Failed Logins",
    events.get("cowrie.login.failed", 0)
)

col4.metric(
    "MISP Candidates",
    summary.get("misp_candidates", 0)
)

st.divider()

overview, indicators, misp_tab = st.tabs([
    "Attack Overview",
    "Indicator Analysis",
    "MISP Integration"
])

# Attack overview

with overview:

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Raw Records Examined",
        stats.get("total_records", 0)
    )

    col2.metric(
        "Successful Honeypot Logins",
        events.get("cowrie.login.success", 0)
    )

    col3.metric(
        "Commands Entered",
        events.get("cowrie.command.input", 0)
    )

    st.subheader("Observed Event Activity")

    if events:
        event_df = pd.DataFrame([
            {"Event": name, "Count": count}
            for name, count in events.items()
        ]).sort_values("Count", ascending=False)

        st.bar_chart(
            event_df,
            x="Event",
            y="Count",
            horizontal=True
        )

        st.dataframe(event_df, hide_index=True)

    else:
        st.info(
            "No qualifying external events "
            "have been collected in this snapshot."
        )

# Indicator analysis

with indicators:

    st.subheader("Potential Threat Indicators")

    show_ips = st.checkbox(
        "Show full source IP addresses"
    )
    st.subheader("Observed Source IPs")

    sources = summary.get("source_ips", [])

    if sources:
    	source_df = pd.DataFrame(sources)

    	if not show_ips:
        	source_df["ip"] = "Hidden"

    	st.dataframe(source_df, hide_index=True)

    else:
        st.info("No external source IPs observed.") 

    st.metric("Enriched Candidates", len(enriched))

    if candidates:
        rows = []

        for item in candidates:
            rows.append({
                "Source IP": (
                    item.get("value", "")
                    if show_ips else "Hidden"
                ),
                "Failed Logins": item.get("failed_logins", 0),
                "Commands": item.get("commands", 0),
                "Type": item.get("type", "ip-src"),
                "Detection Enabled": item.get("to_ids", False)
            })

        candidate_df = pd.DataFrame(rows)

        st.dataframe(
            candidate_df,
            hide_index=True
        )

    else:
        st.info("No candidates currently available.")

    st.caption(
        "Candidates require analyst review. "
        "An observed IP does not establish attacker identity."
    )

# MISP integration

with misp_tab:

    st.subheader("Threat Intelligence Platform")

    status = misp_export.get("status", "not_exported")

    col1, col2 = st.columns(2)

    col1.metric(
        "Exported Indicators",
        misp_export.get("indicator_count", 0)
    )

    col2.metric("Export Status", status)

    if misp_export.get("exported_at"):
        st.caption(
            f"Last export: {misp_export['exported_at']}"
        )

    export_path = DATA_DIR / "misp-export.json"

    if export_path.exists():
        if export_path.stat().st_mtime < updated.timestamp():
            st.warning(
                "The MISP export predates the latest analysis."
            )

    if status == "exported":
        st.success("MISP event successfully retrieved.")

        st.write(
            "Event:",
            misp_export.get("event_name", "")
        )

        show_misp_ips = st.checkbox(
            "Show exported IP addresses"
        )

        rows = [
            {
                "Type": item.get("type", ""),
                "Value": (
                    item.get("value", "")
                    if show_misp_ips else "Hidden"
                ),
                "Detection Enabled": item.get("to_ids", False)
            }
            for item in misp_export.get("indicators", [])
        ]

        if rows:
            st.dataframe(
                pd.DataFrame(rows),
                hide_index=True
            )

    else:
        st.info("Awaiting a populated MISP event.")
