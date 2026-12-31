# Cloud Honeypot & Threat Intelligence Pipeline

A hands-on cybersecurity project that collects unsolicited SSH activity using an isolated, cloud-hosted Cowrie honeypot and transforms the resulting telemetry into candidate threat intelligence for MISP.

The project combines Azure infrastructure, Linux administration, container isolation, Bash automation, Python log analysis, threat intelligence enrichment, and a local Streamlit dashboard. 

## Architecture

```mermaid
flowchart TB
    Internet["Unsolicited SSH traffic"] --> NSG["Azure network security group"]

    subgraph Cloud["Isolated Azure sensor"]
        NSG --> Proxy["HAProxy"]
        Proxy --> Cowrie["Cowrie SSH honeypot"]
        Cowrie --> Logs["JSONL event logs"]
    end

    subgraph Local["Local Windows / WSL security lab"]
        Scheduler["Windows Task Scheduler"] -.-> Pull["Bash log collection"]
        Pull --> Raw["Private raw snapshots"]
        Raw --> Analyze["Python filtering and deduplication"]
        Analyze --> Summary["Activity statistics"]
        Analyze --> Candidates["Potential indicators"]
        Candidates --> Enrich["Behavioral mapping / optional RDAP"]
        Candidates --> Review["Analyst review"]
        Review --> Import["PyMISP import"]
        Import --> MISP["Private local MISP"]
        MISP --> Export["MISP JSON export"]
        Summary --> Dashboard["Streamlit dashboard"]
        Enrich --> Dashboard
        Export --> Dashboard
        Summary --> Report["Markdown threat report"]
        Export --> Report
    end

    Logs -->|"Authenticated SSH retrieval"| Pull
```

The exposed service is the emulated honeypot; real administrative SSH is separately restricted. HAProxy forwards honeypot connections while preserving source-IP information. Logs are pulled to the local lab through authenticated SSH rather than exposing the local MISP instance to the Internet.

## Technologies

| Layer | Technology |
| --- | --- |
| Cloud sensor | Microsoft Azure virtual machine, Ubuntu 24.04 LTS, ARM64 |
| Honeypot | Cowrie SSH emulation, Docker Compose |
| Network controls | Azure NSG, HAProxy, isolated Docker bridge, host firewall |
| Local environment | Windows, WSL Ubuntu, Docker Desktop |
| Collection and scheduling | Bash, SSH, Windows Task Scheduler |
| Processing | Python, JSON/JSONL, SHA-256 hashing |
| Threat intelligence | MISP, PyMISP, MITRE ATT&CK, optional RDAP |
| Visualization | Streamlit, pandas |

## Pipeline workflow

1. **Collect:** Download available Cowrie JSONL logs, including rotated logs, over SSH. Store timestamped raw snapshots locally.
2. **Normalize and filter:** Parse records, exclude observations outside the collection window, exclude controlled test IPs, and filter non-public addresses.
3. **Deduplicate:** Hash the stripped raw record with SHA-256 and skip duplicate records that appear in overlapping snapshots.
4. **Analyze:** Aggregate event counts, source IPs, sessions, login activity, commands, and first/last observation times.
5. **Select and enrich:** Identify candidates using documented behavior thresholds. Map relevant behavior to potential MITRE ATT&CK techniques and optionally retrieve IP registration data via RDAP.
6. **Review and ingest:** Preview candidates by default. Only explicitly approved candidates are submitted to an unpublished, organization-only MISP event, with automatic detection disabled.
7. **Export and report:** Retrieve the collection event through the MISP API, build a Markdown summary, and display processed telemetry and integration status on the dashboard.

### Candidate selection

The current prototype selects a public source IP for analyst review when it has either:

- At least **five failed SSH login events**.
- At least **one recorded command-input event** in the emulated shell.

These criteria are heuristic, not proof of malicious intent. A connection, login, source address, or RDAP registration alone does not identify an attacker. Enrichment is stored locally; it is not automatically imported into MISP as additional attributes.

## Collection results

The honeypot collected unsolicited SSH activity between December 25
and December 31, 2026, with approximately six days between the
collection start and the latest dashboard update.

| Metric | Observed count |
| --- | ---: |
| Raw records examined across snapshots | 791,597 |
| Duplicate records excluded | 527,111 |
| Records before the collection cutoff | 26 |
| Qualifying external log events | 264,460 |
| Unique public source IPs | 526 |
| SSH sessions | 33,464 |
| Successful honeypot login events | 33,063 |
| Failed login events | 4 |
| Recorded command-input events | 32,640 |
| MISP candidates under current criteria | 10 |

### Key findings

- Processed nearly 800,000 raw log records through the automated
  collection and analysis pipeline.
- Removed 66.59% of raw records through SHA-256 deduplication.
- Observed connections from 526 unique public source IPs.
- Identified 10 candidate indicators for threat intelligence review.
- Identified one dominant source IP responsible for 32,628
  command-input events, representing 99.96% of all recorded
  command-input activity.
- Integrated the threat intelligence pipeline with a local MISP
  instance for event management and indicator review.

The concentration of command activity suggests potentially automated
or repetitive SSH interaction. Further command and session analysis
is required to determine the observed behavior.

Successful authentication within the emulated honeypot does not
establish compromise of the underlying Azure host. Source IP
addresses are treated as candidate indicators rather than confirmed
attacker identities.

## Investigation report

The investigation report documents the collection methodology,
statistical analysis, behavioral findings, preliminary MITRE ATT&CK
mapping, MISP integration, limitations, and recommendations.

[Read the full threat intelligence investigation report](reports/Honeypot_Threat_Intelligence_Report.md)

VirusTotal enrichment and final MISP export verification remain
pending.




