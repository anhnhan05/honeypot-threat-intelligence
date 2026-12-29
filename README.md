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

## Initial observations

The following preliminary baseline was captured during the first approximately 7.5 hours of public collection on the nonstandard SSH port. Controlled test traffic and duplicate records were excluded.

| Metric | Observed count |
| --- | ---: |
| Raw records examined across snapshots | 173 |
| Duplicate records excluded | 104 |
| Records before the collection cutoff | 26 |
| Qualifying external log events | 43 |
| Unique public source IPs | 10 |
| SSH sessions | 14 |
| Successful honeypot logins | 1 |
| Failed login events | 0 |
| Recorded command-input events | 0 |
| MISP candidates under current criteria | 0 |

The initial snapshot demonstrates successful external telemetry collection, filtering, and deduplication. The accepted login was within the emulated honeypot and does not establish compromise of the underlying host. No source IPs, usernames, credentials, or untrusted command contents are reproduced here.

A lack of qualifying MISP candidates does not mean the honeypot received no activity. It means that the observed activity did not satisfy the current candidate-selection threshold.




