# Cloud Honeypot & Threat Intelligence Pipeline

A hands-on cybersecurity project that collects unsolicited SSH activity using an isolated, cloud-hosted Cowrie honeypot and transforms the resulting telemetry into candidate threat intelligence for MISP.

The project combines Azure infrastructure, Linux administration, container isolation, Bash automation, Python log analysis, threat intelligence enrichment, and a local Streamlit dashboard. Its focus is on the workflow of a SOC analyst: collect evidence, filter noise, investigate behavior, review indicators, and communicate findings.

## Project status

| Component | Status |
| --- | --- |
| Azure-hosted Cowrie sensor and security isolation | Deployed |
| Local MISP instance and authenticated API access | Verified |
| Log collection, filtering, and SHA-256 deduplication | Verified |
| Indicator selection and enrichment | Implemented |
| Scheduled pipeline wrapper (three runs per day) | Configured; wrapper tested manually |
| Streamlit analytics dashboard | Implemented |
| MISP import of real qualifying indicators | Awaiting qualifying observations and validation |
| MISP export | API connection verified; populated-event export pending validation |
| Final investigation and comparative collection study | In progress |

> This is a working prototype and ongoing collection experiment, not a production detection service. Initial external telemetry has been captured; the complete real-indicator import/export cycle is not yet verified.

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

## Repository layout

```text
.
├── .gitignore
├── config.example.sh
├── scripts/
│   ├── pull_logs.sh
│   ├── run_pipeline.sh
│   └── scheduled_pipeline.sh
└── src/
    ├── analyze_cloud.py
    ├── dashboard.py
    ├── enrich_indicators.py
    ├── export_misp.py
    ├── generate_report.py
    └── import_misp.py
```

The project also includes an optional MISP API connection-check script. Private configuration and all collected data are intentionally excluded from version control.

## Getting started

### Prerequisites

- A Linux shell (the implementation was developed in WSL Ubuntu on Windows).
- A dedicated, authorized Cowrie sensor with SSH administrative access, Docker, and persistent JSON logs.
- A local MISP instance accessible at the configured local API endpoint.
- Python with PyMISP, Streamlit, and pandas installed.

This repository contains the **collection and analysis pipeline**. Azure infrastructure, the Cowrie Compose configuration, host firewall setup, MISP deployment, and Windows task registration were configured separately and are not currently provided as a complete infrastructure-as-code package. Establish and validate those prerequisites before running the pipeline.

### 1. Configure the local environment

From the repository root, create an isolated Python environment:

```bash
python3 -m venv ~/.venvs/honeypot-pipeline
source ~/.venvs/honeypot-pipeline/bin/activate

python -m pip install pymisp streamlit pandas
```

The scripts use this virtual environment location. The prototype currently installs dependencies manually rather than from a pinned lockfile.

Create your own private configuration:

```bash
cp config.example.sh config.local.sh
```

Edit `config.local.sh` with the appropriate sensor address, administrative username and port, SSH key path, and controlled-test IP. Use only your own trusted configuration file; the Bash scripts source it as shell code. Do not commit it.

The collection script expects the Azure-side container and Cowrie log path shown in `scripts/pull_logs.sh`. Adjust those paths for another deployment if necessary.

### 2. Establish a collection cutoff

The analyzer expects a UTC collection-start timestamp in:

```text
data/raw/cloud/collection-start-utc.txt
```

For a **new** observation period, record the cutoff before public collection begins:

```bash
mkdir -p data/raw/cloud

if [ ! -f data/raw/cloud/collection-start-utc.txt ]; then
    date -u +%Y-%m-%dT%H:%M:%S+00:00 > data/raw/cloud/collection-start-utc.txt
fi
```

For an existing collection, preserve or restore the original cutoff instead of resetting it. The cutoff determines both the analysis window and the deterministic MISP collection event identity.

### 3. Run the pipeline

```bash
source config.local.sh
bash scripts/run_pipeline.sh "$TEST_IP"
```

The default execution downloads and analyzes logs, enriches the candidates locally, and previews potential MISP ingestion without writing to MISP.

To test the same wrapper used by the scheduler:

```bash
bash scripts/scheduled_pipeline.sh
```

The Windows task scheduler is configured to launch WSL and execute this wrapper three times a day. Its output is saved under the ignored directory `data/processed/scheduled-runs/`. Verify scheduled runs and monitor disk usage; the cloud sensor can collect while the laptop is off, but local processing cannot run when the laptop is powered down.

### 4. Review, import, and export MISP indicators

Review the generated `data/processed/misp-candidates.json` locally before submitting any indicator.

The prototype uses a loopback-only MISP HTTP endpoint at `http://localhost:8080`, reflecting the local lab configuration. Keep MISP private; do not use this unencrypted endpoint over a remote network.

Only after reviewing qualifying indicators:

```bash
python src/import_misp.py --apply
python src/export_misp.py
python src/generate_report.py
```

The MISP API key is entered interactively. If the collection event does not yet exist, the exporter records that state rather than inventing indicator data. The real populated-event import and export path remains a validation milestone.

### 5. Launch the dashboard

```bash
python -m streamlit run src/dashboard.py \
    --server.address=127.0.0.1 \
    --server.port=8501 \
    --theme.base=dark \
    --browser.gatherUsageStats=false
```

Open `http://localhost:8501` in your browser. The dashboard reads processed snapshots, provides an interactive event breakdown, shows indicator-review information, and displays MISP export status. Full source IPs are hidden by default. Use **Refresh data** after processing a new snapshot.

## Generated output

| File or directory | Purpose |
| --- | --- |
| `data/raw/cloud/` | Timestamped raw log snapshots |
| `data/processed/cloud-summary.json` | Filtered observations and activity statistics |
| `data/processed/misp-candidates.json` | Indicators awaiting review |
| `data/processed/enriched-candidates.json` | Local enrichment results |
| `data/processed/misp-export.json` | Retrieved MISP event information and indicators |
| `data/processed/threat-report.md` | Generated investigation summary |
| `data/processed/scheduled-runs/` | Timestamped execution logs |

These files may contain sensitive telemetry; they are not included in this repository.

## Security and research safeguards

- Use a dedicated honeypot without production data or additional applications.
- Restrict real administrative SSH to authorized access and use key-based authentication.
- Maintain sandboxing and network restrictions on the emulated service; block unnecessary outbound connections.
- Keep MISP and the analytics dashboard restricted to the local lab.
- Keep source addresses, raw logs, attempted credentials, MISP API keys, SSH private keys, and real configuration out of version control.
- Never execute commands or downloaded files collected from untrusted honeypot sessions.
- Review indicators before ingestion; do not automatically publish events or enable blocking.
- Treat source-IP observations and network registration information as evidence of network activity, not attribution to a specific person or location.

Operate only infrastructure you own or are authorized to use, and follow applicable cloud-provider and institutional requirements.

## Next steps

- Validate the end-to-end ingestion and export of real, reviewed indicators in MISP.
- Complete the baseline collection and compare activity across planned honeypot port configurations, with collection durations and limitations documented.
- Add time-series and session-level analysis, including first/last observations and behavioral evidence.
- Improve collection efficiency through incremental retrieval and log-rotation handling.
- Add automated tests for filters, deduplication, and malformed records.
- Finish a sanitized, evidence-based threat intelligence investigation report.

## Learning objectives

This project was developed as an AI-assisted, hands-on security engineering lab, with practical deployment, configuration, troubleshooting, and testing performed in the local and cloud environments. It demonstrates the integration of existing security tools into a repeatable telemetry and analyst-review workflow, rather than claiming to implement Cowrie or MISP themselves.

The main learning areas are Linux and Bash automation, cloud and container security, API integration, log processing, threat intelligence management, and SOC-style investigation and reporting.
