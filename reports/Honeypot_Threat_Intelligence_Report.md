# Cloud Honeypot Threat Intelligence Investigation
**Azure Cowrie + MISP | Sanitized cybersecurity portfolio case study**  
Prepared for Andrew Mai · 31 December 2026

## Executive summary
The Azure-hosted Cowrie SSH honeypot collected unsolicited SSH activity from 25 December 2026, 13:47:10 UTC. The dashboard summary was updated on 31 December at 08:07:52 UTC (approximately 5 days 18 hours after collection began). The update time is not the timestamp of the last observation.

The local Bash/Python pipeline processed **791,597 raw records**, removed **527,111 duplicate records**, excluded **26 records before the collection cutoff**, and retained **264,460 qualifying events** from **526 public source IPs** across **33,464 distinct sessions**. The central finding was that one pseudonymized source generated **32,628 of 32,640 command-input events (99.96%)**. This is consistent with high-volume repetitive or automated interaction, but command contents and session timing have not been reviewed.

MISP event creation and restored integration were reported by the operator. A successful final export count and VirusTotal results were not supplied, so neither is represented as verified evidence.

## Architecture and methodology

```mermaid
flowchart LR
    A[Azure Cowrie sensor] --> B[Authenticated SSH log retrieval]
    B --> C[Private JSONL snapshots]
    C --> D[Python filtering and deduplication]
    D --> E[Activity statistics and dashboard]
    D --> F[Candidate review and enrichment]
    F --> G[Private MISP event]
    G --> H[Export and report]
```

The sensor was deployed as an emulated SSH service on a dedicated Azure VM, with HAProxy, container network isolation, an admin SSH allowlist and outbound restrictions. Processing, MISP and Streamlit run locally.

The analyzer hashes stripped raw log records using SHA-256, skips exact duplicates across overlapping snapshots, excludes pre-collection/test/non-public traffic, and aggregates events, sessions and sources. A candidate is selected if a public source has **at least five failed logins or at least one command-input event**. Since the total failed-login count was four, all ten candidates qualified through command-input behavior under this rule. Candidate selection is not an automatic malicious-IP verdict.

## Quantitative findings

| Metric | Count |
|---|---:|
| Raw records | 791,597 |
| Duplicate records | 527,111 (66.59%) |
| Pre-collection records | 26 |
| Qualifying events | 264,460 (33.41%) |
| Unique public source IPs | 526 |
| Distinct sessions | 33,464 |
| Command-input events | 32,640 |
| Candidate source IPs | 10 |

### Event distribution

| Event | Count |
|---|---:|
| `cowrie.session.connect` | 33,464 |
| `cowrie.session.closed` | 33,464 |
| `cowrie.client.version` | 33,306 |
| `cowrie.client.kex` | 33,235 |
| `cowrie.login.success` | 33,063 |
| `cowrie.session.params` | 32,640 |
| `cowrie.command.input` | 32,640 |
| `cowrie.log.closed` | 32,640 |
| `cowrie.login.failed` | 4 |
| `cowrie.client.kex_unexpected` | 3 |
| `cowrie.client.malformed_packet` | 1 |

The event counts sum to 264,460. These counts represent recorded telemetry events rather than unique people, unique commands, or independently verified attacks.

### Finding 1: Dominant source

| Candidate group | Sources | Command-input events |
|---|---:|---:|
| Source A (pseudonymized) | 1 | 32,628 |
| Other candidates, two events each | 3 | 6 |
| Other candidates, one event each | 6 | 6 |
| Total | 10 | 32,640 |

Source A also recorded two failed login events. The other nine candidates contributed 12 command-input events. This concentration is a strong reason to prioritize Source A for session-level review; it does not establish a named actor or campaign.

### Finding 2: Authentication pattern

There were 33,063 accepted honeypot login events and four rejected login events. This is not evidence of compromise of a real system. Cowrie emulates authentication and shell interaction. Review the sensor's configured authentication policy, per-session timing, and repeated inputs before drawing conclusions about credential attacks.

## MITRE ATT&CK assessment

| Technique | Assessment |
|---|---|
| [T1059.004 — Unix Shell](https://attack.mitre.org/techniques/T1059/004/) | Provisional behavior-level mapping to observed command-input events. Cowrie also records input to interactive commands; no real host execution is established. |
| [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) | Not established. Four failed events do not prove systematic credential guessing; accepted emulated logins are not evidence of actual valid-account compromise. |

No additional discovery, transfer, persistence, or execution technique is assigned without command/session evidence.

## Threat intelligence integration

- Candidate selection: 10 public source IPs.
- MISP: one collection event was reported visible, consistent with grouping related attributes in a single event.
- Transport: an incorrect HTTPS endpoint was corrected to the loopback HTTP MISP endpoint; export authentication initially failed and was subsequently reported working.
- **Final export verification pending:** the exact successful exported attribute count/status was not supplied. If all ten reviewed indicators were submitted, ten IP attributes are expected.
- **VirusTotal verification pending:** vendor detections, last-analysis dates, ASN and network-owner findings were not provided. No reputation verdict is claimed.

Keep the event private, unpublished and detection disabled until analyst review. A source address, registration or reputation result does not establish attacker identity.

## Recommendations and closure

1. Preserve the last raw snapshot, cutoff, evidence hash and actual final observation timestamp.
2. Review dominant-source sessions and summarize repeated commands or interactive input categories without publishing raw credentials, live addresses or unsafe payloads.
3. Complete the ten candidate reputation checks; document lookup dates, vendor classifications and ASN/network ownership.
4. Verify the MISP export and record the successful attribute count using the authorized API account.
5. Maintain network and administrative isolation, watch disk usage and cloud credits, and deallocate or remove the sensor after collection is complete.

## Evidence and limitations

This sanitized report is based on the supplied aggregate output, dashboard overview, candidate table and operator-reported MISP state. Raw event contents, final export JSON and VirusTotal results were not supplied. The report therefore documents an observed honeypot investigation, not a verified real-host compromise or independently attributed campaign.

**Evidence index**

- E1: user-supplied cloud-summary.json aggregate output, 31 December 2026.
- E2: user-supplied dashboard overview screenshot, including summary update timestamp.
- E3: user-supplied indicator table screenshot, per-source counts (IP addresses deliberately omitted).
- E4: user-reported MISP event creation and resolved API troubleshooting; final export count not supplied.

## References

1. [Cowrie output event reference](https://docs.cowrie.org/en/stable/OUTPUT.html)
2. [MITRE ATT&CK T1059.004](https://attack.mitre.org/techniques/T1059/004/)
3. [MITRE ATT&CK Unix Shell detection strategy](https://attack.mitre.org/detectionstrategies/DET0384/)
4. [MITRE ATT&CK T1110](https://attack.mitre.org/techniques/T1110/)
5. [VirusTotal IP address object](https://docs.virustotal.com/reference/ip-object)
