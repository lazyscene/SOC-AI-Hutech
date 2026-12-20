# Mini-SOC Domain Glossary

**Alert**
A raw security telemetry event emitted by a sensor (Wazuh, Suricata, pfSense firewall filterlog, or FIM/Sysmon) and normalized for triage.
_Avoid_: "ticket", "incident" when referring to a single raw sensor event.

**Finding**
A deduplicated attack thread inside a Case that groups Alerts sharing the same behavioral identity (for example, firewall signature, Suricata SID, or endpoint artifact key — linking Sysmon file-creation events and FIM events that target the same normalized `file_path`) so each threat vector is investigated and judged independently.
_Avoid_: "sub-case" in prose; prefer **Finding**.

**Case**
A target-entity security investigation correlating one or more Findings around a primary source IP (`NETWORK`) or monitored host (`ENDPOINT`) across an active window.
_Avoid_: storing mixed true-positive and false-positive Alerts under one undifferentiated conclusion.

**Verdict**
The triage classification assigned to a Finding (`TRUE POSITIVE`, `SUSPICIOUS`, `UNKNOWN`, or `FALSE POSITIVE`) and rolled up to its parent Case by precedence (`TRUE POSITIVE` > `SUSPICIOUS` > `UNKNOWN` > `FALSE POSITIVE`).
_Avoid_: informal terms like "malicious", "clean", or "benign" as formal Verdict values.

**Domain**
The telemetry plane of an Alert, Finding, or Case: `NETWORK` for firewall and IDS events, or `ENDPOINT` for host process, file integrity, and malware events.

**Feature Snapshot**
Neutral statistical measurements computed over observed Alerts in a sliding window (distinct destination ports, distinct destination IPs, alert count, packet rate, duration, SYN ratio, and sample ports) used as factual evidence for AI analysis.
_Avoid_: hardcoding MITRE ATT&CK classifications directly from numeric Feature Snapshot thresholds.

**Finding Rollup**
The deterministic aggregation that derives a Case's overall Verdict, deduplicated MITRE ATT&CK tags, severity floor, and summary from all of its constituent Findings.

**Pending Finding Queue**
A bounded per-Case priority queue holding Findings awaiting AI analysis because another Finding in the same Case was already being analyzed or new evidence arrived during an Alert flood.

**Manual Replay**
An analyst-initiated re-investigation of either representative Findings across a Case or a single targeted Finding, resetting stale MITRE classifications before re-evaluating the underlying evidence.
