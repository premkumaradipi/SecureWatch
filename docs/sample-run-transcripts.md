# SecureWatch Sample Run Transcripts

> **Synthetic/test data only.** The event records, host labels, accounts, and application transcript below are fabricated for demonstrations. They are not real Windows telemetry, evidence from a real host, or proof of an attack.

## Synthetic Windows Security event records

The following illustrative Event Viewer-style records correspond to the included test traces. `192.0.2.0/24` is reserved for documentation examples.

```text
SYNTHETIC TEST RECORD
TimeCreated: 2026-12-05T08:30:00
EventID:     4624
Account:     alex.analyst
IpAddress:   10.20.0.15
Details:     Successful interactive logon

SYNTHETIC TEST RECORD
TimeCreated: 2026-12-05T10:00:00
EventID:     4625
Account:     pat.guest
IpAddress:   192.0.2.10
Details:     Incorrect password entered once

SYNTHETIC TEST RECORD
TimeCreated: 2026-12-05T09:00:00 through 2026-12-05T09:04:00
EventID:     4625 (five events)
Account:     demo.admin
IpAddress:   192.0.2.44
Details:     Five failed logons, one minute apart

SYNTHETIC TEST RECORD
TimeCreated: 2026-12-05T09:08:00
EventID:     4624
Account:     demo.admin
IpAddress:   192.0.2.44
Details:     Successful logon four minutes after the final failure

SYNTHETIC TEST RECORD
TimeCreated: 2026-12-05T11:00:00 through 2026-12-05T11:04:00
EventID:     4625 (five events)
Account:     ip.unavailable
IpAddress:   (not present)
Details:     Five failed logons, one minute apart; source address unavailable
```

The complete machine-readable set is [securewatch_synthetic_traces.csv](../backend/test_traces/securewatch_synthetic_traces.csv) and [securewatch_synthetic_traces.json](../backend/test_traces/securewatch_synthetic_traces.json). The original upload example remains available at [sample_windows_security_logs.csv](../backend/sample_windows_security_logs.csv). A separate [critical-alert sample](../backend/sample_windows_security_logs_critical.csv) is also included; all records in these files are synthetic.

## Illustrative application execution transcript

The following is a **sample transcript for documentation**, not a claim that the current server emits these exact structured log lines. The HTTP response shape and expected counts correspond to the upload and detection implementation for this 14-row fixture.

```text
SYNTHETIC TEST RUN
2026-12-05T12:00:00Z INFO  Uploading securewatch_synthetic_traces.csv (14 rows)
2026-12-05T12:00:00Z INFO  Parser accepted 14 events; rejected 0 records
2026-12-05T12:00:00Z INFO  Normalized: Event ID 4624 = 3, Event ID 4625 = 11
2026-12-05T12:00:00Z INFO  Detection: Failed Login Detection = 11 (Low)
2026-12-05T12:00:00Z INFO  Detection: Repeated Failed Login Detection = 1 (High)
2026-12-05T12:00:00Z INFO  Detection: Account-Based Detection = 2 (Medium)
2026-12-05T12:00:00Z INFO  Detection: Suspicious Login Sequence = 1 (High)
2026-12-05T12:00:00Z INFO  Import complete; 14 events stored; 15 alert records created
```

Expected upload API response fields (database IDs and creation timestamps vary):

```json
{
  "filename": "securewatch_synthetic_traces.csv",
  "imported_events": 14,
  "failed_records": 0,
  "detected_alerts": 15,
  "status": "completed"
}
```

## Expected detection outputs by scenario

| Scenario | Expected output | Severity |
|---|---|---|
| Normal successful logins | 4624 events stored; no alert generated | Informational |
| One isolated failed login | Failed Login Detection | Low |
| Five same-IP failures within five minutes | Repeated Failed Login Detection with the five event IDs in evidence | High |
| Same repeated failures against one account | Account-Based Detection also matches those failures | Medium |
| Success four minutes after those failures | Suspicious Login Sequence with the success and preceding failure event IDs | High |
| Five account failures with no IP | Account-Based Detection; no IP grouping or unknown-IP conclusion | Medium |

The repeated trace intentionally matches more than one rule. Matching indicators are not independent proof of malicious activity. Analysts should review the original event fields and context before classifying an incident.

## Critical-alert sample

Upload [sample_windows_security_logs_critical.csv](../backend/sample_windows_security_logs_critical.csv) from the Log Upload page to exercise the Critical Alerts counter. It contains 10 synthetic failed logins for one account and source IP in three minutes, followed by a successful login from that same IP.

The critical rule triggers when a successful login follows at least twice the configured failed-login threshold for the same account and source IP within the configured failure window. This synthetic indicator is a triage signal, not proof of compromise or a real attack.

Expected results with the default threshold:

| Output | Count | Severity |
|---|---:|---|
| Failed Login Detection | 10 | Low |
| Repeated Failed Login Detection | 1 | High |
| Account-Based Detection | 1 | Medium |
| Suspicious Login Sequence | 1 | High |
| Critical Login After Failure Burst | 1 | Critical |

The upload produces 11 stored events and 14 alerts, including one Critical alert.

## Test command

```powershell
cd backend
..\.venv\Scripts\python.exe -m pytest -q
```

The sample-trace tests parse both formats and exercise the detection engine against the synthetic records using an isolated in-memory database.
