# Synthetic test traces

> **All records in this folder are synthetic test data. They are not collected from Windows hosts and do not describe real users or attacks.**

The CSV and JSON files contain the same 14 test events in formats supported by the SecureWatch upload parser. `scenario_name` and `event_details` are retained in each raw event as evidence metadata; they do not change the normalized event ID, login status, or detection logic.

Default behavior below is based on the implemented settings: five failed logins in five minutes, and a 30-minute success-after-failures window. Alert severities describe rule output only; they do not confirm malicious activity.

| Scenario name | Test trace | Expected detector result | Severity |
|---|---|---|---|
| `normal_successful_login` | Two 4624 events for `alex.analyst` from private `10.20.0.15` | Successful events only; no alert | Informational |
| `isolated_failed_login` | One 4625 event for `pat.guest` | Failed Login Detection | Low |
| `repeated_failed_login` | Five 4625 events for `demo.admin` from `192.0.2.44` over four minutes | Repeated Failed Login Detection; account-based rule also matches the same five failures | High and Medium |
| `suspicious_success_after_failures` | A 4624 for `demo.admin` four minutes after the last failed login | Suspicious Login Sequence, with the five earlier failures as evidence | High |
| `missing_ip_account_failures` | Five 4625 events for `ip.unavailable`, no source IP, over four minutes | Account-Based Detection; no source-IP rule can be evaluated | Medium |

Each 4625 event also independently produces the implemented Failed Login Detection alert at Low severity. Thus the complete dataset produces 11 Low event alerts, one High repeated-IP alert, two Medium account-based alerts, and one High suspicious-sequence alert: 15 alert records total. The shared `demo.admin` failures legitimately match both IP-based and account-based rules.

The repeated-login source uses the documentation-only range `192.0.2.0/24`. The current detector skips private/reserved IPs for the Unknown Source IP rule, so this trace does not expect that rule to fire. The detector's separate brute-force rule still counts those failed events.

## Running the traces

In the UI, upload either trace file through **Log Upload**. Identical file contents cannot be imported twice because duplicate detection uses SHA-256; to run both formats in one local database, upload one, clear/reset the demo database, then upload the other.

Run parser and detection checks from the repository root:

```powershell
cd backend
..\.venv\Scripts\python.exe -m pytest -q app\tests\test_sample_traces.py
```

See [sample-run-transcripts.md](../../docs/sample-run-transcripts.md) for example event records, application activity and expected detection output.
