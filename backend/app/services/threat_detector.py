import ipaddress
from collections import defaultdict
from datetime import timedelta

from sqlalchemy.orm import Session

from ..models.alert import Alert
from ..models.setting import Setting


RULES = [
    {"name": "Failed Login Detection", "severity": "Low", "description": "Windows Event ID 4625 indicates a failed authentication attempt."},
    {"name": "Repeated Failed Login Detection", "severity": "High", "description": "Five or more failed logins from the same source IP within five minutes."},
    {"name": "Account-Based Detection", "severity": "Medium", "description": "Repeated failures against the same username, including when no source IP is available."},
    {"name": "Suspicious Login Sequence", "severity": "High", "description": "A successful login follows repeated failed attempts within the configured window."},
    {"name": "Critical Login After Failure Burst", "severity": "Critical", "description": "A successful login from the same source IP follows at least twice the configured failed-login threshold for the same account."},
    {"name": "Unknown Source IP", "severity": "Medium", "description": "A source IP is outside the administrator-configured trusted IP list."},
]


def setting_value(db: Session, key: str, default):
    row = db.query(Setting).filter(Setting.key == key).first()
    return row.value if row else default


def is_private_or_missing(ip: str | None) -> bool:
    if not ip:
        return True
    try:
        address = ipaddress.ip_address(ip)
        return address.is_private or address.is_loopback
    except ValueError:
        return True


def run_detection(db: Session, events):
    threshold = setting_value(db, "detection_thresholds", {
        "failed_count": 5, "failed_window_minutes": 5, "sequence_window_minutes": 30,
    })
    trusted = setting_value(db, "trusted_ips", {"ips": ["127.0.0.1", "::1"]}).get("ips", [])
    failed_count = int(threshold.get("failed_count", 5))
    ip_window = timedelta(minutes=int(threshold.get("failed_window_minutes", 5)))
    sequence_window = timedelta(minutes=int(threshold.get("sequence_window_minutes", 30)))

    ordered = sorted(events, key=lambda event: event.timestamp)
    created = []

    for event in ordered:
        if event.event_id != 4625:
            continue
        alert = Alert(
            title=f"Failed login for {event.username or 'unknown account'}",
            rule_name="Failed Login Detection",
            severity="Low",
            username=event.username,
            source_ip=event.source_ip,
            description="A Windows 4625 failed logon was observed. This indicator requires analyst context.",
            evidence={"event_ids": [event.id], "timestamps": [event.timestamp.isoformat()]},
            status="New",
            investigation_notes=[],
        )
        db.add(alert)
        created.append(alert)

    ip_groups = defaultdict(list)
    account_groups = defaultdict(list)
    for event in ordered:
        if event.event_id == 4625:
            if event.source_ip:
                ip_groups[event.source_ip].append(event)
            if event.username:
                account_groups[event.username].append(event)

    for ip, matches in ip_groups.items():
        for start_index, start in enumerate(matches):
            window_matches = [item for item in matches[start_index:]
                              if item.timestamp - start.timestamp <= ip_window]
            if len(window_matches) >= failed_count:
                evidence_ids = [item.id for item in window_matches]
                if not db.query(Alert).filter(Alert.rule_name == "Repeated Failed Login Detection",
                                              Alert.source_ip == ip).first():
                    alert = Alert(title=f"Repeated failed logins from {ip}",
                                  rule_name="Repeated Failed Login Detection", severity="High",
                                  username=window_matches[0].username, source_ip=ip,
                                  description=f"{len(window_matches)} failed logins occurred within {ip_window.seconds // 60} minutes.",
                                  evidence={"event_ids": evidence_ids, "count": len(window_matches),
                                            "window_minutes": ip_window.seconds // 60},
                                  status="New", investigation_notes=[])
                    db.add(alert)
                    created.append(alert)
                break

    for account, matches in account_groups.items():
        for start_index, start in enumerate(matches):
            window_matches = [item for item in matches[start_index:]
                              if item.timestamp - start.timestamp <= ip_window]
            if len(window_matches) >= failed_count:
                evidence_ids = [item.id for item in window_matches]
                if not db.query(Alert).filter(Alert.rule_name == "Account-Based Detection",
                                              Alert.username == account).first():
                    alert = Alert(title=f"Repeated failures for account {account}",
                                  rule_name="Account-Based Detection", severity="Medium",
                                  username=account, source_ip=None,
                                  description=f"Repeated failed logins targeted {account}; source IP was unavailable or varied.",
                                  evidence={"event_ids": evidence_ids, "count": len(window_matches)},
                                  status="New", investigation_notes=[])
                    db.add(alert)
                    created.append(alert)
                break

    for success in ordered:
        if success.event_id != 4624:
            continue
        prior_failures = [
            item for item in ordered
            if item.event_id == 4625
            and item.username == success.username
            and timedelta(0) <= success.timestamp - item.timestamp <= sequence_window
        ]
        if len(prior_failures) >= max(2, failed_count // 2):
            alert = Alert(
                title=f"Successful login after failures for {success.username or 'unknown account'}",
                rule_name="Suspicious Login Sequence", severity="High",
                username=success.username, source_ip=success.source_ip,
                description="A successful login occurred after multiple failed attempts in the configured time window.",
                evidence={"success_event_id": success.id,
                          "failed_event_ids": [item.id for item in prior_failures]},
                status="New", investigation_notes=[],
            )
            db.add(alert)
            created.append(alert)

        if not success.username or not success.source_ip:
            continue
        matching_failures = [
            item for item in ordered
            if item.event_id == 4625
            and item.username == success.username
            and item.source_ip == success.source_ip
            and timedelta(0) <= success.timestamp - item.timestamp <= sequence_window
        ]
        critical_threshold = failed_count * 2
        for start_index, start in enumerate(matching_failures):
            burst = [
                item for item in matching_failures[start_index:]
                if item.timestamp - start.timestamp <= ip_window
            ]
            if len(burst) >= critical_threshold:
                alert = Alert(
                    title=f"Critical login after repeated failures for {success.username}",
                    rule_name="Critical Login After Failure Burst",
                    severity="Critical",
                    username=success.username,
                    source_ip=success.source_ip,
                    description=(
                        "A successful login followed at least twice the configured "
                        "failed-login threshold for this account and source IP."
                    ),
                    evidence={
                        "success_event_id": success.id,
                        "failed_event_ids": [item.id for item in burst],
                        "threshold": critical_threshold,
                        "window_minutes": ip_window.seconds // 60,
                    },
                    status="New",
                    investigation_notes=[],
                )
                db.add(alert)
                created.append(alert)
                break

    for event in ordered:
        if not event.source_ip or is_private_or_missing(event.source_ip):
            continue
        try:
            ipaddress.ip_address(event.source_ip)
        except ValueError:
            continue
        if event.source_ip not in trusted:
            alert = Alert(
                title=f"Login from unknown source IP {event.source_ip}",
                rule_name="Unknown Source IP", severity="Medium",
                username=event.username, source_ip=event.source_ip,
                description="The source IP is not in the administrator-configured trusted IP list.",
                evidence={"event_ids": [event.id], "trusted_ips": trusted},
                status="New", investigation_notes=[],
            )
            db.add(alert)
            created.append(alert)
    db.flush()
    return created
