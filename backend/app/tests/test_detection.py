from app.services.log_parser import parse_log
from app.services.threat_detector import is_private_or_missing


def test_csv_parser_detects_failed_and_successful_logins():
    content = b"""event_id,timestamp,username,source_ip
4625,2026-12-01T09:00:00,analyst,192.0.2.44
4624,2026-12-01T09:10:00,analyst,192.0.2.44
"""
    events, failed = parse_log(content, "events.csv")
    assert len(events) == 2
    assert failed == 0
    assert events[0]["login_status"] == "Failed"
    assert events[1]["login_status"] == "Success"


def test_missing_ip_is_not_marked_as_malicious():
    assert is_private_or_missing(None)
    assert is_private_or_missing("")


def test_invalid_rows_are_counted():
    content = b"""event_id,timestamp,username,source_ip
4625,not-a-date,analyst,192.0.2.44
9999,2026-12-01T09:00:00,analyst,192.0.2.44
"""
    events, failed = parse_log(content, "invalid.csv")
    assert events == []
    assert failed == 2
