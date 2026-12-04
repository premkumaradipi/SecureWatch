from pathlib import Path
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models import Alert
from app.services.log_parser import parse_log
from app.services.threat_detector import run_detection


TRACE_DIR = Path(__file__).resolve().parents[2] / "test_traces"
CRITICAL_SAMPLE = TRACE_DIR.parent / "sample_windows_security_logs_critical.csv"


def load_trace(filename):
    content = (TRACE_DIR / filename).read_bytes()
    return parse_log(content, filename)


def test_synthetic_trace_files_parse_with_matching_scenarios():
    csv_events, csv_failed = load_trace("securewatch_synthetic_traces.csv")
    json_events, json_failed = load_trace("securewatch_synthetic_traces.json")

    assert csv_failed == json_failed == 0
    assert len(csv_events) == len(json_events) == 14
    for events in (csv_events, json_events):
        assert sum(event["event_id"] == 4624 for event in events) == 3
        assert sum(event["event_id"] == 4625 for event in events) == 11
        assert sum(event["source_ip"] is None for event in events) == 5


def test_synthetic_traces_match_documented_detection_counts():
    for filename in ("securewatch_synthetic_traces.csv", "securewatch_synthetic_traces.json"):
        normalized, failed = load_trace(filename)
        assert failed == 0

        engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(bind=engine)
        session = sessionmaker(bind=engine)()
        try:
            events = [
                SimpleNamespace(id=index, **event)
                for index, event in enumerate(normalized, start=1)
            ]
            created = run_detection(session, events)
            session.flush()

            alerts = session.query(Alert).all()
            counts = {}
            for alert in alerts:
                counts[alert.rule_name] = counts.get(alert.rule_name, 0) + 1

            assert len(alerts) == 15
            assert len(created) == 15
            assert counts == {
                "Failed Login Detection": 11,
                "Repeated Failed Login Detection": 1,
                "Account-Based Detection": 2,
                "Suspicious Login Sequence": 1,
            }
            severities = {}
            for alert in alerts:
                severities.setdefault(alert.rule_name, set()).add(alert.severity)
            assert severities == {
                "Failed Login Detection": {"Low"},
                "Repeated Failed Login Detection": {"High"},
                "Account-Based Detection": {"Medium"},
                "Suspicious Login Sequence": {"High"},
            }
            assert not any(alert.rule_name == "Unknown Source IP" for alert in alerts)
        finally:
            session.close()
            engine.dispose()


def test_critical_sample_triggers_critical_alert():
    normalized, failed = parse_log(CRITICAL_SAMPLE.read_bytes(), CRITICAL_SAMPLE.name)
    assert failed == 0
    assert len(normalized) == 11

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    try:
        events = [
            SimpleNamespace(id=index, **event)
            for index, event in enumerate(normalized, start=1)
        ]
        created = run_detection(session, events)
        critical_alerts = [alert for alert in created if alert.severity == "Critical"]

        assert len(created) == 14
        assert len(critical_alerts) == 1
        assert critical_alerts[0].rule_name == "Critical Login After Failure Burst"
        assert len(critical_alerts[0].evidence["failed_event_ids"]) == 10
    finally:
        session.close()
        engine.dispose()
