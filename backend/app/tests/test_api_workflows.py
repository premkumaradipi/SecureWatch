from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.database import Base, engine
from app.main import app


TRACE = Path(__file__).resolve().parents[2] / "test_traces" / "securewatch_synthetic_traces.csv"


@pytest.fixture
def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as test_client:
        yield test_client
    Base.metadata.drop_all(bind=engine)


def register_and_authenticate(client):
    registration = client.post("/api/auth/register", json={
        "name": "Demo Analyst",
        "email": "demo.analyst@example.com",
        "password": "SecurePass123",
    })
    assert registration.status_code == 201
    login = client.post("/api/auth/login", json={
        "email": "demo.analyst@example.com",
        "password": "SecurePass123",
    })
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_synthetic_upload_search_reports_and_incident_workflow(client):
    headers = register_and_authenticate(client)
    content = TRACE.read_bytes()
    upload = client.post(
        "/api/uploads",
        headers=headers,
        files={"file": ("securewatch_synthetic_traces.csv", content, "text/csv")},
    )
    assert upload.status_code == 200
    assert upload.json()["imported_events"] == 14
    assert upload.json()["detected_alerts"] == 15
    assert upload.json()["status"] == "completed"

    duplicate = client.post(
        "/api/uploads",
        headers=headers,
        files={"file": ("same-content.csv", content, "text/csv")},
    )
    assert duplicate.status_code == 409

    event_page = client.get(
        "/api/events",
        headers=headers,
        params={"event_id": 4625, "start_date": "2026-12-05",
                "end_date": "2026-12-05", "page": 1, "page_size": 5},
    )
    assert event_page.status_code == 200
    assert event_page.json()["total"] == 11
    assert len(event_page.json()["items"]) == 5

    event_id = event_page.json()["items"][0]["id"]
    assert client.get(f"/api/events/{event_id}", headers=headers).status_code == 200

    dashboard = client.get(
        "/api/dashboard/summary",
        headers=headers,
        params={"start_date": "2026-12-05", "end_date": "2026-12-05"},
    )
    assert dashboard.json()["total_events"] == 14
    assert dashboard.json()["failed_logins"] == 11
    assert dashboard.json()["successful_logins"] == 3
    trends = client.get(
        "/api/dashboard/event-trends",
        headers=headers,
        params={"start_date": "2026-12-05", "end_date": "2026-12-05"},
    )
    assert trends.json() == [{
        "date": "2026-12-05", "events": 14, "successful": 3, "failed": 11,
    }]
    analytics = client.get("/api/dashboard/analytics", headers=headers)
    assert {item["username"]: item["count"] for item in
            analytics.json()["top_failed_usernames"]}["demo.admin"] == 5

    report = client.get("/api/reports/summary", headers=headers)
    assert len(report.json()["alert_details"]) == 15
    assert client.get("/api/reports/export/csv", headers=headers).headers[
        "content-type"
    ].startswith("text/csv")
    pdf = client.get("/api/reports/export/pdf", headers=headers)
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")

    alerts = client.get("/api/alerts", headers=headers)
    alert_id = alerts.json()["items"][0]["id"]
    incident = client.post("/api/incidents", headers=headers, json={
        "alert_id": alert_id,
        "title": "Synthetic trace investigation",
        "description": "Review the synthetic evidence and classify the indicator.",
    })
    assert incident.status_code == 200
    incident_id = incident.json()["id"]
    analyst_id = client.get("/api/auth/me", headers=headers).json()["id"]
    status_update = client.patch(
        f"/api/incidents/{incident_id}",
        headers=headers,
        json={"status": "Investigating", "assigned_to": analyst_id},
    )
    assert status_update.json()["status"] == "Investigating"
    assert status_update.json()["assigned_to"] == analyst_id
    note = client.post(
        f"/api/incidents/{incident_id}/notes",
        headers=headers,
        json={"note": "Reviewed synthetic evidence; no real host attribution."},
    )
    assert len(note.json()["investigation_notes"]) == 1
    detail = client.get(f"/api/incidents/{incident_id}", headers=headers)
    assert [entry["to_status"] for entry in detail.json()["history"]] == [
        "Investigating", "Open"
    ]


def test_upload_rejects_bad_file_type_and_reports_invalid_rows(client):
    headers = register_and_authenticate(client)
    unsupported = client.post(
        "/api/uploads", headers=headers,
        files={"file": ("events.exe", b"not a log", "application/octet-stream")},
    )
    assert unsupported.status_code == 400

    invalid_json = client.post(
        "/api/uploads", headers=headers,
        files={"file": ("events.json", b"{bad json", "application/json")},
    )
    assert invalid_json.status_code == 400

    partial = client.post(
        "/api/uploads", headers=headers,
        files={"file": ("partial.csv",
                        b"event_id,timestamp,username,source_ip\n9999,2026-12-05T12:00:00,user,\n",
                        "text/csv")},
    )
    assert partial.status_code == 200
    assert partial.json()["imported_events"] == 0
    assert partial.json()["failed_records"] == 1
    assert partial.json()["status"] == "partially_completed"
