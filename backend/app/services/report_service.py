import csv
import io
import textwrap
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import Alert, Incident, SecurityEvent


def summary(db: Session) -> dict:
    total = db.query(SecurityEvent).count()
    successful = db.query(SecurityEvent).filter(SecurityEvent.login_status == "Success").count()
    failed = db.query(SecurityEvent).filter(SecurityEvent.login_status == "Failed").count()
    alerts = db.query(Alert).count()
    severity = {
        level: count
        for level, count in db.query(Alert.severity, func.count(Alert.id))
        .group_by(Alert.severity).all()
    }
    incidents = db.query(Incident).order_by(Incident.created_at.desc()).all()
    return {"generated_at": datetime.utcnow().isoformat(), "total_events": total,
            "successful_logins": successful, "failed_logins": failed,
            "suspicious_activities": alerts, "alert_severity": severity,
            "incident_count": len(incidents),
            "incident_details": [{
                "id": item.id, "title": item.title, "status": item.status,
                "description": item.description, "notes": item.investigation_notes or [],
                "created_at": item.created_at.isoformat(),
            } for item in incidents],
            "alert_details": [{
                "id": item.id, "title": item.title, "rule_name": item.rule_name,
                "severity": item.severity, "status": item.status,
                "username": item.username, "source_ip": item.source_ip,
                "created_at": item.created_at.isoformat(),
            } for item in db.query(Alert).order_by(Alert.created_at.desc()).all()]}


def _spreadsheet_safe(value) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def csv_report(db: Session) -> bytes:
    data = summary(db)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["SecureWatch Security Report"])
    writer.writerow(["Generated", data["generated_at"]])
    writer.writerow(["Metric", "Value"])
    writer.writerow(["Total security events", data["total_events"]])
    writer.writerow(["Successful logins", data["successful_logins"]])
    writer.writerow(["Failed logins", data["failed_logins"]])
    writer.writerow(["Suspicious activities", data["suspicious_activities"]])
    writer.writerow(["Incidents", data["incident_count"]])
    writer.writerow([])
    writer.writerow(["Severity", "Count"])
    for severity, count in data["alert_severity"].items():
        writer.writerow([severity, count])
    writer.writerow([])
    writer.writerow(["Alerts"])
    writer.writerow(["ID", "Title", "Rule", "Severity", "Status", "Username", "Source IP", "Created"])
    for alert in data["alert_details"]:
        writer.writerow([_spreadsheet_safe(alert[key]) for key in
                         ("id", "title", "rule_name", "severity", "status",
                          "username", "source_ip", "created_at")])
    writer.writerow([])
    writer.writerow(["Incidents"])
    writer.writerow(["ID", "Title", "Status", "Description", "Created", "Investigation notes"])
    for incident in data["incident_details"]:
        writer.writerow([
            _spreadsheet_safe(incident["id"]),
            _spreadsheet_safe(incident["title"]),
            _spreadsheet_safe(incident["status"]),
            _spreadsheet_safe(incident["description"]),
            _spreadsheet_safe(incident["created_at"]),
            _spreadsheet_safe("; ".join(note.get("note", "") for note in incident["notes"])),
        ])
    return output.getvalue().encode("utf-8")


def pdf_report(db: Session) -> bytes:
    data = summary(db)
    output = io.BytesIO()
    pdf = canvas.Canvas(output, pagesize=A4)
    width, height = A4
    pdf.setFillColor(colors.HexColor("#0B1120"))
    pdf.rect(0, 0, width, height, fill=1, stroke=0)
    pdf.setFillColor(colors.white)
    pdf.setFont("Helvetica-Bold", 18)
    pdf.drawString(40, height - 50, "SecureWatch Security Report")
    pdf.setFont("Helvetica", 10)
    pdf.drawString(40, height - 75, f"Generated: {data['generated_at']}")
    y = height - 120
    rows = [
        ("Total security events", data["total_events"]),
        ("Successful logins", data["successful_logins"]),
        ("Failed logins", data["failed_logins"]),
        ("Suspicious activities", data["suspicious_activities"]),
        ("Incidents", data["incident_count"]),
    ]
    for label, value in rows:
        pdf.setFillColor(colors.HexColor("#94A3B8"))
        pdf.drawString(40, y, label)
        pdf.setFillColor(colors.HexColor("#06B6D4"))
        pdf.drawRightString(width - 40, y, str(value))
        y -= 28
    pdf.setFillColor(colors.white)
    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(40, y - 6, "Alert severity summary")
    y -= 28
    pdf.setFont("Helvetica", 10)
    for severity, count in data["alert_severity"].items():
        pdf.drawString(40, y, f"{severity}: {count}")
        y -= 18

    def draw_section(title: str, items: list[dict], lines_for_item):
        nonlocal y
        if y < 70:
            pdf.showPage()
            y = height - 50
            pdf.setFillColor(colors.white)
        pdf.setFont("Helvetica-Bold", 12)
        pdf.drawString(40, y, title)
        y -= 22
        pdf.setFont("Helvetica", 9)
        for item in items:
            for line in lines_for_item(item):
                if y < 50:
                    pdf.showPage()
                    y = height - 50
                    pdf.setFillColor(colors.white)
                    pdf.setFont("Helvetica", 9)
                for segment in textwrap.wrap(str(line), width=95) or [""]:
                    pdf.drawString(40, y, segment)
                    y -= 13
            y -= 6

    draw_section("Alert investigation details", data["alert_details"], lambda item: [
        f"#{item['id']} [{item['severity']}] {item['title']} - {item['status']}",
        f"Rule: {item['rule_name']} | User: {item['username'] or 'Unavailable'} | IP: {item['source_ip'] or 'Unavailable'}",
    ])
    draw_section("Incident investigation details", data["incident_details"], lambda item: [
        f"#{item['id']} [{item['status']}] {item['title']}",
        item["description"],
        *[f"Note: {note.get('note', '')}" for note in item["notes"]],
    ])
    pdf.save()
    return output.getvalue()
