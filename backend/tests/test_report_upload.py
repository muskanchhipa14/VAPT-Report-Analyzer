import io
import os
import pytest
from fastapi.testclient import TestClient
from reportlab.pdfgen import canvas
from app.main import app
from app.core.database import SessionLocal
from app.models.user import User
from app.core.security import create_access_token
from app.services.pdf_parser import parse_vapt_pdf, parse_vapt_text

client = TestClient(app)


@pytest.fixture(scope="module")
def auth_header():
    db = SessionLocal()
    user = db.query(User).filter(User.email == "test_upload_user@example.com").first()
    if not user:
        user = User(
            name="Upload Test User",
            email="test_upload_user@example.com",
            password="SecretPassword123!",
            role="user"
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    token = create_access_token({"sub": user.email})
    db.close()
    return {"Authorization": f"Bearer {token}"}


def _build_pdf_bytes(lines: list[str]) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    y = 750
    for line in lines:
        c.drawString(72, y, line)
        y -= 18
    c.save()
    buf.seek(0)
    return buf.getvalue()


def test_upload_image_report_no_false_positives(auth_header):
    # Minimal 1x1 blank PNG byte stream with no VAPT text should yield 0 findings
    png_bytes = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
        b"\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\rIDATx\x9cc\xf8\xff\xff?"
        b"\x03\x00\x05\xfe\x02\xfe\xa7\x35\x81\x84\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    response = client.post(
        "/reports/upload",
        files={"file": ("vulnerability_scan_screenshot.png", io.BytesIO(png_bytes), "image/png")},
        headers=auth_header
    )
    assert response.status_code == 200
    data = response.json()
    assert data["message"] == "Report uploaded and parsed successfully"
    assert data["filename"] == "vulnerability_scan_screenshot.png"
    assert data["status"] == "Completed"
    assert data["vulnerabilities_count"] == 0
    assert data["detected_vulnerabilities"] == []


def test_upload_non_vapt_pdf_no_false_positives(auth_header):
    """
    A benign academic/business PDF containing words like 'descriptive', 'keywords',
    'password assistance', 'script', or 'key' must produce 0 vulnerabilities.
    """
    pdf_bytes = _build_pdf_bytes([
        "Future of Organizations and Work After the 4th Industrial Revolution",
        "Keywords: Artificial intelligence, Chatbot, Machine learning",
        "1.1 Overview: A Descriptive-Correlational Study on chatbots.",
        "In government agencies, 90% of calls are for basic password assistance.",
        "This manuscript describes key findings from the literature review.",
    ])
    response = client.post(
        "/api/analyze/report",
        files={"file": ("academic_chapter.pdf", io.BytesIO(pdf_bytes), "application/pdf")},
        headers=auth_header
    )
    assert response.status_code == 200
    data = response.json()
    assert data["vulnerabilities_count"] == 0
    assert data["findings"] == []


def test_non_vapt_text_no_false_positives():
    prose = (
        "Meeting Agenda: Discuss SQL database migration, script deployment schedule, "
        "and password rotation policy for the upcoming quarter. Key action items attached."
    )
    findings = parse_vapt_text(prose, report_name="meeting_notes.txt")
    assert findings == []


def test_real_sample_vapt_pdfs_authentic_extraction():
    uploads_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "uploads")
    db = SessionLocal()
    try:
        sample_pdf = os.path.join(uploads_dir, "sample_vapt_report.pdf")
        if os.path.exists(sample_pdf):
            vulns = parse_vapt_pdf(sample_pdf, "sample_vapt_report.pdf", db=db)
            assert len(vulns) == 3
            xss = next(v for v in vulns if v.cwe_id == "CWE-79")
            assert xss.severity == "Medium"
            assert "/profile" in xss.file_name
            assert xss.line_number is None

        assessment_pdf = os.path.join(uploads_dir, "VAPT_Assessment_Report.pdf")
        if os.path.exists(assessment_pdf):
            vulns = parse_vapt_pdf(assessment_pdf, "VAPT_Assessment_Report.pdf", db=db)
            assert len(vulns) == 4
            assert all(v.line_number is None for v in vulns)
            sevs = {v.severity for v in vulns}
            assert sevs == {"High", "Medium", "Low", "Info"}

        full_pdf = os.path.join(uploads_dir, "VAPT_Security_Assessment_Report_2026.pdf")
        if os.path.exists(full_pdf):
            vulns = parse_vapt_pdf(full_pdf, "VAPT_Security_Assessment_Report_2026.pdf", db=db)
            assert len(vulns) == 10
            sqli = next(v for v in vulns if v.cwe_id == "CWE-89")
            assert sqli.severity == "Critical"
            assert sqli.file_name == "login.py"
            assert sqli.line_number == 45
    finally:
        db.close()


def test_upload_invalid_extension(auth_header):
    response = client.post(
        "/reports/upload",
        files={"file": ("malicious_script.exe", io.BytesIO(b"binary data"), "application/octet-stream")},
        headers=auth_header
    )
    assert response.status_code == 400
    assert "Only PDF, DOCX, and Image files" in response.json()["detail"]
