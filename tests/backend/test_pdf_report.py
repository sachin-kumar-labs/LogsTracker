"""
Comprehensive test suite for SOC Incident Escalation PDF Report, Readiness Assessment,
and Ground-Truth Evaluation Engine.
"""

from pathlib import Path
import fitz  # PyMuPDF
import pytest

SAMPLE_LOGS_DIR = Path(__file__).resolve().parent.parent.parent / "sample_logs"


def test_ground_truth_evaluation_endpoint(client):
    """Test empirical ground-truth benchmark evaluation across sample_logs."""
    res = client.get("/api/v1/logs/evaluation/ground-truth")
    assert res.status_code == 200
    data = res.json()

    assert "summary_metrics" in data
    assert "rule_breakdown" in data

    summary = data["summary_metrics"]
    assert "Benchmark Suite" in summary["dataset_name"]
    assert summary["total_samples"] > 0
    assert summary["labeled_malicious_events"] > 0
    assert summary["true_positives"] > 0
    assert summary["false_positives"] == 0  # High precision heuristic
    assert summary["precision"] is not None
    assert summary["precision"] >= 0.9
    assert summary["recall"] is not None
    assert summary["f1_score"] is not None
    assert summary["accuracy"] is not None

    # Verify per-rule breakdowns
    breakdown = data["rule_breakdown"]
    assert "RULE_AUTH_BRUTE_FORCE_PATTERN" in breakdown
    assert "RULE_RAPID_ERROR_BURST" in breakdown
    assert "RULE_WEB_PATH_TRAVERSAL" in breakdown
    assert "RULE_SUSPICIOUS_SCANNER" in breakdown


def test_incident_assessment_readiness_and_pdf_generation(client):
    """Test end-to-end incident investigation, assessment, readiness, and PDF generation."""
    auth_log = SAMPLE_LOGS_DIR / "auth_bruteforce_sample.log"
    assert auth_log.exists(), "auth_bruteforce_sample.log fixture must exist"

    with open(auth_log, "rb") as f:
        upload_res = client.post(
            "/api/v1/logs/upload",
            files={"file": ("auth_bruteforce_sample.log", f, "text/plain")},
        )
    assert upload_res.status_code == 200
    upload_data = upload_res.json()
    analysis_id = upload_data["analysis_id"]
    findings = upload_data["findings"]
    assert len(findings) >= 1

    rule_id = findings[0]["rule_id"]

    # 1. Initial readiness before analyst review
    readiness_res = client.get(f"/api/v1/logs/{analysis_id}/report/readiness")
    assert readiness_res.status_code == 200
    readiness_data = readiness_res.json()
    assert readiness_data["overall_status"] == "NEEDS_ANALYST_REVIEW"
    assert len(readiness_data["findings_readiness"]) >= 1

    # 2. Check initial finding assessment (UNREVIEWED)
    get_assess_res = client.get(f"/api/v1/logs/{analysis_id}/findings/{rule_id}/assessment")
    assert get_assess_res.status_code == 200
    assert get_assess_res.json()["classification"] == "UNREVIEWED"

    # 3. Post analyst assessment (Mark as TRUE_POSITIVE)
    assessment_payload = {
        "rule_id": rule_id,
        "classification": "TRUE_POSITIVE",
        "classification_reason": "Repeated failed authentication attempts against multiple accounts from single external IP 192.0.2.45.",
        "analyst_name": "Analyst S. Sharma",
        "investigation_notes": "Correlated with edge firewall logs. Source IP observed in 7 SSH failed attempts.",
        "escalation_reason": "Confirmed unauthorized dictionary attack; IP requires immediate perimeter block.",
        "recommended_steps": [
            "Block 192.0.2.45 at perimeter border gateway.",
            "Verify whether any targeted user credentials succeeded subsequently.",
        ],
        "receiving_team": "SOC Tier 2 Analysts",
        "incident_status": "Escalated",
    }
    post_assess_res = client.post(
        f"/api/v1/logs/{analysis_id}/findings/{rule_id}/assessment",
        json=assessment_payload,
    )
    assert post_assess_res.status_code == 200
    assert post_assess_res.json()["classification"] == "TRUE_POSITIVE"

    # 4. Check readiness after review -> READY_TO_ESCALATE
    readiness_post_res = client.get(f"/api/v1/logs/{analysis_id}/report/readiness")
    assert readiness_post_res.status_code == 200
    assert readiness_post_res.json()["overall_status"] == "READY_TO_ESCALATE"

    # 5. Generate PDF report via POST
    report_req = {
        "report_mode": "complete",
        "analyst_name": "Analyst S. Sharma",
        "receiving_team": "SOC Tier 2 Analysts",
        "escalation_reason": "High-priority brute force activity.",
        "investigation_notes": "Primary triage complete. Edge firewall correlation confirmed.",
        "recommended_next_steps": [
            "Implement null-route block for 192.0.2.45.",
            "Review PAM auth audit logs for host server.",
        ],
    }
    pdf_res = client.post(f"/api/v1/logs/{analysis_id}/report/pdf", json=report_req)
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF-1.")
    assert len(pdf_res.content) > 10000

    # 6. Verify PDF structure using PyMuPDF
    doc = fitz.open(stream=pdf_res.content, filetype="pdf")
    assert doc.page_count >= 3
    # Check that text content includes report ID, finding details, and analyst name
    full_text = "".join(page.get_text() for page in doc)
    assert "Escalation Report" in full_text
    assert "Analyst S. Sharma" in full_text
    assert "192.0.2.45" in full_text
    assert "RULE_AUTH_BRUTE_FORCE_PATTERN" in full_text or "SSH Brute Force" in full_text
    assert "Page" in full_text
    doc.close()

    # 7. Generate PDF report via GET
    get_pdf_res = client.get(
        f"/api/v1/logs/{analysis_id}/report/pdf",
        params={"analyst_name": "Analyst S. Sharma", "report_mode": "complete"},
    )
    assert get_pdf_res.status_code == 200
    assert get_pdf_res.headers["content-type"] == "application/pdf"
    assert len(get_pdf_res.content) > 10000


def test_pdf_report_clean_log_negative_control(client):
    """Test PDF generation for negative control baseline log (no findings)."""
    syslog_path = SAMPLE_LOGS_DIR / "syslog_standard_sample.log"
    with open(syslog_path, "rb") as f:
        upload_res = client.post(
            "/api/v1/logs/upload",
            files={"file": ("syslog_standard_sample.log", f, "text/plain")},
        )
    assert upload_res.status_code == 200
    analysis_id = upload_res.json()["analysis_id"]

    # Readiness should be READY_TO_ESCALATE (clean baseline)
    readiness_res = client.get(f"/api/v1/logs/{analysis_id}/report/readiness")
    assert readiness_res.status_code == 200
    assert readiness_res.json()["overall_status"] == "READY_TO_ESCALATE"

    # PDF should generate cleanly
    pdf_res = client.get(f"/api/v1/logs/{analysis_id}/report/pdf")
    assert pdf_res.status_code == 200
    doc = fitz.open(stream=pdf_res.content, filetype="pdf")
    assert doc.page_count >= 2
    full_text = "".join(page.get_text() for page in doc)
    assert "Zero heuristic security findings flagged" in full_text or "Clean" in full_text
    doc.close()


def test_pdf_report_multi_findings_and_long_lines(client):
    """Test PDF generation with multiple findings and very long lines."""
    nginx_path = SAMPLE_LOGS_DIR / "nginx_web_scan_sample.log"
    with open(nginx_path, "rb") as f:
        upload_res = client.post(
            "/api/v1/logs/upload",
            files={"file": ("nginx_web_scan_sample.log", f, "text/plain")},
        )
    assert upload_res.status_code == 200
    analysis_id = upload_res.json()["analysis_id"]
    findings = upload_res.json()["findings"]
    assert len(findings) >= 2  # Has traversal and scanner probe

    pdf_res = client.post(
        f"/api/v1/logs/{analysis_id}/report/pdf",
        json={"report_mode": "complete", "analyst_name": "T2 Lead"},
    )
    assert pdf_res.status_code == 200
    doc = fitz.open(stream=pdf_res.content, filetype="pdf")
    assert doc.page_count >= 3
    doc.close()
