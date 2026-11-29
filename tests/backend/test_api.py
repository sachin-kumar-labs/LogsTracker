"""End-to-end integration tests for LogsTracker REST API."""

import io
import pytest
from app.config import settings


def test_upload_and_full_workflow(client):
    # 1. Upload sample auth log
    log_content = (
        "Nov 27 08:13:10 server sshd[18240]: Failed password for invalid user admin from 192.0.2.45 port 41102 ssh2\n"
        "Nov 27 08:13:14 server sshd[18242]: Failed password for invalid user admin from 192.0.2.45 port 41106 ssh2\n"
        "Nov 27 08:13:19 server sshd[18245]: Failed password for root from 192.0.2.45 port 41110 ssh2\n"
        "Nov 27 08:13:24 server sshd[18249]: Failed password for root from 192.0.2.45 port 41114 ssh2\n"
        "Nov 27 08:13:30 server sshd[18252]: Failed password for root from 192.0.2.45 port 41118 ssh2\n"
        "Nov 27 08:13:35 server sshd[18256]: Failed password for invalid user test from 192.0.2.45 port 41122 ssh2\n"
        "Nov 27 08:14:02 server sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash password=SuperSecretPassword123\n"
    )

    files = {"file": ("test_auth.log", log_content.encode("utf-8"), "text/plain")}
    upload_res = client.post("/api/v1/logs/upload", files=files)
    assert upload_res.status_code == 200
    upload_data = upload_res.json()

    assert "analysis_id" in upload_data
    analysis_id = upload_data["analysis_id"]
    summary = upload_data["summary"]
    assert summary["total_lines"] == 7
    assert summary["detected_format"] == "LINUX_AUTH"
    assert len(upload_data["findings"]) >= 1

    # Verify that password in line 7 is redacted in the findings / entries!
    assert "SuperSecretPassword123" not in str(upload_data)

    # 2. Get Analysis Summary endpoint
    summary_res = client.get(f"/api/v1/logs/{analysis_id}")
    assert summary_res.status_code == 200
    assert summary_res.json()["summary"]["total_lines"] == 7

    # 3. Get Log Entries (Pagination & Filtering)
    entries_res = client.get(
        f"/api/v1/logs/{analysis_id}/entries",
        params={"page": 1, "page_size": 5, "severity": "WARNING"},
    )
    assert entries_res.status_code == 200
    entries_data = entries_res.json()
    assert len(entries_data["items"]) == 5
    assert entries_data["total"] == 6  # 6 failed password lines
    assert entries_data["page"] == 1
    assert entries_data["total_pages"] == 2

    # Verify line 7 redaction in entries
    all_entries_res = client.get(
        f"/api/v1/logs/{analysis_id}/entries",
        params={"page": 1, "page_size": 20},
    )
    all_text = str(all_entries_res.json())
    assert "SuperSecretPassword123" not in all_text
    assert "password=[REDACTED]" in all_text

    # 4. Get Findings
    findings_res = client.get(f"/api/v1/logs/{analysis_id}/findings")
    assert findings_res.status_code == 200
    findings = findings_res.json()
    assert any(f["rule_id"] == "RULE_AUTH_BRUTE_FORCE_PATTERN" for f in findings)

    # 5. Export CSV
    export_csv_res = client.get(f"/api/v1/logs/{analysis_id}/export?format=csv")
    assert export_csv_res.status_code == 200
    assert export_csv_res.headers["content-type"] == "text/csv; charset=utf-8"
    assert "attachment; filename=" in export_csv_res.headers["content-disposition"]
    csv_text = export_csv_res.text
    assert "line_number,timestamp,raw_timestamp,severity,source,ip_address,message,is_parsed,parse_error,raw" in csv_text
    assert "SuperSecretPassword123" not in csv_text
    assert "password=[REDACTED]" in csv_text

    # 6. Export JSON
    export_json_res = client.get(f"/api/v1/logs/{analysis_id}/export?format=json")
    assert export_json_res.status_code == 200
    assert export_json_res.headers["content-type"] == "application/json"
    assert "SuperSecretPassword123" not in export_json_res.text


def test_upload_empty_session_not_found(client):
    import uuid
    random_id = str(uuid.uuid4())
    res = client.get(f"/api/v1/logs/{random_id}")
    assert res.status_code == 404
    assert "Session expired or analysis ID not found" in res.json()["detail"]
