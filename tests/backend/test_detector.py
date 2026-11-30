"""Unit tests for heuristic security event detection rules."""

from pathlib import Path
from app.detector import SecurityDetector
from app.models import FindingSeverity, LogSeverity, ParsedLogEntry
from app.parsers import parser_registry

SAMPLE_LOGS_DIR = Path(__file__).resolve().parent.parent.parent / "sample_logs"


def test_detect_auth_bruteforce():
    # 6 failed passwords within 40 seconds from 192.0.2.45
    lines = [
        f"Nov 27 08:13:{10 + i * 5} server sshd[18240]: Failed password for invalid user admin from 192.0.2.45 port 41102 ssh2"
        for i in range(6)
    ]
    entries, _ = parser_registry.parse_lines(lines)
    findings = SecurityDetector.detect_auth_bruteforce(entries)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "RULE_AUTH_BRUTE_FORCE_PATTERN"
    assert finding.severity == FindingSeverity.HIGH
    assert finding.count == 6
    assert "192.0.2.45" in finding.involved_ips
    assert len(finding.evidence_line_numbers) == 6


def test_detect_auth_bruteforce_insufficient_attempts():
    # Only 3 attempts -> below threshold of 5
    lines = [
        f"Nov 27 08:13:{10 + i * 5} server sshd[18240]: Failed password for invalid user admin from 192.0.2.45 port 41102 ssh2"
        for i in range(3)
    ]
    entries, _ = parser_registry.parse_lines(lines)
    findings = SecurityDetector.detect_auth_bruteforce(entries)
    assert len(findings) == 0


def test_detect_rapid_error_burst():
    # 25 error lines in 30 seconds
    lines = [
        f"2026-11-27 08:21:{i:02d}.000 [ERROR] [app.payment] Error event {i}"
        for i in range(25)
    ]
    entries, _ = parser_registry.parse_lines(lines)
    findings = SecurityDetector.detect_rapid_error_burst(entries)

    assert len(findings) >= 1
    assert findings[0].rule_id == "RULE_RAPID_ERROR_BURST"
    assert findings[0].severity == FindingSeverity.MEDIUM
    assert findings[0].count >= 20


def test_detect_web_path_traversal():
    lines = [
        '203.0.113.99 - - [27/Nov/2026:08:12:04 +0000] "GET /../../../../etc/passwd HTTP/1.1" 400 166 "-" "Nikto"',
        '203.0.113.99 - - [27/Nov/2026:08:12:03 +0000] "GET /.env HTTP/1.1" 403 162 "-" "Nikto"',
    ]
    entries, _ = parser_registry.parse_lines(lines)
    findings = SecurityDetector.detect_web_path_traversal(entries)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "RULE_WEB_PATH_TRAVERSAL"
    assert finding.severity == FindingSeverity.HIGH
    assert finding.count == 2
    assert "203.0.113.99" in finding.involved_ips
    assert 1 in finding.evidence_line_numbers
    assert 2 in finding.evidence_line_numbers


def test_detect_suspicious_scanner_user_agent():
    lines = [
        '203.0.113.99 - - [27/Nov/2026:08:12:00 +0000] "GET /admin HTTP/1.1" 404 162 "-" "Nikto/2.1.6"',
        '203.0.113.99 - - [27/Nov/2026:08:12:05 +0000] "GET /api HTTP/1.1" 500 528 "-" "sqlmap/1.5.2"',
    ]
    entries, _ = parser_registry.parse_lines(lines)
    findings = SecurityDetector.detect_suspicious_scanner(entries)

    assert len(findings) >= 1
    assert findings[0].rule_id == "RULE_SUSPICIOUS_SCANNER"
    assert findings[0].severity == FindingSeverity.MEDIUM
    assert "203.0.113.99" in findings[0].involved_ips


def test_sample_files_detection_evaluation():
    # Test sample logs directly from sample_logs directory
    with open(SAMPLE_LOGS_DIR / "auth_bruteforce_sample.log", "r", encoding="utf-8") as f:
        auth_lines = f.readlines()
    entries_auth, _ = parser_registry.parse_lines(auth_lines)
    findings_auth = SecurityDetector.evaluate_all(entries_auth)
    rule_ids_auth = [f.rule_id for f in findings_auth]
    assert "RULE_AUTH_BRUTE_FORCE_PATTERN" in rule_ids_auth

    with open(SAMPLE_LOGS_DIR / "nginx_web_scan_sample.log", "r", encoding="utf-8") as f:
        web_lines = f.readlines()
    entries_web, _ = parser_registry.parse_lines(web_lines)
    findings_web = SecurityDetector.evaluate_all(entries_web)
    rule_ids_web = [f.rule_id for f in findings_web]
    assert "RULE_WEB_PATH_TRAVERSAL" in rule_ids_web
    assert "RULE_SUSPICIOUS_SCANNER" in rule_ids_web

    with open(SAMPLE_LOGS_DIR / "app_runtime_sample.log", "r", encoding="utf-8") as f:
        app_lines = f.readlines()
    entries_app, _ = parser_registry.parse_lines(app_lines)
    findings_app = SecurityDetector.evaluate_all(entries_app)
    rule_ids_app = [f.rule_id for f in findings_app]
    assert "RULE_RAPID_ERROR_BURST" in rule_ids_app
    burst_finding = next(f for f in findings_app if f.rule_id == "RULE_RAPID_ERROR_BURST")
    assert burst_finding.count >= 20
    assert burst_finding.severity == FindingSeverity.MEDIUM
