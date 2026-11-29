from datetime import datetime, timezone
import pytest
from pydantic import ValidationError

from app.models import (
    AnalysisSummary,
    ExportFormat,
    ExportRequest,
    ExportScope,
    FindingSeverity,
    LogSeverity,
    ParsedLogEntry,
    SecurityEvidence,
    SecurityFinding,
    TimeRange,
    TopIpEntry,
)


def test_parsed_log_entry_valid():
    entry = ParsedLogEntry(
        id=1,
        line_number=1,
        timestamp=datetime.now(timezone.utc),
        raw_timestamp="2026-11-27 10:00:00",
        severity=LogSeverity.ERROR,
        source="sshd",
        ip_address="192.0.2.1",
        message="Failed password for root",
        raw="Nov 27 10:00:00 server sshd[123]: Failed password for root from 192.0.2.1",
        is_parsed=True,
    )
    assert entry.id == 1
    assert entry.line_number == 1
    assert entry.severity == LogSeverity.ERROR
    assert entry.is_parsed is True
    assert entry.parse_error is None


def test_parsed_log_entry_line_number_must_be_positive():
    with pytest.raises(ValidationError):
        ParsedLogEntry(
            id=1,
            line_number=0,  # Invalid: must be >= 1
            message="Test",
            raw="Test",
        )

    with pytest.raises(ValidationError):
        ParsedLogEntry(
            id=1,
            line_number=-5,  # Invalid: must be >= 1
            message="Test",
            raw="Test",
        )


def test_all_log_severity_enums():
    valid_severities = {"INFO", "WARNING", "ERROR", "CRITICAL", "UNKNOWN"}
    for sev in LogSeverity:
        assert sev.value in valid_severities


def test_security_finding_and_evidence():
    evidence = SecurityEvidence(
        line_numbers=[12, 13, 14, 15, 16],
        sample_lines=["Failed password for root", "Failed password for admin"],
        time_window_seconds=120.5,
        involved_ips=["192.0.2.10"],
        involved_users=["root", "admin"],
    )

    finding = SecurityFinding(
        rule_id="RULE_AUTH_BRUTE_FORCE",
        rule_name="Authentication Brute Force Burst",
        severity=FindingSeverity.HIGH,
        description="5 failed logins detected within 2 minutes",
        explanation="Suspicious repeated failed authentication attempts from a single source IP.",
        count=5,
        evidence=evidence,
    )

    assert finding.rule_id == "RULE_AUTH_BRUTE_FORCE"
    assert finding.severity == FindingSeverity.HIGH
    assert len(finding.evidence.line_numbers) == 5
    assert finding.evidence.time_window_seconds == 120.5


def test_analysis_summary_validation():
    summary = AnalysisSummary(
        analysis_id="c161a48c-7b4a-441d-8e99-478c888a4098",
        filename="auth.log",
        file_size_bytes=1024,
        total_lines=50,
        parsed_lines=48,
        unparsed_lines=2,
        parsing_success_rate=96.0,
        detected_format="Linux Auth (sshd)",
        severity_distribution={"INFO": 40, "ERROR": 8, "UNKNOWN": 2},
        top_ip_addresses=[TopIpEntry(ip="192.0.2.1", count=10)],
        time_range=TimeRange(),
        security_findings_count=1,
    )
    assert summary.parsing_success_rate == 96.0
    assert summary.total_lines == 50
    assert summary.file_size_bytes == 1024


def test_analysis_summary_invalid_rate():
    with pytest.raises(ValidationError):
        AnalysisSummary(
            analysis_id="valid-id",
            filename="auth.log",
            file_size_bytes=100,
            total_lines=10,
            parsed_lines=10,
            unparsed_lines=0,
            parsing_success_rate=105.0,  # Invalid: > 100
            detected_format="Generic",
        )


def test_export_request_defaults_and_validation():
    req = ExportRequest()
    assert req.scope == ExportScope.ALL
    assert req.format == ExportFormat.CSV

    filtered_req = ExportRequest(
        scope=ExportScope.FILTERED,
        format=ExportFormat.JSON,
        severity=LogSeverity.CRITICAL,
        ip="192.0.2.5",
        search="timeout",
    )
    assert filtered_req.scope == ExportScope.FILTERED
    assert filtered_req.format == ExportFormat.JSON
    assert filtered_req.severity == LogSeverity.CRITICAL
