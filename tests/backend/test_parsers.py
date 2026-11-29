"""Unit tests for modular log parsers and format detection."""

from app.models import LogSeverity
from app.parsers import (
    GenericFallbackParser,
    LinuxAuthParser,
    ParserRegistry,
    StructuredAppLogParser,
    SyslogRFC3164Parser,
    SyslogRFC5424Parser,
    WebCombinedAccessParser,
    parser_registry,
)


def test_linux_auth_parser():
    parser = LinuxAuthParser()
    line = "Nov 27 08:13:10 server-prod-01 sshd[18240]: Failed password for invalid user admin from 192.0.2.45 port 41102 ssh2"
    assert parser.can_parse(line) is True

    entry = parser.parse_line(line_number=4, line_id=4, raw_line=line)
    assert entry is not None
    assert entry.line_number == 4
    assert entry.severity == LogSeverity.WARNING
    assert entry.source == "sshd[18240]"
    assert entry.ip_address == "192.0.2.45"
    assert "Failed password" in entry.message
    assert entry.is_parsed is True
    assert entry.timestamp is not None  # Normalized with year

    # Verify LinuxAuthParser rejects general non-auth daemons
    non_auth_line = "Nov 27 07:30:22 edge-router-01 diskmon[910]: WARNING: Partition /var/log usage reached 82% threshold."
    assert parser.can_parse(non_auth_line) is False
    assert parser.parse_line(line_number=5, line_id=5, raw_line=non_auth_line) is None

    systemd_line = "Nov 27 07:00:01 edge-router-01 systemd[1]: Starting Daily apt download activities..."
    assert parser.can_parse(systemd_line) is False


def test_linux_auth_vs_syslog_classification_fallthrough():
    """Verify general BSD syslog falls through to SyslogRFC3164Parser."""
    general_syslog_lines = [
        "Nov 27 07:00:01 edge-router-01 systemd[1]: Starting Daily apt download activities...",
        "Nov 27 07:15:10 edge-router-01 kernel: [ 4120.124501] [UFW BLOCK] IN=eth0 OUT= MAC=00:16:3e:2b:8c:12",
        "Nov 27 07:30:22 edge-router-01 diskmon[910]: WARNING: Partition /var/log usage reached 82% threshold.",
        "Nov 27 07:45:00 edge-router-01 dockerd[1450]: time=\"2026-11-27T07:45:00.102Z\" level=info msg=\"Container started\"",
    ]
    detected_fmt, preferred_parser = parser_registry.detect_format(general_syslog_lines)
    assert detected_fmt == "SYSLOG_RFC3164"
    assert preferred_parser is not None
    assert preferred_parser.format_id == "SYSLOG_RFC3164"

    entries, fmt = parser_registry.parse_lines(general_syslog_lines)
    assert fmt == "SYSLOG_RFC3164"
    assert all(e.is_parsed for e in entries)
    assert entries[0].source == "systemd[1]"
    assert entries[1].source == "kernel"
    assert entries[2].source == "diskmon[910]"


def test_syslog_rfc3164_parser():
    parser = SyslogRFC3164Parser()
    line = "Nov 27 07:30:22 edge-router-01 diskmon[910]: WARNING: Partition /var/log usage reached 82% threshold."
    assert parser.can_parse(line) is True

    entry = parser.parse_line(line_number=5, line_id=5, raw_line=line)
    assert entry is not None
    assert entry.severity == LogSeverity.WARNING
    assert entry.source == "diskmon[910]"
    assert "Partition /var/log usage" in entry.message
    assert entry.is_parsed is True


def test_syslog_rfc5424_parser():
    parser = SyslogRFC5424Parser()
    line = "<34>1 2026-11-27T08:12:00.123Z mymachine.example.com su 1234 ID47 - 'su root' failed for lonvick"
    assert parser.can_parse(line) is True

    entry = parser.parse_line(line_number=1, line_id=1, raw_line=line)
    assert entry is not None
    assert entry.severity == LogSeverity.CRITICAL  # pri 34: 34 % 8 = 2 -> CRITICAL
    assert entry.source == "su[1234]"
    assert "'su root' failed" in entry.message
    assert entry.is_parsed is True


def test_web_combined_access_parser():
    parser = WebCombinedAccessParser()
    line = '203.0.113.99 - - [27/Nov/2026:08:12:00 +0000] "GET /admin HTTP/1.1" 404 162 "-" "Nikto/2.1.6"'
    assert parser.can_parse(line) is True

    entry = parser.parse_line(line_number=5, line_id=5, raw_line=line)
    assert entry is not None
    assert entry.ip_address == "203.0.113.99"
    assert entry.severity == LogSeverity.WARNING  # 404 -> WARNING
    assert "GET /admin" in entry.message
    assert "Nikto/2.1.6" in entry.message
    assert entry.is_parsed is True


def test_structured_app_log_parser():
    parser = StructuredAppLogParser()
    line = "2026-11-27 08:21:05.110 [ERROR] [app.payment] GatewayTimeout: Upstream provider did not respond"
    assert parser.can_parse(line) is True

    entry = parser.parse_line(line_number=5, line_id=5, raw_line=line)
    assert entry is not None
    assert entry.severity == LogSeverity.ERROR
    assert entry.source == "app.payment"
    assert "GatewayTimeout" in entry.message
    assert entry.is_parsed is True


def test_generic_fallback_parser():
    parser = GenericFallbackParser()
    line = "RANDOM_UNSTRUCTURED_GARBAGE_NO_LEVEL_NO_IP_NO_DATE"
    assert parser.can_parse(line) is True

    entry = parser.parse_line(line_number=42, line_id=42, raw_line=line)
    assert entry.line_number == 42
    assert entry.severity == LogSeverity.UNKNOWN
    assert entry.is_parsed is False
    assert entry.parse_error == "UNRECOGNIZED_FORMAT"
    assert entry.raw == line


def test_line_preservation_and_sequential_ordering():
    raw_lines = [
        "Nov 27 08:12:01 server CRON[18204]: (root) CMD (/backup.sh)\n",
        "INVALID LINE 1 WITHOUT FORMAT\n",
        '198.51.100.10 - - [27/Nov/2026:08:10:01 +0000] "GET / HTTP/1.1" 200 612 "-" "Mozilla"\n',
        "\n",
        "2026-11-27 08:20:00 [INFO] [app.server] Starting worker\n",
    ]

    entries, fmt = parser_registry.parse_lines(raw_lines)
    assert len(entries) == 5
    # Strict 1-based sequential line ordering preserved
    for idx, e in enumerate(entries, start=1):
        assert e.line_number == idx
        assert e.id == idx

    # Check unparsed lines preserved
    assert entries[1].is_parsed is False
    assert entries[1].parse_error == "UNRECOGNIZED_FORMAT"

    # Empty line preserved
    assert entries[3].is_parsed is False
    assert entries[3].parse_error == "EMPTY_LINE"


def test_format_detection():
    # Auth log sample
    auth_lines = [
        "Nov 27 08:13:10 server sshd[18240]: Failed password for invalid user admin from 192.0.2.45 port 41102 ssh2",
        "Nov 27 08:13:14 server sshd[18242]: Failed password for invalid user admin from 192.0.2.45 port 41106 ssh2",
        "Nov 27 08:13:19 server sshd[18245]: Failed password for root from 192.0.2.45 port 41110 ssh2",
    ]
    detected, _ = parser_registry.detect_format(auth_lines)
    assert detected == "LINUX_AUTH"

    # Web log sample
    web_lines = [
        '198.51.100.10 - - [27/Nov/2026:08:10:01 +0000] "GET / HTTP/1.1" 200 612 "-" "Mozilla"',
        '198.51.100.10 - - [27/Nov/2026:08:10:02 +0000] "GET /style.css HTTP/1.1" 200 4521 "-" "Mozilla"',
    ]
    detected_web, _ = parser_registry.detect_format(web_lines)
    assert detected_web == "WEB_COMBINED"


def test_18_line_mixed_log_file_normalization_and_parsing():
    """
    Regression test for the 18-line mixed log test file.
    Guarantees:
    - 18/18 lines parsed (0 unparsed).
    - Format detected as 'MIXED'.
    - Timestamps normalized to ISO-8601 UTC strings.
    - Preserves 1-based sequential line numbering (1..18).
    - Severity distribution: 4 INFO, 9 WARNING, 5 ERROR, 0 CRITICAL, 0 UNKNOWN.
    - Security detections: 5 failed SSH logins and 2 web path traversals.
    """
    from app.analyzer import LogAnalyzer
    from app.detector import SecurityDetector

    mixed_18_lines = [
        "2026-11-28T10:00:00Z host-01 sshd[2101]: Failed password for invalid user admin from 203.0.113.45 port 50101 ssh2",
        "2026-11-28T10:00:35Z host-01 sshd[2102]: Failed password for invalid user admin from 203.0.113.45 port 50102 ssh2",
        "2026-11-28T10:01:10Z host-01 sshd[2103]: Failed password for invalid user admin from 203.0.113.45 port 50103 ssh2",
        "2026-11-28T10:01:45Z host-01 sshd[2104]: Failed password for invalid user admin from 203.0.113.45 port 50104 ssh2",
        "2026-11-28T10:02:20Z host-01 sshd[2105]: Failed password for invalid user admin from 203.0.113.45 port 50105 ssh2",
        "2026-11-28T10:03:00Z host-01 sshd[2106]: Accepted password for sachin from 192.0.2.20 port 50200 ssh2",
        '2026-11-28T10:04:12Z web-01 nginx: 203.0.113.77 - - [28/Nov/2026:10:04:12 +0000] "GET /../../etc/passwd HTTP/1.1" 400 162 "-" "Mozilla/5.0"',
        '2026-11-28T10:04:18Z web-01 nginx: 203.0.113.77 - - [28/Nov/2026:10:04:18 +0000] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.0"',
        '2026-11-28T10:04:24Z web-01 nginx: 203.0.113.77 - - [28/Nov/2026:10:04:24 +0000] "GET /admin HTTP/1.1" 404 153 "-" "curl/8.0"',
        "2026-11-28T10:05:00Z app-01 app[3101]: INFO User profile page loaded user_id=1042",
        "2026-11-28T10:05:08Z app-01 app[3102]: WARNING Request latency elevated endpoint=/api/orders duration_ms=1800",
        "2026-11-28T10:05:15Z app-01 app[3103]: ERROR Database connection timeout endpoint=/api/orders",
        "2026-11-28T10:05:20Z app-01 app[3104]: ERROR Database connection timeout endpoint=/api/orders",
        "2026-11-28T10:05:25Z app-01 app[3105]: ERROR Database connection timeout endpoint=/api/orders",
        "2026-11-28T10:05:30Z app-01 app[3106]: ERROR Database connection timeout endpoint=/api/orders",
        "2026-11-28T10:05:35Z app-01 app[3107]: ERROR Database connection timeout endpoint=/api/orders",
        "2026-11-28T10:06:00Z host-01 systemd[1]: Started scheduled cleanup task",
        "2026-11-28T10:07:00Z host-01 systemd[1]: Finished scheduled cleanup task",
    ]

    detected_format, pref_parser = parser_registry.detect_format(mixed_18_lines)
    assert detected_format == "MIXED"

    entries, fmt = parser_registry.parse_lines(mixed_18_lines)
    assert fmt == "MIXED"
    assert len(entries) == 18

    # 1. 100% parsed verification
    assert all(e.is_parsed for e in entries)
    assert sum(1 for e in entries if e.is_parsed) == 18
    assert sum(1 for e in entries if not e.is_parsed) == 0

    # 2. Sequential line numbers and timestamps
    for idx, e in enumerate(entries, start=1):
        assert e.line_number == idx
        assert e.id == idx
        assert e.timestamp is not None
        assert "2026-11-28" in e.timestamp

    # 3. Specific line type verification
    # Lines 1-5: SSH failed auth
    for e in entries[0:5]:
        assert e.severity == LogSeverity.WARNING
        assert e.source.startswith("sshd[")
        assert e.ip_address == "203.0.113.45"
        assert "Failed password" in e.message

    # Line 6: SSH accepted auth
    assert entries[5].severity == LogSeverity.INFO
    assert entries[5].source == "sshd[2106]"
    assert entries[5].ip_address == "192.0.2.20"
    assert "Accepted password" in entries[5].message

    # Lines 7-9: Web requests
    assert entries[6].severity == LogSeverity.WARNING  # HTTP 400
    assert entries[6].source == "nginx"
    assert entries[6].ip_address == "203.0.113.77"
    assert "GET /../../etc/passwd" in entries[6].message

    assert entries[7].severity == LogSeverity.WARNING  # HTTP 404
    assert entries[7].source == "nginx"
    assert "GET /.env" in entries[7].message

    assert entries[8].severity == LogSeverity.WARNING  # HTTP 404
    assert entries[8].source == "nginx"
    assert "GET /admin" in entries[8].message

    # Lines 10-16: Structured application logs
    assert entries[9].severity == LogSeverity.INFO
    assert entries[9].source == "app[3101]"
    assert "User profile page loaded" in entries[9].message

    assert entries[10].severity == LogSeverity.WARNING
    assert entries[10].source == "app[3102]"
    assert "Request latency elevated" in entries[10].message

    for e in entries[11:16]:
        assert e.severity == LogSeverity.ERROR
        assert e.source.startswith("app[")
        assert "Database connection timeout" in e.message

    # Lines 17-18: Syslog systemd
    assert entries[16].severity == LogSeverity.INFO
    assert entries[16].source == "systemd[1]"
    assert "Started scheduled cleanup task" in entries[16].message

    assert entries[17].severity == LogSeverity.INFO
    assert entries[17].source == "systemd[1]"
    assert "Finished scheduled cleanup task" in entries[17].message

    # 4. Summary and Analytics Aggregation
    findings = SecurityDetector.evaluate_all(entries)
    summary = LogAnalyzer.calculate_summary(
        analysis_id="test_analysis_18",
        filename="logstracker_mixed_test.log",
        file_size_bytes=2048,
        entries=entries,
        detected_format=fmt,
        findings_count=len(findings),
    )

    assert summary.total_lines == 18
    assert summary.parsed_lines == 18
    assert summary.unparsed_lines == 0
    assert summary.parsing_success_rate == 100.0
    assert summary.detected_format == "MIXED"
    assert summary.severity_distribution == {
        "INFO": 4,
        "WARNING": 9,
        "ERROR": 5,
        "CRITICAL": 0,
        "UNKNOWN": 0,
    }

    analytics = LogAnalyzer.compute_detailed_analytics(entries)
    assert len(analytics["top_sources"]) > 0
    sources_dict = {s["source"]: s["count"] for s in analytics["top_sources"]}
    assert "nginx" in sources_dict
    assert "systemd[1]" in sources_dict
    assert len(analytics["timeline"]) == 1
    assert analytics["timeline"][0]["time"] == "2026-11-28 10:00"
    assert analytics["timeline"][0]["count"] == 18

    # 5. Security Findings Verification
    rule_ids = {f.rule_id for f in findings}
    assert "RULE_AUTH_BRUTE_FORCE_PATTERN" in rule_ids
    assert "RULE_WEB_PATH_TRAVERSAL" in rule_ids

    auth_finding = next(f for f in findings if f.rule_id == "RULE_AUTH_BRUTE_FORCE_PATTERN")
    assert auth_finding.count == 5
    assert auth_finding.evidence_line_numbers == [1, 2, 3, 4, 5]
    assert auth_finding.involved_ips == ["203.0.113.45"]

    traversal_finding = next(f for f in findings if f.rule_id == "RULE_WEB_PATH_TRAVERSAL")
    assert traversal_finding.count == 2
    assert traversal_finding.evidence_line_numbers == [7, 8]
    assert "203.0.113.77" in traversal_finding.involved_ips


def test_genuinely_malformed_lines_remain_unparsed_with_raw_preserved():
    """
    Verify genuinely malformed and unparseable lines:
    - Remain is_parsed=False
    - Severity is UNKNOWN
    - Raw line is exactly preserved
    - parse_error is set appropriately
    - Never falsely marked as parsed.
    """
    malformed_lines = [
        "@@@@ CORRUPTED BINARY GARBAGE \x00\x01\x02 $$$$",
        "Truncated line with no timestamp or tag",
        "",
        "   ",
        "2026-11-28 random words without any log pattern or colon or status",
    ]

    entries, fmt = parser_registry.parse_lines(malformed_lines)
    assert fmt == "UNKNOWN"
    assert len(entries) == 5

    for idx, e in enumerate(entries, start=1):
        assert e.line_number == idx
        assert e.is_parsed is False
        assert e.severity == LogSeverity.UNKNOWN
        assert e.parse_error in ("UNRECOGNIZED_FORMAT", "EMPTY_LINE")

    # Empty and whitespace lines
    assert entries[2].parse_error == "EMPTY_LINE"
    assert entries[3].parse_error == "EMPTY_LINE"

    # Raw contents preserved
    assert entries[0].raw == "@@@@ CORRUPTED BINARY GARBAGE \x00\x01\x02 $$$$"
    assert entries[1].raw == "Truncated line with no timestamp or tag"
