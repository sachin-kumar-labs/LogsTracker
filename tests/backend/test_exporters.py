"""Unit and streaming integration tests for LogExporter."""

import io
import csv
from app.models import LogSeverity, ParsedLogEntry
from app.exporters import LogExporter


def make_dummy_entry(line_num: int, severity: LogSeverity = LogSeverity.INFO, msg: str = "Test message") -> ParsedLogEntry:
    return ParsedLogEntry(
        id=line_num,
        line_number=line_num,
        timestamp="2026-11-27T08:12:00+00:00",
        raw_timestamp="Nov 27 08:12:00",
        severity=severity,
        source="sshd",
        ip_address="192.0.2.1",
        message=msg,
        raw=f"Nov 27 08:12:00 host sshd: {msg}",
        is_parsed=True,
    )


def test_stream_entries_csv_empty():
    """Verify empty entries list yields only the CSV header row."""
    chunks = list(LogExporter.stream_entries_csv([]))
    assert len(chunks) == 1
    header = chunks[0].strip()
    assert header == "line_number,timestamp,raw_timestamp,severity,source,ip_address,message,is_parsed,parse_error,raw"


def test_stream_entries_csv_small_and_redaction():
    """Verify small entries list yields correct columns and redacts sensitive credentials."""
    entries = [
        make_dummy_entry(1, LogSeverity.INFO, "User login successful"),
        make_dummy_entry(2, LogSeverity.WARNING, "Password auth failed password=SuperSecretValue123"),
        make_dummy_entry(3, LogSeverity.ERROR, "Bearer token failure Authorization: Bearer secret-token-xyz"),
    ]

    csv_text = "".join(LogExporter.stream_entries_csv(entries))
    lines = csv_text.strip().split("\n")
    assert len(lines) == 4  # Header + 3 rows

    # Verify header
    assert lines[0] == "line_number,timestamp,raw_timestamp,severity,source,ip_address,message,is_parsed,parse_error,raw"

    # Verify credential redaction
    assert "SuperSecretValue123" not in csv_text
    assert "password=[REDACTED]" in csv_text
    assert "secret-token-xyz" not in csv_text
    assert "Bearer [REDACTED]" in csv_text


def test_stream_entries_csv_large_chunking():
    """Verify large list of entries streams properly in chunks without data loss."""
    total_entries = 2500
    entries = [make_dummy_entry(i) for i in range(1, total_entries + 1)]

    # Stream with small chunk_size to test generator iteration
    chunk_size = 500
    chunks = list(LogExporter.stream_entries_csv(entries, chunk_size=chunk_size))

    # Expect header chunk + 5 data chunks = 6 chunks
    assert len(chunks) == 6
    full_csv = "".join(chunks)

    # Parse resulting CSV with standard csv.reader
    reader = csv.reader(io.StringIO(full_csv))
    rows = list(reader)

    assert len(rows) == total_entries + 1  # Header + 2500 data rows
    assert rows[0][0] == "line_number"
    assert rows[1][0] == "1"
    assert rows[-1][0] == str(total_entries)


def test_stream_entries_csv_filtering():
    """Verify severity and search filters apply properly to streamed CSV chunks."""
    entries = [
        make_dummy_entry(1, LogSeverity.INFO, "Healthcheck ping"),
        make_dummy_entry(2, LogSeverity.WARNING, "Cache latency high"),
        make_dummy_entry(3, LogSeverity.ERROR, "Database connection dropped"),
        make_dummy_entry(4, LogSeverity.ERROR, "Payment gateway unreachable"),
    ]

    # Filter by severity ERROR
    error_csv = "".join(LogExporter.stream_entries_csv(entries, severity_filter=[LogSeverity.ERROR]))
    reader = csv.reader(io.StringIO(error_csv))
    rows = list(reader)
    assert len(rows) == 3  # Header + 2 ERROR rows
    assert rows[1][3] == "ERROR"
    assert rows[2][3] == "ERROR"

    # Filter by search term 'latency'
    search_csv = "".join(LogExporter.stream_entries_csv(entries, search_term="latency"))
    reader2 = csv.reader(io.StringIO(search_csv))
    rows2 = list(reader2)
    assert len(rows2) == 2  # Header + 1 match
    assert "Cache latency high" in rows2[1][6]
