"""
Export generators for LogsTracker.

Produces sanitized CSV and JSON report exports for parsed logs,
analysis summaries, and security findings.
"""

import csv
import io
import json
from typing import List, Optional

from app.models import AnalysisSummary, LogSeverity, ParsedLogEntry, SecurityFinding
from app.redactor import redact_entries, redact_findings


class LogExporter:
    """Handles report serialization with mandatory sensitive credential redaction."""

    @classmethod
    def stream_entries_csv(
        cls,
        entries: List[ParsedLogEntry],
        severity_filter: Optional[List[LogSeverity]] = None,
        search_term: Optional[str] = None,
        include_raw: bool = True,
        chunk_size: int = 1000,
    ):
        """
        Yield CSV data in streamed chunks to avoid large in-memory string allocations.
        Applies credential redaction and filtering chunk-by-chunk.
        """
        fieldnames = [
            "line_number",
            "timestamp",
            "raw_timestamp",
            "severity",
            "source",
            "ip_address",
            "message",
            "is_parsed",
            "parse_error",
        ]
        if include_raw:
            fieldnames.append("raw")

        # Yield header row first
        header_buf = io.StringIO()
        csv.writer(header_buf, lineterminator="\n").writerow(fieldnames)
        yield header_buf.getvalue()

        if not entries:
            return

        term_lower = search_term.lower() if search_term else None

        # Process entries in bounded chunks
        for i in range(0, len(entries), chunk_size):
            chunk = entries[i : i + chunk_size]
            sanitized_chunk = redact_entries(chunk)

            filtered: List[ParsedLogEntry] = []
            for e in sanitized_chunk:
                if severity_filter and e.severity not in severity_filter:
                    continue
                if term_lower:
                    msg_match = term_lower in e.message.lower()
                    src_match = e.source and term_lower in e.source.lower()
                    ip_match = e.ip_address and term_lower in e.ip_address.lower()
                    raw_match = e.raw and term_lower in e.raw.lower()
                    if not (msg_match or src_match or ip_match or raw_match):
                        continue
                filtered.append(e)

            if not filtered:
                continue

            chunk_buf = io.StringIO()
            writer = csv.DictWriter(chunk_buf, fieldnames=fieldnames, lineterminator="\n")
            for e in filtered:
                row = {
                    "line_number": e.line_number,
                    "timestamp": e.timestamp or "",
                    "raw_timestamp": e.raw_timestamp or "",
                    "severity": e.severity.value,
                    "source": e.source or "",
                    "ip_address": e.ip_address or "",
                    "message": e.message,
                    "is_parsed": e.is_parsed,
                    "parse_error": e.parse_error or "",
                }
                if include_raw:
                    row["raw"] = e.raw
                writer.writerow(row)

            yield chunk_buf.getvalue()

    @classmethod
    def export_entries_csv(
        cls,
        entries: List[ParsedLogEntry],
        severity_filter: Optional[List[LogSeverity]] = None,
        search_term: Optional[str] = None,
        include_raw: bool = True,
    ) -> str:
        """
        Export log entries as a sanitized CSV string.
        Utilizes stream_entries_csv internally to guarantee exact consistency.
        """
        return "".join(
            cls.stream_entries_csv(
                entries=entries,
                severity_filter=severity_filter,
                search_term=search_term,
                include_raw=include_raw,
            )
        )

    @classmethod
    def export_summary_json(
        cls,
        summary: AnalysisSummary,
        findings: List[SecurityFinding],
        entries: Optional[List[ParsedLogEntry]] = None,
    ) -> str:
        """
        Export analysis summary, security findings, and optional log entries as a sanitized JSON string.
        """
        sanitized_findings = redact_findings(findings)

        payload = {
            "summary": summary.model_dump(mode="json"),
            "findings": [f.model_dump(mode="json") for f in sanitized_findings],
        }

        if entries is not None:
            sanitized_entries = redact_entries(entries)
            payload["entries"] = [e.model_dump(mode="json") for e in sanitized_entries]

        return json.dumps(payload, indent=2)
