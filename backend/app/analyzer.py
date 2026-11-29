"""
Log analysis engine for LogsTracker.

Aggregates operational metrics, severity distributions, IP frequencies,
and parsing health without relying on external databases.
"""

from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional

from app.models import AnalysisSummary, LogSeverity, ParsedLogEntry


class LogAnalyzer:
    """Computes comprehensive analytics across parsed log entries."""

    @staticmethod
    def parse_iso_or_raw_timestamp(ts: Optional[str]) -> Optional[datetime]:
        """Attempt to parse timestamp into a datetime object for time-based metrics."""
        if not ts:
            return None
        # Handle ISO-8601
        for fmt in (
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f",
        ):
            try:
                return datetime.strptime(ts, fmt)
            except ValueError:
                continue
        return None

    @classmethod
    def calculate_summary(
        cls,
        analysis_id: str,
        filename: str,
        file_size_bytes: int,
        entries: List[ParsedLogEntry],
        detected_format: str,
        findings_count: int = 0,
    ) -> AnalysisSummary:
        """Construct an AnalysisSummary model from processed entries."""
        total_lines = len(entries)
        parsed_lines = sum(1 for e in entries if e.is_parsed)
        unparsed_lines = total_lines - parsed_lines
        
        success_rate = (
            round((parsed_lines / total_lines) * 100.0, 2)
            if total_lines > 0
            else 0.0
        )

        # Severity distribution counts
        severity_counts: Dict[str, int] = {s.value: 0 for s in LogSeverity}
        for entry in entries:
            severity_counts[entry.severity.value] = severity_counts.get(entry.severity.value, 0) + 1

        return AnalysisSummary(
            analysis_id=analysis_id,
            filename=filename,
            file_size_bytes=file_size_bytes,
            total_lines=total_lines,
            parsed_lines=parsed_lines,
            unparsed_lines=unparsed_lines,
            parsing_success_rate=success_rate,
            detected_format=detected_format,
            severity_distribution=severity_counts,
            security_findings_count=findings_count,
        )

    @classmethod
    def compute_detailed_analytics(cls, entries: List[ParsedLogEntry]) -> Dict[str, Any]:
        """
        Derive detailed operational metrics for visualization:
        - Top source IPs
        - Top reporting services/sources
        - Hourly/temporal event volume
        - Failed authentication indicators
        """
        ip_counter: Counter = Counter()
        source_counter: Counter = Counter()
        failed_auth_count = 0
        time_buckets: Counter = Counter()

        for entry in entries:
            if entry.ip_address:
                ip_counter[entry.ip_address] += 1
            if entry.source:
                source_counter[entry.source] += 1

            # Failed auth heuristic indicator
            msg_lower = entry.message.lower()
            if "failed password" in msg_lower or "authentication failure" in msg_lower:
                failed_auth_count += 1

            # Time distribution
            if entry.timestamp:
                try:
                    dt = cls.parse_iso_or_raw_timestamp(entry.timestamp)
                    if dt:
                        bucket = dt.strftime("%Y-%m-%d %H:00")
                        time_buckets[bucket] += 1
                except Exception:
                    pass

        # Sort time distribution chronologically
        timeline = [
            {"time": k, "count": v}
            for k, v in sorted(time_buckets.items())
        ]

        top_ips = [
            {"ip": ip, "count": count}
            for ip, count in ip_counter.most_common(10)
        ]

        top_sources = [
            {"source": src, "count": count}
            for src, count in source_counter.most_common(10)
        ]

        return {
            "failed_auth_count": failed_auth_count,
            "top_ips": top_ips,
            "top_sources": top_sources,
            "timeline": timeline,
        }
