from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class LogSeverity(str, Enum):
    """Normalized log severity levels."""
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


class FindingSeverity(str, Enum):
    """Explainable security finding severity levels."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ExportScope(str, Enum):
    """Scope of exported log entries."""
    ALL = "all"
    FILTERED = "filtered"


class ExportFormat(str, Enum):
    """File format for exported reports."""
    CSV = "csv"
    JSON = "json"


class ParsedLogEntry(BaseModel):
    """Structured representation of a single log entry."""
    model_config = ConfigDict(from_attributes=True)

    id: int = Field(..., ge=1, description="Sequential entry identifier")
    line_number: int = Field(..., ge=1, description="Sequential 1-based line number in original file")
    timestamp: Optional[Union[datetime, str]] = Field(None, description="Parsed ISO datetime if detected")
    raw_timestamp: Optional[str] = Field(None, description="Original unparsed timestamp string")
    severity: LogSeverity = Field(default=LogSeverity.UNKNOWN, description="Normalized severity level")
    source: Optional[str] = Field(None, description="Reporting daemon, service, or logger name")
    ip_address: Optional[str] = Field(None, description="Associated IPv4 or IPv6 address")
    message: str = Field(..., description="Sanitized log message payload")
    raw: str = Field(..., description="Original raw line string (safe-truncated)")
    is_parsed: bool = Field(default=False, description="True if matched by a recognized parser")
    parse_error: Optional[str] = Field(None, description="Diagnostic error reason if is_parsed is False")

    @field_validator("line_number")
    @classmethod
    def validate_line_number(cls, v: int) -> int:
        if v < 1:
            raise ValueError("line_number must be a positive 1-based integer")
        return v


class SecurityEvidence(BaseModel):
    """Evidentiary trail supporting a security finding."""
    model_config = ConfigDict(from_attributes=True)

    line_numbers: List[int] = Field(default_factory=list, description="Raw file line numbers matching the rule")
    sample_lines: List[str] = Field(default_factory=list, description="Sanitized sample log lines as evidence")
    time_window_seconds: Optional[float] = Field(None, ge=0.0, description="Duration of the event burst in seconds")
    involved_ips: List[str] = Field(default_factory=list, description="Unique IP addresses observed in the pattern")
    involved_users: List[str] = Field(default_factory=list, description="Unique user accounts targeted or involved")


class SecurityFinding(BaseModel):
    """Explainable, evidence-backed security event pattern finding."""
    model_config = ConfigDict(from_attributes=True)

    rule_id: str = Field(..., min_length=3, description="Unique identifier of the detection rule")
    rule_name: str = Field(..., min_length=3, description="Human-readable rule name")
    severity: FindingSeverity = Field(..., description="Threat classification")
    description: str = Field(..., min_length=5, description="High-level description of what occurred")
    explanation: str = Field(..., min_length=5, description="Plain-English explanation of why this is suspicious")
    count: int = Field(..., ge=1, description="Number of log events contributing to this finding")
    evidence: SecurityEvidence = Field(default_factory=SecurityEvidence, description="Evidentiary audit trail")
    evidence_line_numbers: List[int] = Field(default_factory=list)
    timestamps: List[str] = Field(default_factory=list)
    involved_ips: List[str] = Field(default_factory=list)
    involved_users: List[str] = Field(default_factory=list)
    first_seen: Optional[Union[datetime, str]] = Field(None, description="Earliest timestamp in the cluster")
    last_seen: Optional[Union[datetime, str]] = Field(None, description="Latest timestamp in the cluster")

    @model_validator(mode="before")
    @classmethod
    def populate_evidence_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            # If evidence object is not provided, populate from flat fields
            if "evidence" not in data or data["evidence"] is None:
                data["evidence"] = {
                    "line_numbers": data.get("evidence_line_numbers", []),
                    "sample_lines": [],
                    "involved_ips": data.get("involved_ips", []),
                    "involved_users": data.get("involved_users", []),
                }
            elif isinstance(data["evidence"], dict):
                # Ensure flat fields are populated if evidence was passed
                if not data.get("evidence_line_numbers"):
                    data["evidence_line_numbers"] = data["evidence"].get("line_numbers", [])
                if not data.get("involved_ips"):
                    data["involved_ips"] = data["evidence"].get("involved_ips", [])
                if not data.get("involved_users"):
                    data["involved_users"] = data["evidence"].get("involved_users", [])
        return data


class TopIpEntry(BaseModel):
    """Top-talking IP frequency count."""
    ip: str = Field(..., description="IP address string")
    count: int = Field(..., ge=1, description="Occurrence count")


class TimeRange(BaseModel):
    """Temporal range of analyzed log events."""
    start: Optional[Union[datetime, str]] = Field(None, description="Earliest parsed log timestamp")
    end: Optional[Union[datetime, str]] = Field(None, description="Latest parsed log timestamp")


class AnalysisSummary(BaseModel):
    """Comprehensive analytical summary of an uploaded log file."""
    model_config = ConfigDict(from_attributes=True)

    analysis_id: str = Field(..., description="Unique UUIDv4 session identifier")
    filename: str = Field(..., min_length=1, description="Sanitized original filename")
    file_size_bytes: int = Field(..., ge=0, description="File size in bytes")
    total_lines: int = Field(..., ge=0, description="Total physical lines processed")
    parsed_lines: int = Field(..., ge=0, description="Count of successfully parsed lines")
    unparsed_lines: int = Field(..., ge=0, description="Count of unparseable or malformed lines")
    parsing_success_rate: float = Field(..., ge=0.0, le=100.0, description="Percentage of lines parsed (0-100)")
    detected_format: str = Field(..., description="Identified format signature")
    severity_distribution: Dict[str, int] = Field(default_factory=dict, description="Count per severity level")
    top_ip_addresses: List[TopIpEntry] = Field(default_factory=list, description="Most frequent source IPs")
    time_range: TimeRange = Field(default_factory=TimeRange, description="Observed event timeline bounds")
    security_findings_count: int = Field(default=0, ge=0, description="Number of security findings detected")
    created_at: Union[datetime, str] = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of analysis execution",
    )


class ExportRequest(BaseModel):
    """Query parameters for pagination-independent CSV/JSON report exports."""
    scope: ExportScope = Field(default=ExportScope.ALL, description="Scope of exported entries (all vs filtered)")
    format: ExportFormat = Field(default=ExportFormat.CSV, description="Export file format")
    severity: Optional[LogSeverity] = Field(None, description="Severity filter for scope=filtered")
    ip: Optional[str] = Field(None, description="IP address filter for scope=filtered")
    search: Optional[str] = Field(None, description="Keyword search filter for scope=filtered")


class PaginatedLogResponse(BaseModel):
    """Paginated view of parsed log entries."""
    analysis_id: str
    total_entries: int = Field(..., ge=0)
    page: int = Field(..., ge=1)
    page_size: int = Field(..., ge=1)
    total_pages: int = Field(..., ge=0)
    entries: List[ParsedLogEntry]


class AnalystAssessmentStatus(str, Enum):
    """Classification states for a detected security finding."""
    UNREVIEWED = "UNREVIEWED"
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class ReportReadinessStatus(str, Enum):
    """Readiness classification for incident escalation handover."""
    READY_TO_ESCALATE = "READY_TO_ESCALATE"
    NEEDS_ANALYST_REVIEW = "NEEDS_ANALYST_REVIEW"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class EscalationTeam(str, Enum):
    """Target engineering or operations destination for incident escalation."""
    SOC_L2 = "SOC Tier 2 Analysts"
    SENIOR_SOC = "Senior Security Operations Analyst"
    INCIDENT_RESPONSE = "Incident Response (IR) Team"
    THREAT_HUNTING = "Threat Hunting & Forensics"
    SYSTEM_ADMIN = "Platform & Infrastructure Engineering"


class FindingAssessment(BaseModel):
    """Analyst investigation assessment and ground-truth classification."""
    model_config = ConfigDict(from_attributes=True)

    rule_id: str = Field(..., description="Target finding rule ID")
    classification: AnalystAssessmentStatus = Field(
        default=AnalystAssessmentStatus.UNREVIEWED,
        description="Analyst verification label (TP, FP, or Unreviewed)",
    )
    classification_reason: Optional[str] = Field(
        None,
        description="Detailed explanation of why this finding was assessed as TP or FP",
    )
    analyst_name: Optional[str] = Field(
        None,
        description="Analyst identifier or initials (optional, never fabricated)",
    )
    investigation_notes: Optional[str] = Field(
        None,
        description="Free-form investigation notes, telemetry cross-checks, and SIEM correlation",
    )
    escalation_reason: Optional[str] = Field(
        None,
        description="Justification for escalating to Tier 2 or Incident Response",
    )
    recommended_steps: List[str] = Field(
        default_factory=list,
        description="Tailored investigative actions recommended for the receiving team",
    )
    receiving_team: Optional[str] = Field(
        default=EscalationTeam.SOC_L2.value,
        description="Target destination team for escalation handover",
    )
    incident_status: str = Field(
        default="Investigating",
        description="Current operational lifecycle state (e.g. New, Investigating, Escalated, Closed)",
    )
    reviewed_at: Optional[Union[datetime, str]] = Field(
        None,
        description="Timestamp when assessment was saved",
    )


class ReportReadinessItem(BaseModel):
    """Readiness diagnostic for a single finding."""
    rule_id: str
    rule_name: str
    severity: FindingSeverity
    status: ReportReadinessStatus
    explanation: str
    evidence_count: int
    has_analyst_notes: bool
    classification: AnalystAssessmentStatus


class ReportReadinessResponse(BaseModel):
    """Overall readiness assessment for analysis session."""
    analysis_id: str
    overall_status: ReportReadinessStatus
    overall_explanation: str
    findings_readiness: List[ReportReadinessItem]


class IncidentReportRequest(BaseModel):
    """Parameters for compiling and downloading an enterprise incident PDF report."""
    report_mode: str = Field(
        default="complete",
        description="Report scope: 'complete' (all findings) or 'individual' (selected finding)",
    )
    selected_rule_ids: Optional[List[str]] = Field(
        None,
        description="Subset of rule IDs to include in report (defaults to all)",
    )
    analyst_name: Optional[str] = Field(
        None,
        description="Name or badge of the investigating analyst (optional)",
    )
    receiving_team: Optional[str] = Field(
        default=EscalationTeam.SOC_L2.value,
        description="Designated team receiving the escalation handover",
    )
    escalation_reason: Optional[str] = Field(
        None,
        description="Contextual reasoning for escalation handover",
    )
    investigation_notes: Optional[str] = Field(
        None,
        description="Additional technical notes from primary triage",
    )
    recommended_next_steps: Optional[List[str]] = Field(
        None,
        description="Specific verification instructions for receiving engineers",
    )
    confidentiality: str = Field(
        default="TLP:AMBER+STRICT — SOC INTERNAL ONLY",
        description="Classification marking for header and footer",
    )


class GroundTruthMetrics(BaseModel):
    """Empirical detection performance metrics computed strictly against verified ground truth."""
    dataset_name: str = Field(..., description="Name of the evaluated benchmark test suite")
    total_samples: int = Field(..., ge=0, description="Total verified event instances evaluated")
    labeled_malicious_events: int = Field(..., ge=0, description="Ground-truth positive events")
    labeled_benign_events: int = Field(..., ge=0, description="Ground-truth negative events")
    true_positives: int = Field(..., ge=0, description="Malicious events correctly flagged (TP)")
    false_positives: int = Field(..., ge=0, description="Benign events incorrectly flagged (FP)")
    true_negatives: int = Field(..., ge=0, description="Benign events correctly classified normal (TN)")
    false_negatives: int = Field(..., ge=0, description="Malicious events missed by detectors (FN)")
    precision: Optional[float] = Field(None, description="TP / (TP + FP) (safely null if denominator is 0)")
    recall: Optional[float] = Field(None, description="TP / (TP + FN) (safely null if denominator is 0)")
    accuracy: Optional[float] = Field(None, description="(TP + TN) / Total")
    f1_score: Optional[float] = Field(None, description="2 * P * R / (P + R)")
    has_sufficient_ground_truth: bool = Field(True, description="True if verified dataset has sufficient labels")
    evaluation_notes: str = Field(..., description="Educational and operational methodology notes")


class GroundTruthEvaluationResponse(BaseModel):
    """Aggregate ground-truth evaluation response across all detection rules."""
    summary_metrics: GroundTruthMetrics
    rule_breakdown: Dict[str, GroundTruthMetrics]
    generated_at: Union[datetime, str] = Field(default_factory=lambda: datetime.now(timezone.utc))
