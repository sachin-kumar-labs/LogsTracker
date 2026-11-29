"""
Log ingestion, analysis, querying, and export router for LogsTracker.
"""

import io
import math
from typing import Any, Dict, List, Optional
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, File, HTTPException, Query, Response, UploadFile
from fastapi.responses import StreamingResponse

from app.analyzer import LogAnalyzer
from app.cache import session_cache
from app.config import settings
from app.detector import SecurityDetector
from app.evaluation import GroundTruthEvaluator
from app.exporters import LogExporter
from app.models import (
    AnalystAssessmentStatus,
    EscalationTeam,
    FindingAssessment,
    GroundTruthEvaluationResponse,
    IncidentReportRequest,
    LogSeverity,
    ReportReadinessItem,
    ReportReadinessResponse,
    ReportReadinessStatus,
)
from app.parsers import parser_registry
from app.pdf_generator import PDFIncidentReportGenerator
from app.redactor import redact_entries, redact_findings
from app.safeguards import (
    PayloadTooLargeError,
    SafeguardError,
    sanitize_filename,
    sanitize_line,
    validate_line_count,
)

router = APIRouter()


@router.post("/upload", summary="Upload and analyze a log file")
async def upload_log_file(file: UploadFile = File(...)) -> Dict[str, Any]:
    """
    Ingest and process an uploaded .log or .txt file:
    - Enforces strict filename validation against path traversal.
    - Limits streaming payload to 25 MB.
    - Enforces maximum line count (250,000) and line length (10,000 chars).
    - Executes modular format detection and structured parsing.
    - Evaluates heuristic security detection rules on unredacted content.
    - Sanitizes sensitive credentials from output entries and findings.
    - Stores the analysis in bounded LRU + TTL session cache.
    """
    # 1. Defensively sanitize uploaded filename
    clean_filename = sanitize_filename(file.filename)

    # 2. Stream and validate file size safely
    CHUNK_SIZE = 64 * 1024  # 64 KB
    content_bytes = bytearray()

    while True:
        chunk = await file.read(CHUNK_SIZE)
        if not chunk:
            break
        content_bytes.extend(chunk)
        if len(content_bytes) > settings.max_upload_size_bytes:
            raise PayloadTooLargeError(
                f"Uploaded file exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_MB} MB."
            )

    if not content_bytes:
        raise SafeguardError("Uploaded file is empty.", code="EMPTY_FILE")

    # 3. Safe multi-encoding text decoding
    try:
        decoded_text = content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        decoded_text = content_bytes.decode("latin-1", errors="replace")

    # 4. Split into lines
    raw_lines = decoded_text.splitlines()

    # 5. Enforce line count limit
    validate_line_count(len(raw_lines), max_count=settings.MAX_LINE_COUNT)

    # 6. Sanitize individual line lengths
    sanitized_lines = [
        sanitize_line(line, max_length=settings.MAX_LINE_LENGTH)[0]
        for line in raw_lines
    ]

    # 7. Parse lines using registered format parsers
    parsed_entries, detected_format = parser_registry.parse_lines(sanitized_lines)

    # 8. Evaluate security rules on parsed log entries
    findings = SecurityDetector.evaluate_all(parsed_entries)

    # 9. Compute analytical summary and detailed analytics
    analysis_id = str(uuid.uuid4())
    summary = LogAnalyzer.calculate_summary(
        analysis_id=analysis_id,
        filename=clean_filename,
        file_size_bytes=len(content_bytes),
        entries=parsed_entries,
        detected_format=detected_format,
        findings_count=len(findings),
    )
    analytics = LogAnalyzer.compute_detailed_analytics(parsed_entries)

    # 10. Redact sensitive credentials in entries and findings for safe persistence & output
    redacted_entries = redact_entries(parsed_entries)
    redacted_findings = redact_findings(findings)

    # 11. Store in bounded in-memory session cache
    session_cache.create_session(
        summary=summary,
        entries=redacted_entries,
        findings=redacted_findings,
        session_id=analysis_id,
        analytics=analytics,
    )

    return {
        "analysis_id": analysis_id,
        "summary": summary.model_dump(),
        "analytics": analytics,
        "findings": [f.model_dump() for f in redacted_findings],
    }


@router.get("/evaluation/ground-truth", summary="Empirical ground-truth rule evaluation", response_model=GroundTruthEvaluationResponse)
async def get_ground_truth_evaluation() -> GroundTruthEvaluationResponse:
    """
    Compute empirical Precision, Recall, Accuracy, F1-Score, and Confusion Matrix
    strictly against verified ground-truth benchmark datasets in sample_logs/.
    Never manufactures synthetic metrics or placeholder counts.
    """
    return GroundTruthEvaluator.evaluate_all()


@router.get("/{analysis_id}", summary="Get analysis summary and analytics")
async def get_analysis(analysis_id: str) -> Dict[str, Any]:
    """Retrieve high-level analysis summary and visual metrics for a session."""
    session = session_cache.get_session(analysis_id)
    analytics = getattr(session, "analytics", None) or LogAnalyzer.compute_detailed_analytics(session.entries)

    return {
        "analysis_id": session.session_id,
        "summary": session.summary.model_dump(),
        "analytics": analytics,
        "findings": [f.model_dump() for f in session.findings],
    }


@router.get("/{analysis_id}/entries", summary="Get paginated log entries")
async def get_log_entries(
    analysis_id: str,
    page: int = Query(1, ge=1, description="Page number (1-based)"),
    page_size: int = Query(50, ge=1, le=500, description="Entries per page"),
    severity: Optional[str] = Query(None, description="Filter by severity level"),
    is_parsed: Optional[bool] = Query(None, description="Filter by parsed status"),
    search: Optional[str] = Query(None, description="Search query string"),
    line_number: Optional[int] = Query(None, ge=1, description="Filter by exact 1-based source line number"),
) -> Dict[str, Any]:
    """Retrieve paginated, filterable parsed log entries for a session."""
    session = session_cache.get_session(analysis_id)
    filtered = session.entries

    if line_number is not None:
        filtered = [e for e in filtered if e.line_number == line_number]

    if severity and severity.upper() != "ALL":
        sev_upper = severity.upper()
        filtered = [e for e in filtered if e.severity.value == sev_upper]

    if is_parsed is not None:
        filtered = [e for e in filtered if e.is_parsed == is_parsed]

    if search and search.strip():
        term = search.strip().lower()
        filtered = [
            e for e in filtered
            if (term in e.message.lower() or
                (e.source and term in e.source.lower()) or
                (e.ip_address and term in e.ip_address.lower()) or
                (term in e.raw.lower()))
        ]

    total = len(filtered)
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size
    items = filtered[start_idx:end_idx]

    return {
        "items": [item.model_dump() for item in items],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


@router.get("/{analysis_id}/findings", summary="Get security findings")
async def get_findings(analysis_id: str) -> List[Dict[str, Any]]:
    """Retrieve detected security patterns and explainable findings."""
    session = session_cache.get_session(analysis_id)
    return [f.model_dump() for f in session.findings]


@router.get("/{analysis_id}/export", summary="Export analysis report as CSV or JSON")
async def export_analysis(
    analysis_id: str,
    format: str = Query("csv", description="Export format: 'csv' or 'json'"),
    severity: Optional[str] = Query(None, description="Filter exported entries by severity"),
    search: Optional[str] = Query(None, description="Filter exported entries by search term"),
) -> Response:
    """Generate a downloadable, credential-redacted CSV or JSON report."""
    session = session_cache.get_session(analysis_id)
    export_format = format.lower().strip()

    if export_format == "csv":
        severity_filter = None
        if severity and severity.upper() != "ALL":
            sev_upper = severity.upper()
            if sev_upper in LogSeverity.__members__:
                severity_filter = [LogSeverity[sev_upper]]

        generator = LogExporter.stream_entries_csv(
            entries=session.entries,
            severity_filter=severity_filter,
            search_term=search,
            include_raw=True,
            chunk_size=1000,
        )
        filename = f"logstracker_export_{analysis_id[:8]}.csv"
        return StreamingResponse(
            generator,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    elif export_format == "json":
        json_content = LogExporter.export_summary_json(
            summary=session.summary,
            findings=session.findings,
            entries=session.entries,
        )
        filename = f"logstracker_export_{analysis_id[:8]}.json"
        return Response(
            content=json_content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    else:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported export format '{format}'. Use 'csv' or 'json'.",
        )


@router.get("/{analysis_id}/report/readiness", summary="Check report escalation readiness", response_model=ReportReadinessResponse)
async def get_report_readiness(analysis_id: str) -> ReportReadinessResponse:
    """Evaluate whether the log analysis and security findings are ready for Tier 2 escalation."""
    session = session_cache.get_session(analysis_id)
    findings = session.findings
    assessments = session.assessments

    items: List[ReportReadinessItem] = []
    has_unreviewed = False
    has_evidence_missing = False
    has_true_positive = False

    for f in findings:
        assessment = assessments.get(f.rule_id)
        classification = assessment.classification if assessment else AnalystAssessmentStatus.UNREVIEWED
        has_notes = bool(assessment and (assessment.investigation_notes or assessment.classification_reason))
        ev_count = len(f.evidence_line_numbers)

        if ev_count == 0:
            status = ReportReadinessStatus.INSUFFICIENT_EVIDENCE
            explanation = "Missing raw log line evidence references."
            has_evidence_missing = True
        elif classification == AnalystAssessmentStatus.UNREVIEWED:
            status = ReportReadinessStatus.NEEDS_ANALYST_REVIEW
            explanation = "Automated heuristic detection triggered. Requires analyst verification (TP/FP)."
            has_unreviewed = True
        elif classification == AnalystAssessmentStatus.TRUE_POSITIVE:
            status = ReportReadinessStatus.READY_TO_ESCALATE
            explanation = "Confirmed True Positive with verified evidentiary trail."
            has_true_positive = True
        else:  # FALSE_POSITIVE
            status = ReportReadinessStatus.READY_TO_ESCALATE
            explanation = "Assessed as False Positive benign activity."

        items.append(
            ReportReadinessItem(
                rule_id=f.rule_id,
                rule_name=f.rule_name,
                severity=f.severity,
                status=status,
                explanation=explanation,
                evidence_count=ev_count,
                has_analyst_notes=has_notes,
                classification=classification,
            )
        )

    if not findings:
        overall_status = ReportReadinessStatus.READY_TO_ESCALATE
        overall_explanation = "Clean log stream with zero security findings. Ready for baseline archival report."
    elif has_evidence_missing:
        overall_status = ReportReadinessStatus.INSUFFICIENT_EVIDENCE
        overall_explanation = "One or more findings lack supporting raw log line evidence."
    elif has_unreviewed:
        overall_status = ReportReadinessStatus.NEEDS_ANALYST_REVIEW
        overall_explanation = "Security heuristic triggered with evidence, but Tier 1 analyst review is pending."
    else:
        overall_status = ReportReadinessStatus.READY_TO_ESCALATE
        if has_true_positive:
            overall_explanation = "All findings verified with evidence references, detection rationale, and analyst notes. Ready to escalate."
        else:
            overall_explanation = "All detected findings reviewed and classified as benign/false positive. Ready for closing report."

    return ReportReadinessResponse(
        analysis_id=analysis_id,
        overall_status=overall_status,
        overall_explanation=overall_explanation,
        findings_readiness=items,
    )


@router.post("/{analysis_id}/findings/{rule_id}/assessment", summary="Record analyst assessment for finding", response_model=FindingAssessment)
async def record_finding_assessment(
    analysis_id: str,
    rule_id: str,
    assessment: FindingAssessment,
) -> FindingAssessment:
    """Store or update analyst investigation assessment, ground-truth label, and notes."""
    session = session_cache.get_session(analysis_id)
    finding_exists = any(f.rule_id == rule_id for f in session.findings)
    if not finding_exists:
        raise HTTPException(status_code=404, detail=f"Finding with rule ID '{rule_id}' not found in session.")

    if not assessment.reviewed_at:
        assessment.reviewed_at = datetime.now(timezone.utc).isoformat()
    session.set_assessment(rule_id, assessment)
    return assessment


@router.get("/{analysis_id}/findings/{rule_id}/assessment", summary="Get analyst assessment for finding", response_model=FindingAssessment)
async def get_finding_assessment(analysis_id: str, rule_id: str) -> FindingAssessment:
    """Retrieve existing analyst investigation assessment for a finding."""
    session = session_cache.get_session(analysis_id)
    finding_exists = any(f.rule_id == rule_id for f in session.findings)
    if not finding_exists:
        raise HTTPException(status_code=404, detail=f"Finding with rule ID '{rule_id}' not found in session.")

    assessment = session.get_assessment(rule_id)
    if not assessment:
        assessment = FindingAssessment(
            rule_id=rule_id,
            classification=AnalystAssessmentStatus.UNREVIEWED,
            incident_status="New",
        )
    return assessment


@router.post("/{analysis_id}/report/pdf", summary="Generate SOC Incident Escalation PDF Report")
async def generate_incident_report_post(
    analysis_id: str,
    request: IncidentReportRequest,
) -> Response:
    """Generate and return a professional 10-section ReportLab PDF incident report."""
    session = session_cache.get_session(analysis_id)

    target_findings = session.findings
    if request.report_mode == "individual" and request.selected_rule_ids:
        target_findings = [f for f in session.findings if f.rule_id in request.selected_rule_ids]
    elif request.selected_rule_ids:
        target_findings = [f for f in session.findings if f.rule_id in request.selected_rule_ids]

    generator = PDFIncidentReportGenerator(
        summary=session.summary,
        entries=session.entries,
        findings=target_findings,
        assessments=session.assessments,
        request=request,
    )
    pdf_bytes = generator.generate_pdf_bytes()
    filename = f"logstracker_incident_report_{analysis_id[:8]}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{analysis_id}/report/pdf", summary="Download SOC Incident Escalation PDF Report via GET")
async def generate_incident_report_get(
    analysis_id: str,
    report_mode: str = Query("complete", description="Scope: 'complete' or 'individual'"),
    rule_id: Optional[str] = Query(None, description="Specific rule ID if individual mode"),
    analyst_name: Optional[str] = Query(None, description="Analyst name or initials"),
    receiving_team: Optional[str] = Query(None, description="Escalation receiving team"),
    escalation_reason: Optional[str] = Query(None, description="Reason for escalation"),
) -> Response:
    """Download PDF report via GET request with query parameters."""
    req = IncidentReportRequest(
        report_mode=report_mode,
        selected_rule_ids=[rule_id] if rule_id else None,
        analyst_name=analyst_name,
        receiving_team=receiving_team or EscalationTeam.SOC_L2.value,
        escalation_reason=escalation_reason,
    )
    return await generate_incident_report_post(analysis_id=analysis_id, request=req)

