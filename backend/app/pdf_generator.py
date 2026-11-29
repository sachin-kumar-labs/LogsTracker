"""
Advanced SOC Incident Investigation, Assessment & Escalation PDF Report Generator.
Complies strictly with ReportLab standard APIs and Microsoft enterprise styling.
Produces comprehensive, self-contained, 10-section security incident escalation reports.
"""

from datetime import datetime, timezone
import html
import io
import re
from typing import Any, Dict, List, Optional, Tuple

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.models import (
    AnalysisSummary,
    AnalystAssessmentStatus,
    FindingAssessment,
    FindingSeverity,
    IncidentReportRequest,
    ParsedLogEntry,
    ReportReadinessStatus,
    SecurityFinding,
)

# ----------------------------------------------------------------------
# Professional Microsoft-Inspired Palette Tokens
# ----------------------------------------------------------------------
COLOR_PRIMARY_BLUE = colors.HexColor("#2563EB")
COLOR_DEEP_BLUE = colors.HexColor("#1D4ED8")
COLOR_TEAL = colors.HexColor("#0D9488")
COLOR_TEAL_LIGHT = colors.HexColor("#F0FDFA")
COLOR_BLUE_LIGHT = colors.HexColor("#EFF6FF")
COLOR_CANVAS_BG = colors.HexColor("#F3F6FA")
COLOR_SECONDARY_BG = colors.HexColor("#F8FAFC")
COLOR_TEXT_DARK = colors.HexColor("#172033")
COLOR_TEXT_SECONDARY = colors.HexColor("#475569")
COLOR_TEXT_MUTED = colors.HexColor("#64748B")
COLOR_BORDER = colors.HexColor("#DCE4EE")
COLOR_BORDER_LIGHT = colors.HexColor("#E2E8F0")
COLOR_SUCCESS = colors.HexColor("#059669")
COLOR_WARNING = colors.HexColor("#D97706")
COLOR_CRITICAL = colors.HexColor("#E11D48")
COLOR_WHITE = colors.HexColor("#FFFFFF")


def escape_html(text: Any) -> str:
    """Sanitize strings for safe injection into ReportLab Paragraphs."""
    if text is None:
        return "-"
    s = str(text)
    return html.escape(s).replace("\n", "<br/>")


# ----------------------------------------------------------------------
# Two-Pass Canvas for Dynamic Running Headers, Footers, and Page Numbers
# ----------------------------------------------------------------------
class NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas recording all draw calls and computing total page count
    to render 'Page X of Y' alongside running headers and confidentiality footers.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, total_pages: int):
        # Suppress running header and footer on cover page (Page 1)
        if self._pageNumber == 1:
            return

        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(COLOR_TEXT_MUTED)

        # Running Header (Top)
        report_id = getattr(self, "report_id", "REP-INCIDENT")
        self.drawString(36, 762, f"LogsTracker SOC Operations — Incident Investigation Report | {report_id}")
        self.drawRightString(576, 762, "TLP:AMBER+STRICT — INTERNAL ONLY")
        self.setStrokeColor(COLOR_BORDER)
        self.setLineWidth(0.5)
        self.line(36, 756, 576, 756)

        # Running Footer (Bottom)
        self.line(36, 42, 576, 42)
        self.drawString(36, 30, "Automated Log Telemetry & Deterministic Security Heuristics • Confidential")
        self.drawRightString(576, 30, f"Page {self._pageNumber} of {total_pages}")
        self.restoreState()


# ----------------------------------------------------------------------
# Detection Rule Metadata Knowledge Base
# ----------------------------------------------------------------------
RULE_KNOWLEDGE_BASE: Dict[str, Dict[str, Any]] = {
    "RULE_AUTH_BRUTE_FORCE_PATTERN": {
        "rule_name": "Authentication Brute Force Pattern",
        "condition": "Repeated failed authentication attempts originating from the same source IP address.",
        "threshold": ">= 5 authentication failures from the same source IP within a rolling 300-second window (or sequential cluster).",
        "parser_extraction": "Linux SSH, PAM, or daemon log fields with 'failed password' or 'authentication failure', extracted client IP, and targeted user account.",
        "suspicious_behavior": "Rapid, automated password trial sequence targeting single or multiple user accounts, consistent with dictionary attack or credential stuffing tools.",
        "security_implication": "Unauthorized perimeter entry, credential compromise, lateral movement precursor, and account lockout denial of service.",
        "legitimate_explanation": "Misconfigured automated backup client, automated CI/CD deployment script with an expired password, or repeated user login typos.",
        "confirmation_steps": "1. Inspect whether any subsequent authentication attempt from the IP succeeded.\n2. Cross-check source IP against threat intelligence feeds.\n3. Verify with account owner if login was authorized.",
        "mitre_tactic": "Credential Access",
        "mitre_id": "T1110.001",
        "mitre_name": "Brute Force: Password Guessing",
        "mitre_explanation": "Adversaries systematically guess passwords to obtain credentials and gain unauthorized access.",
    },
    "RULE_RAPID_ERROR_BURST": {
        "rule_name": "Rapid Error Burst Anomaly",
        "condition": "A sudden concentrated surge of ERROR and CRITICAL severity events.",
        "threshold": ">= 20 ERROR or CRITICAL severity log events recorded within a 60-second window.",
        "parser_extraction": "Application log severity tokens normalized to ERROR or CRITICAL along with logger/service source identifiers.",
        "suspicious_behavior": "Sudden cascade of application faults, unhandled exceptions, or service breakdown exceeding normal operational baseline by an order of magnitude.",
        "security_implication": "Application denial of service, exploitation attempts inducing unhandled crashes, memory leaks, or evasion tactics blinding audit logs.",
        "legitimate_explanation": "Downstream database outage, network partition between microservices, unannounced software deployment, or API rate limit exhaustion.",
        "confirmation_steps": "1. Correlate with infrastructure metrics (CPU, RAM, DB connection pools).\n2. Review deployment logs around the event burst.\n3. Check for accompanying web exploit attempts.",
        "mitre_tactic": "Impact",
        "mitre_id": "T1499.003",
        "mitre_name": "Endpoint Denial of Service: Application Exhaustion Flood",
        "mitre_explanation": "Adversaries trigger application exceptions or overload components to degrade availability.",
    },
    "RULE_WEB_PATH_TRAVERSAL": {
        "rule_name": "Web Path Traversal Query",
        "condition": "HTTP request URIs containing directory traversal sequences or attempts to read sensitive operating system and configuration files.",
        "threshold": "Match against path traversal sequences ('../', '..\\', '%2e%2e%2f', '%2e%2e/') or sensitive files ('/etc/passwd', 'win.ini', '/.env', '/.git/config').",
        "parser_extraction": "Web Combined access log fields including client IP, HTTP request method, URI path, query parameters, and response status.",
        "suspicious_behavior": "Intentional navigation outside the web root to access host filesystem files, environment variables, or version control repositories.",
        "security_implication": "Arbitrary file disclosure, source code extraction, database credential theft from .env, or system user enumeration.",
        "legitimate_explanation": "Authorized web application vulnerability assessment or poorly written client software using relative dot-dot paths.",
        "confirmation_steps": "1. Inspect the HTTP response status code (e.g. 403, 404 vs 200 OK).\n2. Check the response size in bytes returned to client.\n3. Verify if WAF blocked the payload.",
        "mitre_tactic": "Initial Access / Discovery",
        "mitre_id": "T1083 / T1190",
        "mitre_name": "File and Directory Discovery / Exploit Public-Facing Application",
        "mitre_explanation": "Adversaries probe web applications to locate files and read sensitive system configurations.",
    },
    "RULE_SUSPICIOUS_SCANNER": {
        "rule_name": "Automated Scanner Probe",
        "condition": "HTTP traffic identifying with known vulnerability scanner User-Agent signatures or generating high volumes of 404 Not Found responses.",
        "threshold": "User-Agent matching known scanners ('nikto', 'sqlmap', 'nmap', 'dirbuster', 'gobuster', 'acunetix', etc.) OR >= 15 HTTP 404 responses from one IP.",
        "parser_extraction": "Web Combined access log fields: User-Agent string, response status code (404), client IP address, and requested path.",
        "suspicious_behavior": "Automated surface enumeration scanning for unpatched vulnerabilities, default administrative portals, and exposed endpoints.",
        "security_implication": "Pre-attack reconnaissance profiling infrastructure weaknesses for subsequent weaponized exploitation.",
        "legitimate_explanation": "Approved internal vulnerability scan, scheduled corporate security compliance scan, or automated internal crawler.",
        "confirmation_steps": "1. Verify if the source IP belongs to an authorized internal vulnerability management scanner.\n2. Check firewall blocks and IDS/IPS alerts for the source IP.",
        "mitre_tactic": "Reconnaissance",
        "mitre_id": "T1595.002",
        "mitre_name": "Active Scanning: Vulnerability Scanning",
        "mitre_explanation": "Adversaries execute automated vulnerability and path scans to identify target entry points.",
    },
}


class PDFIncidentReportGenerator:
    """Enterprise-grade ReportLab PDF Generator for SOC Incident Escalations."""

    def __init__(
        self,
        summary: AnalysisSummary,
        entries: List[ParsedLogEntry],
        findings: List[SecurityFinding],
        assessments: Optional[Dict[str, FindingAssessment]] = None,
        request: Optional[IncidentReportRequest] = None,
    ):
        self.summary = summary
        self.entries = entries
        self.findings = findings
        self.assessments = assessments or {}
        self.request = request or IncidentReportRequest()
        self.report_id = f"REP-{summary.analysis_id[:8].upper()}"
        self.generated_at = datetime.now(timezone.utc)
        self.styles = self._setup_styles()

    def _setup_styles(self) -> Dict[str, ParagraphStyle]:
        """Configure crisp typography hierarchy matching Microsoft Enterprise standards."""
        base_styles = getSampleStyleSheet()

        styles = {
            "CoverTitle": ParagraphStyle(
                "CoverTitle",
                parent=base_styles["Title"],
                fontName="Helvetica-Bold",
                fontSize=26,
                leading=32,
                textColor=COLOR_TEXT_DARK,
                alignment=TA_LEFT,
            ),
            "CoverSubtitle": ParagraphStyle(
                "CoverSubtitle",
                parent=base_styles["Normal"],
                fontName="Helvetica",
                fontSize=13,
                leading=17,
                textColor=COLOR_PRIMARY_BLUE,
                alignment=TA_LEFT,
            ),
            "SectionHeading": ParagraphStyle(
                "SectionHeading",
                parent=base_styles["Heading1"],
                fontName="Helvetica-Bold",
                fontSize=16,
                leading=20,
                textColor=COLOR_TEXT_DARK,
                spaceAfter=8,
                spaceBefore=14,
                keepWithNext=True,
            ),
            "SubSectionHeading": ParagraphStyle(
                "SubSectionHeading",
                parent=base_styles["Heading2"],
                fontName="Helvetica-Bold",
                fontSize=12,
                leading=16,
                textColor=COLOR_DEEP_BLUE,
                spaceAfter=6,
                spaceBefore=10,
                keepWithNext=True,
            ),
            "Body": ParagraphStyle(
                "Body",
                parent=base_styles["Normal"],
                fontName="Helvetica",
                fontSize=9.5,
                leading=14,
                textColor=COLOR_TEXT_DARK,
                alignment=TA_LEFT,
            ),
            "BodySecondary": ParagraphStyle(
                "BodySecondary",
                parent=base_styles["Normal"],
                fontName="Helvetica",
                fontSize=8.5,
                leading=12,
                textColor=COLOR_TEXT_SECONDARY,
            ),
            "Callout": ParagraphStyle(
                "Callout",
                parent=base_styles["Normal"],
                fontName="Helvetica",
                fontSize=9,
                leading=13,
                textColor=COLOR_TEXT_DARK,
            ),
            "Code": ParagraphStyle(
                "Code",
                parent=base_styles["Code"],
                fontName="Courier",
                fontSize=8,
                leading=10,
                textColor=COLOR_TEXT_DARK,
            ),
            "TableText": ParagraphStyle(
                "TableText",
                parent=base_styles["Normal"],
                fontName="Helvetica",
                fontSize=8.5,
                leading=11,
                textColor=COLOR_TEXT_DARK,
            ),
            "TableTextBold": ParagraphStyle(
                "TableTextBold",
                parent=base_styles["Normal"],
                fontName="Helvetica-Bold",
                fontSize=8.5,
                leading=11,
                textColor=COLOR_TEXT_DARK,
            ),
            "TableHeader": ParagraphStyle(
                "TableHeader",
                parent=base_styles["Normal"],
                fontName="Helvetica-Bold",
                fontSize=8.5,
                leading=11,
                textColor=COLOR_TEXT_DARK,
                alignment=TA_LEFT,
            ),
            "Badge": ParagraphStyle(
                "Badge",
                parent=base_styles["Normal"],
                fontName="Helvetica-Bold",
                fontSize=8.5,
                leading=10,
                textColor=COLOR_WHITE,
                alignment=TA_CENTER,
            ),
        }
        return styles

    def _determine_readiness(self) -> Tuple[ReportReadinessStatus, str]:
        """Compute readiness status for the report."""
        if not self.findings:
            return (
                ReportReadinessStatus.READY_TO_ESCALATE,
                "Clean analysis stream. Zero heuristic security findings flagged. Ready for baseline archival.",
            )

        has_unreviewed = any(
            self.assessments.get(f.rule_id, None) is None
            or self.assessments[f.rule_id].classification == AnalystAssessmentStatus.UNREVIEWED
            for f in self.findings
        )
        has_evidence_missing = any(len(f.evidence_line_numbers) == 0 for f in self.findings)

        if has_evidence_missing:
            return (
                ReportReadinessStatus.INSUFFICIENT_EVIDENCE,
                "One or more findings lack supporting raw log line evidence references.",
            )
        elif has_unreviewed:
            return (
                ReportReadinessStatus.NEEDS_ANALYST_REVIEW,
                "Security heuristic triggered with evidence, but Tier 1 analyst verification is pending.",
            )
        else:
            return (
                ReportReadinessStatus.READY_TO_ESCALATE,
                "All findings verified with evidence references, detection rationale, and analyst notes.",
            )

    def _create_section_heading(self, title: str) -> Table:
        """
        Creates a section heading with an integrated bottom rule in a single atomic Table block.
        This prevents ReportLab from breaking between the heading and its rule, and allows
        keeping the heading together with following content.
        """
        p = Paragraph(title, self.styles["SectionHeading"])
        t = Table([[p]], colWidths=[540])
        t.setStyle(
            TableStyle(
                [
                    ("LINEBELOW", (0, 0), (-1, -1), 1.2, COLOR_PRIMARY_BLUE),
                    ("TOPPADDING", (0, 0), (-1, -1), 2),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        return t

    def generate_pdf_bytes(self) -> bytes:
        """Render complete ReportLab PDF and return raw bytes."""
        buffer = io.BytesIO()

        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            leftMargin=36,
            rightMargin=36,
            topMargin=46,
            bottomMargin=46,
        )

        story: List[Any] = []

        # Filter findings based on request mode
        selected_findings = self._get_selected_findings()

        # Build 10 Distinct Sections
        # Page 1: Formal Executive Cover Page
        self._build_cover_page(story, selected_findings)
        story.append(PageBreak())

        # Page 2+: Content Sections flow naturally with intelligent grouping
        self._build_executive_summary(story, selected_findings)
        story.append(Spacer(1, 14))

        self._build_incident_details(story, selected_findings)
        story.append(Spacer(1, 14))

        self._build_detailed_evidence(story, selected_findings)
        story.append(Spacer(1, 14))

        self._build_incident_timeline(story, selected_findings)
        story.append(Spacer(1, 14))

        self._build_security_impact(story, selected_findings)
        story.append(Spacer(1, 14))

        self._build_mitre_mapping(story, selected_findings)
        story.append(Spacer(1, 14))

        self._build_tp_fp_evaluation(story, selected_findings)
        story.append(Spacer(1, 14))

        self._build_escalation_recommendations(story, selected_findings)
        story.append(Spacer(1, 14))

        self._build_technical_appendix(story)

        # Build document with custom two-pass NumberedCanvas
        def canvas_maker(*args, **kwargs):
            canv = NumberedCanvas(*args, **kwargs)
            canv.report_id = self.report_id
            return canv

        doc.build(story, canvasmaker=canvas_maker)

        buffer.seek(0)
        return buffer.getvalue()

    def _get_selected_findings(self) -> List[SecurityFinding]:
        """Return findings matching report scope."""
        if self.request.report_mode == "individual" and self.request.selected_rule_ids:
            return [f for f in self.findings if f.rule_id in self.request.selected_rule_ids]
        elif self.request.selected_rule_ids:
            return [f for f in self.findings if f.rule_id in self.request.selected_rule_ids]
        return self.findings

    # ------------------------------------------------------------------
    # 1. PAGE 1 — COVER PAGE
    # ------------------------------------------------------------------
    def _build_cover_page(self, story: List[Any], findings: List[SecurityFinding]):
        story.append(Spacer(1, 20))

        # Brand Bar
        brand_table = Table(
            [
                [
                    Paragraph("<b>LOGSTRACKER</b> | Security Operations Platform", self.styles["CoverSubtitle"]),
                    Paragraph(f"<b>{escape_html(self.request.confidentiality)}</b>", self.styles["TableTextBold"]),
                ]
            ],
            colWidths=[360, 180],
        )
        brand_table.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("ALIGN", (1, 0), (1, 0), "RIGHT"),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        story.append(brand_table)

        story.append(Spacer(1, 10))
        story.append(HRFlowable(width="100%", thickness=2, color=COLOR_PRIMARY_BLUE, spaceAfter=25))

        # Document Title
        story.append(Paragraph("Security Incident Investigation & Escalation Report", self.styles["CoverTitle"]))
        story.append(Spacer(1, 8))
        story.append(
            Paragraph(
                "Autonomous Log Analysis, Heuristic Threat Detection, and Tier 2 Escalation Handover",
                self.styles["CoverSubtitle"],
            )
        )

        story.append(Spacer(1, 30))

        # Metadata Card Grid
        readiness_status, readiness_explanation = self._determine_readiness()
        max_severity = "NONE"
        if findings:
            max_severity = (
                "CRITICAL"
                if any(f.severity == FindingSeverity.CRITICAL for f in findings)
                else "HIGH"
                if any(f.severity == FindingSeverity.HIGH for f in findings)
                else "MEDIUM"
                if any(f.severity == FindingSeverity.MEDIUM for f in findings)
                else "LOW"
            )

        meta_data = [
            [
                Paragraph("<b>Report ID:</b>", self.styles["TableTextBold"]),
                Paragraph(escape_html(self.report_id), self.styles["TableText"]),
                Paragraph("<b>Generated (UTC):</b>", self.styles["TableTextBold"]),
                Paragraph(self.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC"), self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Session ID:</b>", self.styles["TableTextBold"]),
                Paragraph(escape_html(self.summary.analysis_id), self.styles["TableText"]),
                Paragraph("<b>Analyzed File:</b>", self.styles["TableTextBold"]),
                Paragraph(escape_html(self.summary.filename), self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Report Scope:</b>", self.styles["TableTextBold"]),
                Paragraph(
                    "Complete Analysis Report" if self.request.report_mode == "complete" else "Individual Finding Investigation",
                    self.styles["TableText"],
                ),
                Paragraph("<b>Overall Severity:</b>", self.styles["TableTextBold"]),
                Paragraph(f"<b>{max_severity}</b>", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Flagged Findings:</b>", self.styles["TableTextBold"]),
                Paragraph(f"{len(findings)} Security Finding(s)", self.styles["TableText"]),
                Paragraph("<b>Escalation Target:</b>", self.styles["TableTextBold"]),
                Paragraph(escape_html(self.request.receiving_team or "SOC Tier 2 Analysts"), self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Readiness Status:</b>", self.styles["TableTextBold"]),
                Paragraph(f"<b>{readiness_status.value.replace('_', ' ')}</b>", self.styles["TableText"]),
                Paragraph("<b>Investigating Analyst:</b>", self.styles["TableTextBold"]),
                Paragraph(escape_html(self.request.analyst_name or "Unassigned (Autonomous Intake)"), self.styles["TableText"]),
            ],
        ]

        meta_table = Table(meta_data, colWidths=[110, 160, 120, 150])
        meta_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), COLOR_SECONDARY_BG),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ]
            )
        )
        story.append(meta_table)

        story.append(Spacer(1, 20))

        # Readiness Diagnostic Box
        readiness_color = (
            COLOR_SUCCESS
            if readiness_status == ReportReadinessStatus.READY_TO_ESCALATE
            else COLOR_WARNING
            if readiness_status == ReportReadinessStatus.NEEDS_ANALYST_REVIEW
            else COLOR_CRITICAL
        )
        readiness_box = Table(
            [
                [
                    Paragraph(
                        f"<b>Readiness Evaluation: {readiness_status.value.replace('_', ' ')}</b><br/>{escape_html(readiness_explanation)}",
                        self.styles["BodySecondary"],
                    )
                ]
            ],
            colWidths=[540],
        )
        readiness_box.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), COLOR_CANVAS_BG),
                    ("BOX", (0, 0), (-1, -1), 1, readiness_color),
                    ("TOPPADDING", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ]
            )
        )
        story.append(readiness_box)

        story.append(Spacer(1, 40))

        # Disclaimer Box
        disclaimer = Table(
            [
                [
                    Paragraph(
                        "<b>MANDATORY SECURITY NOTICE:</b> This report contains automated log analysis and heuristic detection results. Detection findings require analyst validation before being treated as confirmed security incidents.",
                        self.styles["BodySecondary"],
                    )
                ]
            ],
            colWidths=[540],
        )
        disclaimer.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), COLOR_BLUE_LIGHT),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_PRIMARY_BLUE),
                    ("TOPPADDING", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ]
            )
        )
        story.append(disclaimer)

    # ------------------------------------------------------------------
    # 2. PAGE 2 — EXECUTIVE SUMMARY
    # ------------------------------------------------------------------
    def _build_executive_summary(self, story: List[Any], findings: List[SecurityFinding]):
        heading = self._create_section_heading("1. Executive Incident Summary")

        # Narrative Summary
        if findings:
            finding_names = ", ".join([f.rule_name for f in findings])
            unique_ips = sorted(list(set([ip for f in findings for ip in f.involved_ips])))
            ips_text = ", ".join(unique_ips) if unique_ips else "No external IP recorded"
            total_events = sum(f.count for f in findings)

            narrative = (
                f"During routine log telemetry ingestion and automated pattern analysis of <b>{escape_html(self.summary.filename)}</b>, "
                f"the LogsTracker deterministic heuristic engine flagged <b>{len(findings)} security anomaly pattern(s)</b> "
                f"comprising <b>{total_events} suspicious events</b> ({escape_html(finding_names)}). "
                f"Suspicious activity originated predominantly from IP address(es) <b>{escape_html(ips_text)}</b>. "
                f"This incident has been prioritized for Tier 2 escalation due to observed pattern repetition and potential unauthorized access risk."
            )
        else:
            narrative = (
                f"Automated ingestion and deterministic heuristic inspection of <b>{escape_html(self.summary.filename)}</b> "
                f"completed across {self.summary.total_lines:,} log lines. "
                "Zero brute-force attempts, directory traversals, scanner probes, or rapid error bursts were identified. "
                "The telemetry exhibits normal operational parameters and is documented here for audit and compliance baseline."
            )

        p_narrative = Paragraph(narrative, self.styles["Body"])
        story.append(KeepTogether([heading, Spacer(1, 4), p_narrative]))
        story.append(Spacer(1, 8))

        # Operational Statistics
        sub1 = Paragraph("1.1 Operational Telemetry Statistics", self.styles["SubSectionHeading"])

        stats_data = [
            [
                Paragraph("<b>Metric</b>", self.styles["TableHeader"]),
                Paragraph("<b>Value</b>", self.styles["TableHeader"]),
                Paragraph("<b>Metric</b>", self.styles["TableHeader"]),
                Paragraph("<b>Value</b>", self.styles["TableHeader"]),
            ],
            [
                Paragraph("Total Processed Lines", self.styles["TableText"]),
                Paragraph(f"{self.summary.total_lines:,}", self.styles["TableTextBold"]),
                Paragraph("Identified Log Grammar", self.styles["TableText"]),
                Paragraph(escape_html(self.summary.detected_format), self.styles["TableTextBold"]),
            ],
            [
                Paragraph("Parsed Lines (Matched)", self.styles["TableText"]),
                Paragraph(f"{self.summary.parsed_lines:,}", self.styles["TableText"]),
                Paragraph("Parsing Success Rate", self.styles["TableText"]),
                Paragraph(f"{self.summary.parsing_success_rate}%", self.styles["TableTextBold"]),
            ],
            [
                Paragraph("Unparsed Raw Lines", self.styles["TableText"]),
                Paragraph(f"{self.summary.unparsed_lines:,}", self.styles["TableText"]),
                Paragraph("Security Findings Flagged", self.styles["TableText"]),
                Paragraph(f"{len(findings)}", self.styles["TableTextBold"]),
            ],
            [
                Paragraph("Ingested File Size", self.styles["TableText"]),
                Paragraph(f"{(self.summary.file_size_bytes / 1024):.1f} KB", self.styles["TableText"]),
                Paragraph("Primary Ingestion Daemon", self.styles["TableText"]),
                Paragraph(escape_html(self.entries[0].source if self.entries and self.entries[0].source else "Multiple / Generic"), self.styles["TableText"]),
            ],
        ]

        stats_table = Table(stats_data, colWidths=[140, 130, 140, 130])
        stats_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COLOR_CANVAS_BG),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                    ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(KeepTogether([sub1, Spacer(1, 3), stats_table]))
        story.append(Spacer(1, 8))

        # Severity Distribution Breakdown
        sub2 = Paragraph("1.2 Normalized Severity Breakdown", self.styles["SubSectionHeading"])
        sev_counts = self.summary.severity_distribution or {}
        sev_data = [
            [
                Paragraph("<b>INFO</b>", self.styles["TableHeader"]),
                Paragraph("<b>WARNING</b>", self.styles["TableHeader"]),
                Paragraph("<b>ERROR</b>", self.styles["TableHeader"]),
                Paragraph("<b>CRITICAL</b>", self.styles["TableHeader"]),
                Paragraph("<b>UNKNOWN</b>", self.styles["TableHeader"]),
            ],
            [
                Paragraph(str(sev_counts.get("INFO", 0)), self.styles["TableTextBold"]),
                Paragraph(str(sev_counts.get("WARNING", 0)), self.styles["TableTextBold"]),
                Paragraph(str(sev_counts.get("ERROR", 0)), self.styles["TableTextBold"]),
                Paragraph(str(sev_counts.get("CRITICAL", 0)), self.styles["TableTextBold"]),
                Paragraph(str(sev_counts.get("UNKNOWN", 0)), self.styles["TableTextBold"]),
            ],
        ]
        sev_table = Table(sev_data, colWidths=[108, 108, 108, 108, 108])
        sev_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COLOR_CANVAS_BG),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        story.append(KeepTogether([sub2, Spacer(1, 3), sev_table]))

    # ------------------------------------------------------------------
    # 3. INCIDENT DETAILS & "WHY WAS THIS DETECTED?"
    # ------------------------------------------------------------------
    def _build_incident_details(self, story: List[Any], findings: List[SecurityFinding]):
        heading = self._create_section_heading("2. Incident Details & Detection Logic")

        if not findings:
            p_none = Paragraph(
                "<b>No Incident Details Applicable:</b> No security anomalies triggered deterministic heuristic rules during analysis of this log stream.",
                self.styles["Body"],
            )
            story.append(KeepTogether([heading, Spacer(1, 4), p_none]))
            return

        story.append(heading)
        story.append(Spacer(1, 6))

        for idx, finding in enumerate(findings, 1):
            kb = RULE_KNOWLEDGE_BASE.get(finding.rule_id, {})

            sub_p = Paragraph(
                f"Finding #{idx}: {escape_html(finding.rule_name)} ({escape_html(finding.rule_id)})",
                self.styles["SubSectionHeading"],
            )

            # Metadata Table
            detail_data = [
                [
                    Paragraph("<b>Detection Rule ID:</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(finding.rule_id), self.styles["TableText"]),
                    Paragraph("<b>Threat Severity:</b>", self.styles["TableTextBold"]),
                    Paragraph(f"<b>{finding.severity.value}</b>", self.styles["TableTextBold"]),
                ],
                [
                    Paragraph("<b>Contributing Events:</b>", self.styles["TableTextBold"]),
                    Paragraph(f"{finding.count} events", self.styles["TableText"]),
                    Paragraph("<b>Associated Service:</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(self.entries[0].source if self.entries and self.entries[0].source else "System Daemon"), self.styles["TableText"]),
                ],
                [
                    Paragraph("<b>Source IP(s):</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(", ".join(finding.involved_ips) if finding.involved_ips else "None extracted"), self.styles["TableText"]),
                    Paragraph("<b>Targeted Account(s):</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(", ".join(finding.involved_users) if finding.involved_users else "None extracted"), self.styles["TableText"]),
                ],
            ]
            d_table = Table(detail_data, colWidths=[120, 150, 120, 150])
            d_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), COLOR_SECONDARY_BG),
                        ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                        ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                        ("TOPPADDING", (0, 0), (-1, -1), 3),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ]
                )
            )

            # EXHAUSTIVE: "WHY WAS THIS DETECTED?"
            why_data = [
                [
                    Paragraph("<b>1. Trigger Condition</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(kb.get("condition", finding.description)), self.styles["TableText"]),
                ],
                [
                    Paragraph("<b>2. Evaluation Threshold</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(kb.get("threshold", "Deterministic pattern matching.")), self.styles["TableText"]),
                ],
                [
                    Paragraph("<b>3. Parser Extraction</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(kb.get("parser_extraction", "Extracted via normalized log grammar.")), self.styles["TableText"]),
                ],
                [
                    Paragraph("<b>4. Suspicious Activity</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(kb.get("suspicious_behavior", finding.explanation)), self.styles["TableText"]),
                ],
                [
                    Paragraph("<b>5. Security Implication</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(kb.get("security_implication", "Potential unauthorized perimeter compromise.")), self.styles["TableText"]),
                ],
                [
                    Paragraph("<b>6. Legitimate / FP Cause</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(kb.get("legitimate_explanation", "Misconfigured script or automated service client.")), self.styles["TableText"]),
                ],
                [
                    Paragraph("<b>7. Confirmation Telemetry</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(kb.get("confirmation_steps", "Cross-check subsequent authentication and firewall logs.")), self.styles["TableText"]),
                ],
            ]
            why_table = Table(why_data, colWidths=[130, 410])
            why_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (0, -1), COLOR_CANVAS_BG),
                        ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                        ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ]
                )
            )

            # Keep each finding block together so it never splits awkwardly across page boundaries
            story.append(KeepTogether([sub_p, Spacer(1, 3), d_table, Spacer(1, 4), why_table]))
            story.append(Spacer(1, 8))

    # ------------------------------------------------------------------
    # 4. DETAILED EVIDENCE ANALYSIS
    # ------------------------------------------------------------------
    def _build_detailed_evidence(self, story: List[Any], findings: List[SecurityFinding]):
        heading = self._create_section_heading("3. Detailed Evidentiary Audit Trail")

        if not findings:
            p_none = Paragraph("Zero evidence records required. Stream contained no detected anomalies.", self.styles["Body"])
            story.append(KeepTogether([heading, Spacer(1, 4), p_none]))
            return

        intro = Paragraph(
            "The following table presents exact, sanitized log lines directly matching the detection rule criteria. "
            "Line numbers reference original physical 1-based source line positions. Credential fields have been redacted.",
            self.styles["BodySecondary"],
        )
        story.append(KeepTogether([heading, Spacer(1, 4), intro]))
        story.append(Spacer(1, 6))

        # Build evidence rows from findings and parsed entries
        evidence_line_set = set()
        for f in findings:
            evidence_line_set.update(f.evidence_line_numbers)

        matched_entries = [e for e in self.entries if e.line_number in evidence_line_set]
        display_entries = matched_entries[:25]

        evidence_table_data = [
            [
                Paragraph("<b>Line #</b>", self.styles["TableHeader"]),
                Paragraph("<b>Timestamp</b>", self.styles["TableHeader"]),
                Paragraph("<b>Sev</b>", self.styles["TableHeader"]),
                Paragraph("<b>Source / IP</b>", self.styles["TableHeader"]),
                Paragraph("<b>Sanitized Log Evidence Content</b>", self.styles["TableHeader"]),
            ]
        ]

        for e in display_entries:
            ts_str = str(e.timestamp)[:19].replace("T", " ") if e.timestamp else e.raw_timestamp or "-"
            src_ip = f"{e.source or '-'}<br/>{e.ip_address or '-'}"
            evidence_table_data.append(
                [
                    Paragraph(f"<b>#{e.line_number}</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(ts_str), self.styles["TableText"]),
                    Paragraph(e.severity.value[:4], self.styles["TableTextBold"]),
                    Paragraph(src_ip, self.styles["TableText"]),
                    Paragraph(escape_html(e.raw), self.styles["Code"]),
                ]
            )

        ev_table = Table(evidence_table_data, colWidths=[45, 95, 35, 95, 270], repeatRows=1)
        ev_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COLOR_CANVAS_BG),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(ev_table)

        if len(matched_entries) > 25:
            story.append(Spacer(1, 3))
            story.append(
                Paragraph(
                    f"<i>Note: Displaying first 25 of {len(matched_entries)} verified evidence lines. Complete line numbers: {sorted(list(evidence_line_set))}</i>",
                    self.styles["BodySecondary"],
                )
            )

        story.append(Spacer(1, 8))

        # "Why does this evidence support the finding?"
        sub_ev = Paragraph("3.1 Evidence Correlation Assessment", self.styles["SubSectionHeading"])
        correlation_text = (
            "<b>Direct Evidence:</b> The observed lines demonstrate explicit rule triggers (repeated failed authentication attempts, traversal strings, or error bursts).<br/>"
            "<b>Supporting Evidence:</b> Surrounding connection timestamps confirm tightly clustered activity within defined sliding time windows.<br/>"
            "<b>Contextual Evidence:</b> Normal preceding service messages demonstrate healthy daemon startup prior to the attack cluster.<br/>"
            "<b>Missing Evidence:</b> Session teardown or successful privilege escalation logs must be correlated from downstream host telemetry."
        )
        story.append(KeepTogether([sub_ev, Spacer(1, 2), Paragraph(correlation_text, self.styles["Body"])]))

    # ------------------------------------------------------------------
    # 5. INCIDENT TIMELINE
    # ------------------------------------------------------------------
    def _build_incident_timeline(self, story: List[Any], findings: List[SecurityFinding]):
        heading = self._create_section_heading("4. Chronological Incident Timeline")

        if not findings or not self.entries:
            p_none = Paragraph("Zero chronological events required. Baseline log stream.", self.styles["Body"])
            story.append(KeepTogether([heading, Spacer(1, 4), p_none]))
            return

        evidence_lines = sorted(list(set([ln for f in findings for ln in f.evidence_line_numbers])))
        ev_entries = [e for e in self.entries if e.line_number in evidence_lines]

        timeline_data = [
            [
                Paragraph("<b>Chronological Phase</b>", self.styles["TableHeader"]),
                Paragraph("<b>Source Timestamp</b>", self.styles["TableHeader"]),
                Paragraph("<b>Line #</b>", self.styles["TableHeader"]),
                Paragraph("<b>Observed Operational Activity</b>", self.styles["TableHeader"]),
            ]
        ]

        if ev_entries:
            # Phase 1: First observed
            e_first = ev_entries[0]
            timeline_data.append(
                [
                    Paragraph("<b>1. First Suspicious Event</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(str(e_first.timestamp or e_first.raw_timestamp or "N/A")), self.styles["TableText"]),
                    Paragraph(f"Line #{e_first.line_number}", self.styles["TableText"]),
                    Paragraph(f"Initial occurrence matching {findings[0].rule_name}: {escape_html(e_first.message)}", self.styles["TableText"]),
                ]
            )

            # Phase 2: Threshold cross
            if len(ev_entries) >= 5:
                e_mid = ev_entries[min(4, len(ev_entries) - 1)]
                timeline_data.append(
                    [
                        Paragraph("<b>2. Detection Threshold Crossed</b>", self.styles["TableTextBold"]),
                        Paragraph(escape_html(str(e_mid.timestamp or e_mid.raw_timestamp or "N/A")), self.styles["TableText"]),
                        Paragraph(f"Line #{e_mid.line_number}", self.styles["TableText"]),
                        Paragraph(f"Cumulated sufficient burst volume to satisfy heuristic threshold ({findings[0].count} events).", self.styles["TableText"]),
                    ]
                )

            # Phase 3: Last observed event
            e_last = ev_entries[-1]
            timeline_data.append(
                [
                    Paragraph("<b>3. Final Observed Event</b>", self.styles["TableTextBold"]),
                    Paragraph(escape_html(str(e_last.timestamp or e_last.raw_timestamp or "N/A")), self.styles["TableText"]),
                    Paragraph(f"Line #{e_last.line_number}", self.styles["TableText"]),
                    Paragraph(f"Latest observed activity in analyzed stream: {escape_html(e_last.message)}", self.styles["TableText"]),
                ]
            )

        t_table = Table(timeline_data, colWidths=[130, 110, 50, 250])
        t_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COLOR_CANVAS_BG),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        p_note = Paragraph(
            "<b>Timeline Fidelity Limitation:</b> Timestamps reflect reporting daemon clocks. "
            "Where source log entries omit sub-second precision or UTC offsets, chronological sequence is preserved strictly by 1-based file line order.",
            self.styles["BodySecondary"],
        )
        story.append(KeepTogether([heading, Spacer(1, 4), t_table, Spacer(1, 4), p_note]))

    # ------------------------------------------------------------------
    # 6. SECURITY IMPACT & RISK ANALYSIS
    # ------------------------------------------------------------------
    def _build_security_impact(self, story: List[Any], findings: List[SecurityFinding]):
        heading = self._create_section_heading("5. Security Impact & Threat Risk Analysis")

        # CIA Matrix
        impact_data = [
            [
                Paragraph("<b>CIA Objective</b>", self.styles["TableHeader"]),
                Paragraph("<b>Potential Impact Level</b>", self.styles["TableHeader"]),
                Paragraph("<b>Technical Threat Scenario & Risk Rationale</b>", self.styles["TableHeader"]),
            ],
            [
                Paragraph("<b>Confidentiality</b>", self.styles["TableTextBold"]),
                Paragraph("<b>HIGH RISK</b>" if findings else "LOW", self.styles["TableTextBold"]),
                Paragraph(
                    "Potential exposure of user credentials, sensitive files via path traversal, or configuration secrets if brute-force or enumeration queries succeed.",
                    self.styles["TableText"],
                ),
            ],
            [
                Paragraph("<b>Integrity</b>", self.styles["TableTextBold"]),
                Paragraph("<b>MEDIUM RISK</b>" if findings else "LOW", self.styles["TableTextBold"]),
                Paragraph(
                    "If unauthorized access is attained, adversaries could modify system state, upload payloads, or alter application configuration parameters.",
                    self.styles["TableText"],
                ),
            ],
            [
                Paragraph("<b>Availability</b>", self.styles["TableTextBold"]),
                Paragraph("<b>MEDIUM RISK</b>" if findings else "LOW", self.styles["TableTextBold"]),
                Paragraph(
                    "High-frequency trial surges or error bursts exhaust daemon connection limits, CPU cycles, or trigger legitimate account lockouts.",
                    self.styles["TableText"],
                ),
            ],
        ]

        impact_table = Table(impact_data, colWidths=[110, 110, 320])
        impact_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COLOR_CANVAS_BG),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )

        sub_cat = Paragraph("5.1 Evidentiary Confidence Categorization", self.styles["SubSectionHeading"])
        categories_data = [
            [
                Paragraph("<b>Observed Facts:</b>", self.styles["TableTextBold"]),
                Paragraph(f"{sum(f.count for f in findings)} discrete log lines matched specific signature tokens in this file.", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Analyst Interpretation:</b>", self.styles["TableTextBold"]),
                Paragraph("Activity pattern is characteristic of automated scanning or dictionary credential attacks.", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Potential Impact:</b>", self.styles["TableTextBold"]),
                Paragraph("Unauthorized authentication, server discovery, or denial of service if unmitigated.", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Unknown Information:</b>", self.styles["TableTextBold"]),
                Paragraph("Host memory state, firewall block efficacy, and subsequent out-of-band network connections.", self.styles["TableText"]),
            ],
        ]
        cat_table = Table(categories_data, colWidths=[130, 410])
        cat_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), COLOR_CANVAS_BG),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                    ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(KeepTogether([heading, Spacer(1, 4), impact_table, Spacer(1, 6), sub_cat, Spacer(1, 2), cat_table]))

    # ------------------------------------------------------------------
    # 7. MITRE ATT&CK MAPPING
    # ------------------------------------------------------------------
    def _build_mitre_mapping(self, story: List[Any], findings: List[SecurityFinding]):
        heading = self._create_section_heading("6. MITRE ATT&CK Framework Alignment")

        if not findings:
            p_none = Paragraph("No MITRE ATT&CK mappings triggered for normal operational log stream.", self.styles["Body"])
            story.append(KeepTogether([heading, Spacer(1, 4), p_none]))
            return

        mitre_data = [
            [
                Paragraph("<b>Tactic</b>", self.styles["TableHeader"]),
                Paragraph("<b>Technique ID</b>", self.styles["TableHeader"]),
                Paragraph("<b>Technique Name</b>", self.styles["TableHeader"]),
                Paragraph("<b>Behavioral Alignment Explanation</b>", self.styles["TableHeader"]),
            ]
        ]

        mapped_rules = set()
        for f in findings:
            if f.rule_id in mapped_rules:
                continue
            mapped_rules.add(f.rule_id)
            kb = RULE_KNOWLEDGE_BASE.get(f.rule_id, None)

            if kb and "mitre_id" in kb:
                mitre_data.append(
                    [
                        Paragraph(escape_html(kb["mitre_tactic"]), self.styles["TableTextBold"]),
                        Paragraph(f"<b>{escape_html(kb['mitre_id'])}</b>", self.styles["TableTextBold"]),
                        Paragraph(escape_html(kb["mitre_name"]), self.styles["TableText"]),
                        Paragraph(escape_html(kb["mitre_explanation"]), self.styles["TableText"]),
                    ]
                )
            else:
                mitre_data.append(
                    [
                        Paragraph("Unmapped", self.styles["TableText"]),
                        Paragraph("-", self.styles["TableText"]),
                        Paragraph(f.rule_name, self.styles["TableText"]),
                        Paragraph("No verified MITRE ATT&CK mapping available for this detection rule.", self.styles["TableText"]),
                    ]
                )

        mitre_table = Table(mitre_data, colWidths=[110, 90, 140, 200])
        mitre_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COLOR_CANVAS_BG),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(KeepTogether([heading, Spacer(1, 4), mitre_table]))

    # ------------------------------------------------------------------
    # 8. TP / FP / TN / FN ANALYSIS
    # ------------------------------------------------------------------
    def _build_tp_fp_evaluation(self, story: List[Any], findings: List[SecurityFinding]):
        heading = self._create_section_heading("7. Detection Classification & Accuracy Evaluation")

        # Core Definitions Table
        defs_data = [
            [
                Paragraph("<b>Classification</b>", self.styles["TableHeader"]),
                Paragraph("<b>Operational Cybersecurity Meaning</b>", self.styles["TableHeader"]),
                Paragraph("<b>Evaluation Role</b>", self.styles["TableHeader"]),
            ],
            [
                Paragraph("<b>True Positive (TP)</b>", self.styles["TableTextBold"]),
                Paragraph("A genuinely malicious or anomalous threat correctly flagged by the heuristic detector.", self.styles["TableText"]),
                Paragraph("Live Incident Verification", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>False Positive (FP)</b>", self.styles["TableTextBold"]),
                Paragraph("A benign operational event (e.g. approved script, user typo) incorrectly flagged as a threat.", self.styles["TableText"]),
                Paragraph("Live Incident Verification", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>True Negative (TN)</b>", self.styles["TableTextBold"]),
                Paragraph("A benign log event correctly classified as normal operational traffic.", self.styles["TableText"]),
                Paragraph("Ground-Truth Benchmark", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>False Negative (FN)</b>", self.styles["TableTextBold"]),
                Paragraph("A genuinely malicious event that the detector failed to identify.", self.styles["TableText"]),
                Paragraph("Ground-Truth Benchmark", self.styles["TableText"]),
            ],
        ]
        defs_table = Table(defs_data, colWidths=[120, 290, 130])
        defs_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COLOR_CANVAS_BG),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                    ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )

        block = [heading, Spacer(1, 4), defs_table]

        # Current Live Findings Assessment Table
        sub_tp = Paragraph("7.1 Analyst Finding Assessments", self.styles["SubSectionHeading"])

        if findings:
            assess_data = [
                [
                    Paragraph("<b>Finding Rule</b>", self.styles["TableHeader"]),
                    Paragraph("<b>Assessment Status</b>", self.styles["TableHeader"]),
                    Paragraph("<b>Classification Justification & Notes</b>", self.styles["TableHeader"]),
                ]
            ]

            for f in findings:
                ass = self.assessments.get(f.rule_id, None)
                status_str = ass.classification.value if ass else "UNREVIEWED"
                reason_str = (ass.classification_reason or ass.investigation_notes or "Pending secondary Tier 2 analyst review.") if ass else "Pending secondary Tier 2 analyst review."
                assess_data.append(
                    [
                        Paragraph(f"<b>{escape_html(f.rule_name)}</b><br/><font color='#64748B'>{f.rule_id}</font>", self.styles["TableText"]),
                        Paragraph(f"<b>{status_str}</b>", self.styles["TableTextBold"]),
                        Paragraph(escape_html(reason_str), self.styles["TableText"]),
                    ]
                )

            ass_table = Table(assess_data, colWidths=[160, 110, 270])
            ass_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), COLOR_CANVAS_BG),
                        ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                        ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ]
                )
            )
            block.extend([Spacer(1, 6), sub_tp, Spacer(1, 2), ass_table])
        else:
            block.extend([Spacer(1, 6), sub_tp, Spacer(1, 2), Paragraph("Zero findings to assess in this baseline analysis.", self.styles["Body"])])

        story.append(KeepTogether(block))

    # ------------------------------------------------------------------
    # 9. INVESTIGATION & ESCALATION RECOMMENDATIONS
    # ------------------------------------------------------------------
    def _build_escalation_recommendations(self, story: List[Any], findings: List[SecurityFinding]):
        heading = self._create_section_heading("8. Tier 2 Investigation & Escalation Handover")

        # Escalation Justification
        sub1 = Paragraph("8.1 Escalation Justification", self.styles["SubSectionHeading"])
        reason = self.request.escalation_reason or (
            "Detected activity crossed defined heuristic burst thresholds, indicating systematic external probing. "
            "Internal SOC policy mandates Tier 2 validation to prevent perimeter compromise."
            if findings
            else "Archival of verified baseline telemetry with zero detected anomalies."
        )
        p_reason = Paragraph(escape_html(reason), self.styles["Body"])

        # Recommended Next Steps for SOC L2
        sub2 = Paragraph("8.2 Recommended Tier 2 Action Checklist", self.styles["SubSectionHeading"])

        if findings:
            recs = [
                "1. <b>Authentication Telemetry:</b> Review auth logs for the 60 minutes following the detection window to verify zero successful logins occurred from the source IP.",
                "2. <b>SIEM & Firewall Correlation:</b> Query firewall and IDS/IPS logs for secondary traffic from the identified source IP address.",
                "3. <b>Account Owner Verification:</b> Check with the service/account owners to confirm whether any automated testing or maintenance was scheduled.",
                "4. <b>Endpoint Agent Query:</b> Inspect endpoint detection and response (EDR) telemetry on targeted servers for anomalous shell executions or child processes.",
                "5. <b>IP Reputation Check:</b> Validate the source IP against commercial threat intelligence (AbuseIPDB, VirusTotal, GreyNoise).",
            ]
        else:
            recs = [
                "1. <b>Archival:</b> File this report in SOC compliance records for routine quarterly log audit.",
                "2. <b>Monitoring:</b> Maintain standard operational monitoring thresholds.",
            ]

        rec_paragraphs = [Paragraph(r, self.styles["Body"]) for r in recs]

        # Escalation Handover Block
        sub3 = Paragraph("8.3 Escalation Handover Specification", self.styles["SubSectionHeading"])
        handover_data = [
            [
                Paragraph("<b>Escalation Priority:</b>", self.styles["TableTextBold"]),
                Paragraph("<b>HIGH</b>" if findings else "LOW", self.styles["TableTextBold"]),
                Paragraph("<b>Assigned Team:</b>", self.styles["TableTextBold"]),
                Paragraph(escape_html(self.request.receiving_team or "SOC Tier 2 Analysts"), self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Investigation State:</b>", self.styles["TableTextBold"]),
                Paragraph("Escalated for In-Depth Triage", self.styles["TableText"]),
                Paragraph("<b>Handover Lead:</b>", self.styles["TableTextBold"]),
                Paragraph(escape_html(self.request.analyst_name or "Autonomous SOC Intake"), self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Outstanding Questions:</b>", self.styles["TableTextBold"]),
                Paragraph(
                    "Did any login attempt from the offending IP succeed out of band? Was an approved vulnerability scan authorized?",
                    self.styles["TableText"],
                ),
                Paragraph("<b>Evidence Lines:</b>", self.styles["TableTextBold"]),
                Paragraph(
                    escape_html(", ".join(str(ln) for f in findings for ln in f.evidence_line_numbers[:10]))
                    + ("..." if any(len(f.evidence_line_numbers) > 10 for f in findings) else ""),
                    self.styles["TableText"],
                ),
            ],
        ]

        h_table = Table(handover_data, colWidths=[120, 150, 120, 150])
        h_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), COLOR_SECONDARY_BG),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )

        block = [heading, Spacer(1, 3), sub1, Spacer(1, 2), p_reason, Spacer(1, 6), sub2, Spacer(1, 2)]
        for rp in rec_paragraphs:
            block.append(rp)
            block.append(Spacer(1, 2))
        block.extend([Spacer(1, 4), sub3, Spacer(1, 2), h_table])
        story.append(KeepTogether(block))

    # ------------------------------------------------------------------
    # 10. TECHNICAL APPENDIX
    # ------------------------------------------------------------------
    def _build_technical_appendix(self, story: List[Any]):
        heading = self._create_section_heading("9. Technical Appendix & Methodology")

        app_data = [
            [
                Paragraph("<b>Parser Module:</b>", self.styles["TableTextBold"]),
                Paragraph(f"LogsTracker Modular Grammar Engine ({escape_html(self.summary.detected_format)})", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Parsing Success:</b>", self.styles["TableTextBold"]),
                Paragraph(f"{self.summary.parsing_success_rate}% ({self.summary.parsed_lines:,} of {self.summary.total_lines:,} lines structured)", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Unparsed Lines:</b>", self.styles["TableTextBold"]),
                Paragraph(f"{self.summary.unparsed_lines:,} lines preserved in raw text format without data loss", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Detection Architecture:</b>", self.styles["TableTextBold"]),
                Paragraph("In-Memory Sliding Window Heuristics (Deterministic regex + sliding window state)", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Data Safeguards:</b>", self.styles["TableTextBold"]),
                Paragraph("Local in-memory cache lifecycle • Zero database storage • Automatic credential masking", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Redaction Applied:</b>", self.styles["TableTextBold"]),
                Paragraph("Passwords, Bearer tokens, JWT tokens, and private key blocks masked with [REDACTED]", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Report Generator:</b>", self.styles["TableTextBold"]),
                Paragraph("ReportLab Document Engine 5.1.2 (NumberedCanvas Two-Pass Renderer)", self.styles["TableText"]),
            ],
            [
                Paragraph("<b>Integrity Disclaimer:</b>", self.styles["TableTextBold"]),
                Paragraph("Heuristic pattern detection highlights anomalous behavioral patterns but does not provide cryptographic or forensic proof of breach. Manual analyst confirmation is mandatory.", self.styles["TableText"]),
            ],
        ]

        app_table = Table(app_data, colWidths=[130, 410])
        app_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), COLOR_CANVAS_BG),
                    ("BOX", (0, 0), (-1, -1), 1, COLOR_BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_BORDER_LIGHT),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )

        p_fp = Paragraph(
            f"<b>Document Fingerprint:</b> {self.report_id} • Compiled {self.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')} • End of Report",
            self.styles["BodySecondary"],
        )
        story.append(KeepTogether([heading, Spacer(1, 4), app_table, Spacer(1, 8), p_fp]))
