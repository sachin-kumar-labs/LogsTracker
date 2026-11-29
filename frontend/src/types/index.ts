export type LogSeverity = 'INFO' | 'WARNING' | 'ERROR' | 'CRITICAL' | 'UNKNOWN';
export type FindingSeverity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type EngineState = 'CHECKING' | 'WAKING_UP' | 'ONLINE' | 'UNAVAILABLE';

export interface HealthStatus {
  status: string;
  service: string;
  version: string;
}

export interface ParsedLogEntry {
  id: number;
  line_number: number;
  timestamp: string | null;
  raw_timestamp: string | null;
  severity: LogSeverity;
  source: string | null;
  ip_address: string | null;
  message: string;
  raw: string;
  is_parsed: boolean;
  parse_error?: string | null;
}

export interface SecurityFinding {
  rule_id: string;
  rule_name: string;
  severity: FindingSeverity;
  description: string;
  explanation: string;
  count: number;
  evidence_line_numbers: number[];
  timestamps?: string[];
  involved_ips: string[];
  involved_users: string[];
}

export interface AnalysisSummary {
  analysis_id: string;
  filename: string;
  file_size_bytes: number;
  total_lines: number;
  parsed_lines: number;
  unparsed_lines: number;
  parsing_success_rate: number;
  detected_format: string;
  severity_distribution: Record<string, number>;
  security_findings_count: number;
}

export interface DetailedAnalytics {
  failed_auth_count: number;
  top_ips: { ip: string; count: number }[];
  top_sources: { source: string; count: number }[];
  timeline: { time: string; count: number }[];
}

export interface UploadResponse {
  analysis_id: string;
  summary: AnalysisSummary;
  analytics: DetailedAnalytics;
  findings: SecurityFinding[];
}

export interface LogEntriesResponse {
  items: ParsedLogEntry[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export type AnalystAssessmentStatus = 'UNREVIEWED' | 'TRUE_POSITIVE' | 'FALSE_POSITIVE';
export type ReportReadinessStatus = 'READY_TO_ESCALATE' | 'NEEDS_ANALYST_REVIEW' | 'INSUFFICIENT_EVIDENCE';

export interface FindingAssessment {
  rule_id: string;
  classification: AnalystAssessmentStatus;
  classification_reason?: string | null;
  analyst_name?: string | null;
  investigation_notes?: string | null;
  escalation_reason?: string | null;
  recommended_steps?: string[];
  receiving_team?: string | null;
  incident_status?: string;
  reviewed_at?: string | null;
}

export interface ReportReadinessItem {
  rule_id: string;
  rule_name: string;
  severity: FindingSeverity;
  status: ReportReadinessStatus;
  explanation: string;
  evidence_count: number;
  has_analyst_notes: boolean;
  classification: AnalystAssessmentStatus;
}

export interface ReportReadinessResponse {
  analysis_id: string;
  overall_status: ReportReadinessStatus;
  overall_explanation: string;
  findings_readiness: ReportReadinessItem[];
}

export interface IncidentReportRequest {
  report_mode?: 'complete' | 'individual';
  selected_rule_ids?: string[];
  analyst_name?: string;
  receiving_team?: string;
  escalation_reason?: string;
  investigation_notes?: string;
  recommended_next_steps?: string[];
  confidentiality?: string;
}

export interface GroundTruthMetrics {
  dataset_name: string;
  total_samples: number;
  labeled_malicious_events: number;
  labeled_benign_events: number;
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  precision: number | null;
  recall: number | null;
  accuracy: number | null;
  f1_score: number | null;
  has_sufficient_ground_truth: boolean;
  evaluation_notes: string;
}

export interface GroundTruthEvaluationResponse {
  summary_metrics: GroundTruthMetrics;
  rule_breakdown: Record<string, GroundTruthMetrics>;
  generated_at: string;
}

