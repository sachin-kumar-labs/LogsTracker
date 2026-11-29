import React, { useState, useEffect } from 'react';
import {
  X,
  ShieldAlert,
  ShieldCheck,
  Info,
  Save,
  CheckCircle2,
  FileText,
  ArrowRight,
  Loader2,
} from 'lucide-react';
import { apiService } from '../services/api';
import type {
  AnalystAssessmentStatus,
  FindingAssessment,
  SecurityFinding,
  UploadResponse,
} from '../types';

interface FindingInvestigationDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  finding: SecurityFinding | null;
  activeAnalysis: UploadResponse | null;
  onNavigateToLine: (lineNumber: number) => void;
  onOpenReportModal: (ruleId: string) => void;
  onAssessmentSaved?: () => void;
}

// Rule knowledge definitions for "Why was this detected?"
const RULE_KNOWLEDGE_MAP: Record<
  string,
  {
    condition: string;
    threshold: string;
    parserExtraction: string;
    suspiciousBehavior: string;
    securityImplication: string;
    legitimateExplanation: string;
    confirmationSteps: string[];
    mitreTactic: string;
    mitreId: string;
    mitreName: string;
  }
> = {
  RULE_AUTH_BRUTE_FORCE_PATTERN: {
    condition: 'Rapid succession of failed authentication attempts from a single source IP address targeting one or more user accounts.',
    threshold: '>= 5 authentication failures from the same IP address within a sliding 120-second evaluation window.',
    parserExtraction: 'Linux auth / sshd syslog grammar fields: Client IP address, SSH daemon process ID, target username, and failure response event.',
    suspiciousBehavior: 'Automated credential guessing attack, dictionary attack, or distributed password spray attempt against remote access services.',
    securityImplication: 'Unauthorized boundary penetration, account compromise, privileged elevation, and post-exploitation lateral movement.',
    legitimateExplanation: 'Legitimate user entering incorrect password repeatedly, forgotten credentials, misconfigured automation script, or expired SSH key.',
    confirmationSteps: [
      'Check whether any subsequent SSH login succeeded from the same source IP.',
      'Cross-reference source IP against perimeter firewall and external threat intelligence feeds.',
      'Confirm whether target user accounts are service accounts or valid human staff.',
    ],
    mitreTactic: 'Credential Access',
    mitreId: 'T1110.001',
    mitreName: 'Brute Force: Password Guessing',
  },
  RULE_RAPID_ERROR_BURST: {
    condition: 'Abnormal concentration of system or application error/critical messages indicating service instability or exploitation.',
    threshold: '>= 20 ERROR or CRITICAL events from the same source or service within a sliding 60-second window.',
    parserExtraction: 'Application runtime structured logs (JSON, Log4j, Python logging): Severity level, service name, exception stack traces, and timestamps.',
    suspiciousBehavior: 'Application crash induced by memory corruption or fuzzing, denial-of-service attack, cascade service dependency collapse.',
    securityImplication: 'Service unavailability, data loss, cascading failure across distributed microservices, or exploitation of unhandled exceptions.',
    legitimateExplanation: 'Temporary downstream database outage, network partition, expired TLS certificate, or scheduled deployment restarts.',
    confirmationSteps: [
      'Inspect application exception stack traces for unhandled null pointer or memory exhaustion errors.',
      'Check health status of downstream database and message queue clusters.',
      'Correlate error burst window with deployment or scheduled batch maintenance jobs.',
    ],
    mitreTactic: 'Impact',
    mitreId: 'T1499.003',
    mitreName: 'Endpoint Denial of Service: Application Exhaustion',
  },
  RULE_WEB_PATH_TRAVERSAL: {
    condition: 'HTTP request URIs containing directory traversal sequences or attempts to read sensitive operating system and configuration files.',
    threshold: "Match against path traversal sequences ('../', '..\\', '%2e%2e/') or sensitive files ('/etc/passwd', 'win.ini', '/.env', '/.git/config').",
    parserExtraction: 'Web Combined access log fields: Client IP, HTTP method, URI path, query parameters, User-Agent, and HTTP response code.',
    suspiciousBehavior: 'Intentional navigation outside the web root to access host filesystem files, environment variables, or version control repositories.',
    securityImplication: 'Arbitrary file disclosure, source code extraction, database credential theft from .env, or system user enumeration.',
    legitimateExplanation: 'Authorized web application penetration test, or poorly written client software using relative dot-dot paths.',
    confirmationSteps: [
      'Inspect the HTTP response status code (e.g. 403, 404 vs 200 OK).',
      'Check the response body size in bytes returned to client.',
      'Verify if WAF or reverse proxy blocked the traversal request.',
    ],
    mitreTactic: 'Initial Access / Discovery',
    mitreId: 'T1083 / T1190',
    mitreName: 'File and Directory Discovery / Exploit Public-Facing Application',
  },
  RULE_SUSPICIOUS_SCANNER: {
    condition: 'HTTP traffic identifying with known vulnerability scanner User-Agent signatures or generating high volumes of 404 Not Found responses.',
    threshold: "User-Agent matching known scanners ('nikto', 'sqlmap', 'nmap', 'dirbuster', 'gobuster', etc.) OR >= 15 HTTP 404 responses from one IP.",
    parserExtraction: 'Web Combined access log fields: User-Agent string, response status code (404), client IP address, and requested path.',
    suspiciousBehavior: 'Automated surface enumeration scanning for unpatched vulnerabilities, default administrative portals, and exposed endpoints.',
    securityImplication: 'Pre-attack reconnaissance profiling infrastructure weaknesses for subsequent weaponized exploitation.',
    legitimateExplanation: 'Approved internal vulnerability scan, scheduled corporate security compliance scan, or automated internal crawler.',
    confirmationSteps: [
      'Verify if the source IP belongs to an authorized internal vulnerability management scanner.',
      'Check firewall blocks and IDS/IPS alerts for the source IP.',
      'Determine if scanner identified any valid endpoints (200 OK responses).',
    ],
    mitreTactic: 'Reconnaissance',
    mitreId: 'T1595.002',
    mitreName: 'Active Scanning: Vulnerability Scanning',
  },
};

export const FindingInvestigationDrawer: React.FC<FindingInvestigationDrawerProps> = ({
  isOpen,
  onClose,
  finding,
  activeAnalysis,
  onNavigateToLine,
  onOpenReportModal,
  onAssessmentSaved,
}) => {
  const [loadingAssessment, setLoadingAssessment] = useState<boolean>(false);
  const [saving, setSaving] = useState<boolean>(false);
  const [saveSuccess, setSaveSuccess] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Form states
  const [classification, setClassification] = useState<AnalystAssessmentStatus>('UNREVIEWED');
  const [classificationReason, setClassificationReason] = useState<string>('');
  const [analystName, setAnalystName] = useState<string>('Analyst S. Sharma');
  const [investigationNotes, setInvestigationNotes] = useState<string>('');
  const [escalationReason, setEscalationReason] = useState<string>('');
  const [receivingTeam, setReceivingTeam] = useState<string>('SOC Tier 2 Analysts');
  const [incidentStatus, setIncidentStatus] = useState<string>('Investigating');

  // Load existing assessment when finding changes
  useEffect(() => {
    if (!isOpen || !finding || !activeAnalysis) return;

    const loadAssessment = async () => {
      setLoadingAssessment(true);
      setErrorMsg(null);
      setSaveSuccess(false);
      try {
        const data = await apiService.getFindingAssessment(
          activeAnalysis.analysis_id,
          finding.rule_id
        );
        setClassification(data.classification || 'UNREVIEWED');
        setClassificationReason(data.classification_reason || '');
        setAnalystName(data.analyst_name || 'Analyst S. Sharma');
        setInvestigationNotes(data.investigation_notes || '');
        setEscalationReason(data.escalation_reason || '');
        setReceivingTeam(data.receiving_team || 'SOC Tier 2 Analysts');
        setIncidentStatus(data.incident_status || 'Investigating');
      } catch (err: any) {
        console.error('Failed to load assessment:', err);
      } finally {
        setLoadingAssessment(false);
      }
    };

    loadAssessment();
  }, [isOpen, finding, activeAnalysis]);

  if (!isOpen || !finding || !activeAnalysis) return null;

  const knowledge = RULE_KNOWLEDGE_MAP[finding.rule_id] || {
    condition: finding.description,
    threshold: 'Custom heuristic detection threshold evaluated over streaming log events.',
    parserExtraction: 'Parsed log grammar fields relevant to the triggered condition.',
    suspiciousBehavior: 'Anomalous operational or security event requiring verification.',
    securityImplication: 'Potential security breach or service disruption.',
    legitimateExplanation: 'Legitimate administration, testing, or user error.',
    confirmationSteps: ['Correlate with additional system logs.', 'Verify with system owner.'],
    mitreTactic: 'Execution / Defense Evasion',
    mitreId: 'Unmapped',
    mitreName: 'Custom Heuristic Anomaly',
  };

  const handleSaveAssessment = async () => {
    setSaving(true);
    setErrorMsg(null);
    setSaveSuccess(false);
    try {
      const payload: Partial<FindingAssessment> = {
        rule_id: finding.rule_id,
        classification,
        classification_reason: classificationReason.trim() || undefined,
        analyst_name: analystName.trim() || undefined,
        investigation_notes: investigationNotes.trim() || undefined,
        escalation_reason: escalationReason.trim() || undefined,
        receiving_team: receivingTeam,
        incident_status: incidentStatus,
      };

      await apiService.recordFindingAssessment(
        activeAnalysis.analysis_id,
        finding.rule_id,
        payload
      );
      setSaveSuccess(true);
      if (onAssessmentSaved) onAssessmentSaved();
      setTimeout(() => setSaveSuccess(false), 3000);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to save analyst assessment.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 overflow-hidden bg-slate-900/40 backdrop-blur-sm flex justify-end">
      <div className="w-full max-w-2xl bg-white h-full shadow-2xl flex flex-col border-l border-[#DCE4EE] animate-in slide-in-from-right duration-200">
        {/* Header */}
        <div className="px-6 py-4 bg-[#F8FAFC] border-b border-[#DCE4EE] flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <div className="w-10 h-10 rounded-xl bg-[#EFF6FF] text-[#2563EB] flex items-center justify-center border border-[#BFDBFE]">
              <ShieldAlert className="w-5 h-5 text-[#2563EB]" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <h3 className="text-base font-bold text-[#172033] tracking-tight truncate max-w-md">
                  {finding.rule_name}
                </h3>
                <span className="px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE]">
                  {finding.rule_id}
                </span>
              </div>
              <p className="text-xs text-[#64748B]">
                SOC Incident Deep-Dive & Assessment Investigation Panel
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-2 rounded-xl text-slate-400 hover:text-slate-600 hover:bg-slate-100 transition"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="p-6 overflow-y-auto space-y-6 flex-1 text-sm text-[#172033]">
          {/* Severity & Incident Status Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-xl bg-[#F8FAFC] border border-[#DCE4EE]">
            <div className="flex items-center space-x-2">
              <span className="text-xs font-bold text-[#64748B] uppercase">Severity:</span>
              <span
                className={`text-xs font-bold px-2.5 py-0.5 rounded-full ${
                  finding.severity === 'HIGH' || finding.severity === 'CRITICAL'
                    ? 'bg-rose-50 text-rose-700 border border-rose-200'
                    : 'bg-amber-50 text-amber-700 border border-amber-200'
                }`}
              >
                {finding.severity}
              </span>
            </div>
            <div className="flex items-center space-x-2">
              <span className="text-xs font-bold text-[#64748B] uppercase">Current Assessment:</span>
              <span
                className={`text-xs font-bold px-2.5 py-0.5 rounded-full ${
                  classification === 'TRUE_POSITIVE'
                    ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                    : classification === 'FALSE_POSITIVE'
                    ? 'bg-slate-100 text-slate-700 border border-slate-300'
                    : 'bg-amber-50 text-amber-700 border border-amber-200'
                }`}
              >
                {loadingAssessment ? 'Loading...' : classification}
              </span>
            </div>
          </div>

          {/* Section 1: "WHY WAS THIS DETECTED?" (Detection Condition & Threshold) */}
          <div className="p-4 rounded-xl border border-[#DCE4EE] bg-white space-y-3 shadow-ms-sm">
            <div className="flex items-center space-x-2 border-b border-[#E2E8F0] pb-2">
              <Info className="w-4 h-4 text-[#2563EB]" />
              <h4 className="text-xs font-bold text-[#172033] uppercase tracking-wider">
                Detection Rationale: Why Was This Flagged?
              </h4>
            </div>

            <div className="space-y-2 text-xs">
              <div>
                <span className="font-bold text-[#475569]">Exact Trigger Condition:</span>
                <p className="text-[#172033] mt-0.5 leading-relaxed">{knowledge.condition}</p>
              </div>
              <div>
                <span className="font-bold text-[#475569]">Evaluated Threshold:</span>
                <p className="text-[#172033] mt-0.5 font-mono text-[11px] bg-[#F8FAFC] p-2 rounded-lg border border-[#E2E8F0]">
                  {knowledge.threshold}
                </p>
              </div>
              <div>
                <span className="font-bold text-[#475569]">Parser Telemetry Extracted:</span>
                <p className="text-[#475569] mt-0.5 leading-relaxed">{knowledge.parserExtraction}</p>
              </div>
              <div>
                <span className="font-bold text-[#475569]">Potential Benign Explanations (False Positives):</span>
                <p className="text-[#64748B] mt-0.5 italic">{knowledge.legitimateExplanation}</p>
              </div>
            </div>
          </div>

          {/* Section 2: Extracted Anomaly Telemetry */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            <div className="p-3 rounded-xl bg-[#F8FAFC] border border-[#DCE4EE]">
              <span className="text-[11px] font-bold text-[#64748B] uppercase">Evidence Lines</span>
              <p className="text-lg font-bold text-[#2563EB] mt-0.5">
                {finding.evidence_line_numbers.length}
              </p>
            </div>
            <div className="p-3 rounded-xl bg-[#F8FAFC] border border-[#DCE4EE]">
              <span className="text-[11px] font-bold text-[#64748B] uppercase">Involved IPs</span>
              <p className="text-xs font-mono font-semibold text-[#172033] mt-1 truncate">
                {finding.involved_ips.length > 0 ? finding.involved_ips.join(', ') : 'None'}
              </p>
            </div>
            <div className="p-3 rounded-xl bg-[#F8FAFC] border border-[#DCE4EE]">
              <span className="text-[11px] font-bold text-[#64748B] uppercase">Target Users</span>
              <p className="text-xs font-mono font-semibold text-[#172033] mt-1 truncate">
                {finding.involved_users.length > 0 ? finding.involved_users.join(', ') : 'None'}
              </p>
            </div>
            <div className="p-3 rounded-xl bg-[#F8FAFC] border border-[#DCE4EE]">
              <span className="text-[11px] font-bold text-[#64748B] uppercase">MITRE Technique</span>
              <p className="text-xs font-bold text-[#0D9488] mt-1 truncate">{knowledge.mitreId}</p>
            </div>
          </div>

          {/* Section 3: Supporting Evidentiary Audit Trail (Source Lines) */}
          <div className="p-4 rounded-xl border border-[#DCE4EE] bg-white space-y-3">
            <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-2">
              <div className="flex items-center space-x-2">
                <FileText className="w-4 h-4 text-[#2563EB]" />
                <h4 className="text-xs font-bold text-[#172033] uppercase tracking-wider">
                  Supporting Evidentiary Audit Trail
                </h4>
              </div>
              <span className="text-xs font-semibold text-[#64748B]">
                {finding.evidence_line_numbers.length} Source Log Lines
              </span>
            </div>

            <p className="text-xs text-[#64748B]">
              Click any source line number below to navigate directly to it in the full Log Explorer:
            </p>

            <div className="flex flex-wrap gap-1.5 max-h-36 overflow-y-auto p-2 rounded-lg bg-[#F8FAFC] border border-[#E2E8F0]">
              {finding.evidence_line_numbers.map((lineNo) => (
                <button
                  key={lineNo}
                  onClick={() => {
                    onNavigateToLine(lineNo);
                    onClose();
                  }}
                  className="inline-flex items-center px-2.5 py-1 rounded-md text-xs font-mono font-bold bg-white hover:bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE] transition hover:scale-105 active:scale-95 shadow-sm"
                  title={`Navigate to Line ${lineNo} in Log Explorer`}
                >
                  Line {lineNo}
                  <ArrowRight className="w-3 h-3 ml-1 text-[#2563EB]" />
                </button>
              ))}
            </div>
          </div>

          {/* Section 4: Analyst Assessment & Ground-Truth Classification Form */}
          <div className="p-5 rounded-xl border-2 border-[#BFDBFE] bg-[#F0FDFA]/30 space-y-4">
            <div className="flex items-center justify-between border-b border-[#DCE4EE] pb-2">
              <div className="flex items-center space-x-2">
                <ShieldCheck className="w-4 h-4 text-[#0D9488]" />
                <h4 className="text-xs font-bold text-[#172033] uppercase tracking-wider">
                  Analyst Assessment & Ground-Truth Labeling
                </h4>
              </div>
              <span className="text-[11px] font-semibold text-[#0D9488] bg-[#CCFBF1] px-2 py-0.5 rounded">
                Tier 1 Verification
              </span>
            </div>

            {/* Classification Buttons */}
            <div>
              <label className="block text-xs font-bold text-[#172033] mb-2 uppercase tracking-wider">
                Select Classification
              </label>
              <div className="grid grid-cols-3 gap-2">
                <button
                  type="button"
                  onClick={() => setClassification('TRUE_POSITIVE')}
                  className={`px-3 py-2.5 rounded-xl text-xs font-bold border transition flex flex-col items-center justify-center space-y-1 ${
                    classification === 'TRUE_POSITIVE'
                      ? 'bg-emerald-600 text-white border-emerald-600 shadow-ms-sm'
                      : 'bg-white hover:bg-emerald-50 text-emerald-800 border-emerald-200'
                  }`}
                >
                  <span>True Positive (TP)</span>
                  <span className="text-[10px] opacity-80">Confirmed Threat</span>
                </button>
                <button
                  type="button"
                  onClick={() => setClassification('FALSE_POSITIVE')}
                  className={`px-3 py-2.5 rounded-xl text-xs font-bold border transition flex flex-col items-center justify-center space-y-1 ${
                    classification === 'FALSE_POSITIVE'
                      ? 'bg-slate-700 text-white border-slate-700 shadow-ms-sm'
                      : 'bg-white hover:bg-slate-50 text-slate-800 border-slate-300'
                  }`}
                >
                  <span>False Positive (FP)</span>
                  <span className="text-[10px] opacity-80">Benign / Approved</span>
                </button>
                <button
                  type="button"
                  onClick={() => setClassification('UNREVIEWED')}
                  className={`px-3 py-2.5 rounded-xl text-xs font-bold border transition flex flex-col items-center justify-center space-y-1 ${
                    classification === 'UNREVIEWED'
                      ? 'bg-amber-600 text-white border-amber-600 shadow-ms-sm'
                      : 'bg-white hover:bg-amber-50 text-amber-800 border-amber-200'
                  }`}
                >
                  <span>Unreviewed</span>
                  <span className="text-[10px] opacity-80">Needs Analysis</span>
                </button>
              </div>
            </div>

            {/* Classification Reason */}
            <div>
              <label className="block text-xs font-bold text-[#172033] mb-1 uppercase tracking-wider">
                Classification Rationale (Why TP or FP?)
              </label>
              <textarea
                rows={2}
                value={classificationReason}
                onChange={(e) => setClassificationReason(e.target.value)}
                placeholder="Explain the technical evidence supporting your TP or FP determination..."
                className="w-full px-3 py-2 text-xs rounded-xl border border-[#DCE4EE] bg-white text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#0D9488]"
              />
            </div>

            {/* Analyst Name & Incident Status */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-bold text-[#172033] mb-1 uppercase tracking-wider">
                  Analyst Name / ID
                </label>
                <input
                  type="text"
                  value={analystName}
                  onChange={(e) => setAnalystName(e.target.value)}
                  placeholder="e.g. Analyst S. Sharma"
                  className="w-full px-3 py-2 text-xs rounded-xl border border-[#DCE4EE] bg-white text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#0D9488]"
                />
              </div>
              <div>
                <label className="block text-xs font-bold text-[#172033] mb-1 uppercase tracking-wider">
                  Incident Status
                </label>
                <select
                  value={incidentStatus}
                  onChange={(e) => setIncidentStatus(e.target.value)}
                  className="w-full px-3 py-2 text-xs rounded-xl border border-[#DCE4EE] bg-white text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#0D9488]"
                >
                  <option value="New">New</option>
                  <option value="Investigating">Investigating</option>
                  <option value="Escalated">Escalated</option>
                  <option value="False Positive - Closed">False Positive - Closed</option>
                  <option value="Resolved">Resolved</option>
                </select>
              </div>
            </div>

            {/* Notes & Telemetry Cross-checks */}
            <div>
              <label className="block text-xs font-bold text-[#172033] mb-1 uppercase tracking-wider">
                Investigation Notes & Correlated Telemetry
              </label>
              <textarea
                rows={2}
                value={investigationNotes}
                onChange={(e) => setInvestigationNotes(e.target.value)}
                placeholder="Document firewall correlation, threat intel lookups, or user account verifications..."
                className="w-full px-3 py-2 text-xs rounded-xl border border-[#DCE4EE] bg-white text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#0D9488]"
              />
            </div>

            {/* Save Buttons & Feedback */}
            <div className="flex items-center justify-between pt-2">
              <button
                type="button"
                onClick={handleSaveAssessment}
                disabled={saving}
                className="inline-flex items-center px-4 py-2 rounded-xl text-xs font-bold bg-[#0D9488] hover:bg-[#0F766E] text-white shadow-ms-sm transition active:scale-[0.98] disabled:opacity-50"
              >
                {saving ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 mr-1.5 animate-spin" />
                    Saving...
                  </>
                ) : (
                  <>
                    <Save className="w-3.5 h-3.5 mr-1.5" />
                    Save Assessment
                  </>
                )}
              </button>

              {saveSuccess && (
                <span className="text-xs font-semibold text-emerald-700 flex items-center">
                  <CheckCircle2 className="w-3.5 h-3.5 mr-1 text-emerald-600" />
                  Assessment Saved!
                </span>
              )}
            </div>

            {errorMsg && (
              <div className="p-2.5 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700">
                {errorMsg}
              </div>
            )}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="px-6 py-4 bg-[#F8FAFC] border-t border-[#DCE4EE] flex items-center justify-between">
          <button
            onClick={() => {
              onOpenReportModal(finding.rule_id);
              onClose();
            }}
            className="inline-flex items-center px-4 py-2 text-xs font-bold rounded-xl text-[#2563EB] bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] transition active:scale-[0.98]"
          >
            <FileText className="w-4 h-4 mr-1.5" />
            Generate Incident PDF Report
          </button>

          <button
            onClick={onClose}
            className="px-4 py-2 text-xs font-semibold rounded-xl text-[#475569] hover:bg-slate-100 transition"
          >
            Close Panel
          </button>
        </div>
      </div>
    </div>
  );
};
