import React, { useState, useEffect } from 'react';
import {
  X,
  FileText,
  ShieldAlert,
  AlertTriangle,
  Download,
  CheckCircle2,
  Loader2,
} from 'lucide-react';
import { apiService } from '../services/api';
import type {
  IncidentReportRequest,
  ReportReadinessResponse,
  UploadResponse,
} from '../types';

interface ReportConfigModalProps {
  isOpen: boolean;
  onClose: () => void;
  activeAnalysis: UploadResponse | null;
  initialRuleId?: string | null;
  onAssessmentChanged?: () => void;
}

export const ReportConfigModal: React.FC<ReportConfigModalProps> = ({
  isOpen,
  onClose,
  activeAnalysis,
  initialRuleId,
}) => {
  const [reportMode, setReportMode] = useState<'complete' | 'individual'>('complete');
  const [selectedRuleId, setSelectedRuleId] = useState<string>('');
  const [analystName, setAnalystName] = useState<string>('Analyst S. Sharma');
  const [receivingTeam, setReceivingTeam] = useState<string>('SOC Tier 2 Analysts');
  const [escalationReason, setEscalationReason] = useState<string>(
    'Suspicious telemetry verified with multi-event threshold correlation. Immediate L2 validation requested.'
  );
  const [investigationNotes, setInvestigationNotes] = useState<string>(
    'Primary tier 1 log parsing and heuristic matching completed. Telemetry cross-checked against edge firewall.'
  );
  const [recommendedNextSteps, setRecommendedNextSteps] = useState<string>(
    '1. Cross-reference source IP addresses against perimeter firewall blocks.\n2. Verify host authentication logs for successful follow-up sessions.\n3. Implement null-route perimeter filter if unauthorized attack continues.'
  );

  const [readiness, setReadiness] = useState<ReportReadinessResponse | null>(null);
  const [loadingReadiness, setLoadingReadiness] = useState<boolean>(false);
  const [generating, setGenerating] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // Sync initialRuleId
  useEffect(() => {
    if (initialRuleId) {
      setReportMode('individual');
      setSelectedRuleId(initialRuleId);
    } else {
      setReportMode('complete');
      if (activeAnalysis?.findings && activeAnalysis.findings.length > 0) {
        setSelectedRuleId(activeAnalysis.findings[0].rule_id);
      }
    }
  }, [initialRuleId, activeAnalysis]);

  // Fetch report readiness from backend
  useEffect(() => {
    if (!isOpen || !activeAnalysis) return;
    const loadReadiness = async () => {
      setLoadingReadiness(true);
      setErrorMsg(null);
      try {
        const data = await apiService.getReportReadiness(activeAnalysis.analysis_id);
        setReadiness(data);
      } catch (err: any) {
        console.error('Failed to load readiness:', err);
      } finally {
        setLoadingReadiness(false);
      }
    };
    loadReadiness();
  }, [isOpen, activeAnalysis]);

  if (!isOpen || !activeAnalysis) return null;

  const handleDownloadPdf = async () => {
    setGenerating(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const stepsArray = recommendedNextSteps
        .split('\n')
        .map((s) => s.trim())
        .filter((s) => s.length > 0);

      const requestPayload: IncidentReportRequest = {
        report_mode: reportMode,
        selected_rule_ids:
          reportMode === 'individual' && selectedRuleId ? [selectedRuleId] : undefined,
        analyst_name: analystName.trim() || undefined,
        receiving_team: receivingTeam,
        escalation_reason: escalationReason.trim() || undefined,
        investigation_notes: investigationNotes.trim() || undefined,
        recommended_next_steps: stepsArray.length > 0 ? stepsArray : undefined,
      };

      const blob = await apiService.generateIncidentReport(
        activeAnalysis.analysis_id,
        requestPayload
      );

      // Trigger browser file download
      const filename = `logstracker_incident_report_${activeAnalysis.analysis_id.slice(0, 8)}.pdf`;
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', filename);
      document.body.appendChild(link);
      link.click();
      link.parentNode?.removeChild(link);
      window.URL.revokeObjectURL(url);

      setSuccessMsg(`Incident PDF report (${filename}) generated and downloaded successfully.`);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to generate PDF report.');
    } finally {
      setGenerating(false);
    }
  };

  const getReadinessBadge = (status: string) => {
    switch (status) {
      case 'READY_TO_ESCALATE':
        return (
          <span className="inline-flex items-center px-3 py-1 rounded-full text-xs font-bold bg-[#ECFDF5] text-[#059669] border border-[#A7F3D0]">
            <CheckCircle2 className="w-4 h-4 mr-1.5" />
            READY TO ESCALATE
          </span>
        );
      case 'NEEDS_ANALYST_REVIEW':
        return (
          <span className="inline-flex items-center px-3 py-1 rounded-full text-xs font-bold bg-[#FFFBEB] text-[#D97706] border border-[#FDE68A]">
            <AlertTriangle className="w-4 h-4 mr-1.5" />
            NEEDS ANALYST REVIEW
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center px-3 py-1 rounded-full text-xs font-bold bg-[#FEF2F2] text-[#DC2626] border border-[#FECACA]">
            <ShieldAlert className="w-4 h-4 mr-1.5" />
            INSUFFICIENT EVIDENCE
          </span>
        );
    }
  };

  return (
    <div className="fixed inset-0 z-[60] overflow-y-auto bg-slate-900/50 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-white rounded-2xl border border-[#DCE4EE] shadow-2xl w-full max-w-3xl overflow-hidden flex flex-col max-h-[92vh]">
        {/* Modal Header */}
        <div className="px-6 py-4 bg-[#F8FAFC] border-b border-[#DCE4EE] flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <div className="w-10 h-10 rounded-xl bg-[#EFF6FF] text-[#2563EB] flex items-center justify-center border border-[#BFDBFE]">
              <FileText className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <h3 className="text-lg font-bold text-[#172033] tracking-tight">
                  Generate SOC Incident Escalation PDF Report
                </h3>
                <span className="px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-[#F0FDFA] text-[#0D9488] border border-[#CCFBF1]">
                  10 Sections
                </span>
              </div>
              <p className="text-xs text-[#64748B]">
                Compiles self-contained, enterprise handover documentation for SOC Tier 2 & Incident Response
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

        {/* Modal Body */}
        <div className="p-6 overflow-y-auto space-y-6 flex-1 text-sm text-[#172033]">
          {/* Readiness Diagnostic Banner */}
          <div className="p-4 rounded-xl border border-[#DCE4EE] bg-[#F8FAFC]">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-2">
              <span className="text-xs font-bold uppercase tracking-wider text-[#64748B]">
                Escalation Readiness Evaluation
              </span>
              {loadingReadiness ? (
                <span className="text-xs text-slate-400 flex items-center">
                  <Loader2 className="w-3.5 h-3.5 mr-1 animate-spin" />
                  Evaluating telemetry...
                </span>
              ) : readiness ? (
                getReadinessBadge(readiness.overall_status)
              ) : (
                <span className="text-xs text-slate-400">Evaluating telemetry...</span>
              )}
            </div>
            <p className="text-xs text-[#475569] leading-relaxed">
              {readiness?.overall_explanation ||
                'Inspecting log evidence lines, detected anomaly thresholds, and Tier 1 analyst reviews.'}
            </p>

            {/* Findings Readiness Diagnostics */}
            {readiness && readiness.findings_readiness.length > 0 && (
              <div className="mt-3 pt-3 border-t border-[#DCE4EE] space-y-2">
                <span className="text-[11px] font-bold text-[#64748B] uppercase">Finding Diagnostics:</span>
                <div className="grid grid-cols-1 gap-1.5">
                  {readiness.findings_readiness.map((item) => (
                    <div
                      key={item.rule_id}
                      className="flex items-center justify-between text-xs px-2.5 py-1.5 rounded-lg bg-white border border-[#E2E8F0]"
                    >
                      <div className="flex items-center space-x-2">
                        <span className="font-semibold text-[#172033]">{item.rule_name}</span>
                        <span className="text-[10px] font-mono text-[#64748B]">({item.rule_id})</span>
                        <span className="text-[10px] text-[#2563EB]">
                          [{item.evidence_count} evidence lines]
                        </span>
                      </div>
                      <div className="flex items-center space-x-2">
                        <span
                          className={`text-[11px] font-semibold px-2 py-0.5 rounded ${
                            item.classification === 'TRUE_POSITIVE'
                              ? 'bg-emerald-50 text-emerald-700'
                              : item.classification === 'FALSE_POSITIVE'
                              ? 'bg-slate-100 text-slate-600'
                              : 'bg-amber-50 text-amber-700'
                          }`}
                        >
                          {item.classification}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Form Options */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {/* Report Mode */}
            <div>
              <label className="block text-xs font-bold text-[#172033] uppercase tracking-wider mb-1.5">
                Report Scope
              </label>
              <select
                value={reportMode}
                onChange={(e) => setReportMode(e.target.value as 'complete' | 'individual')}
                className="w-full px-3 py-2 text-xs rounded-xl border border-[#DCE4EE] bg-white text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
              >
                <option value="complete">Complete Analysis Report (All Findings)</option>
                <option value="individual">Single Finding Deep-Dive Report</option>
              </select>
            </div>

            {/* Individual Rule Selector */}
            {reportMode === 'individual' && (
              <div>
                <label className="block text-xs font-bold text-[#172033] uppercase tracking-wider mb-1.5">
                  Select Target Finding
                </label>
                <select
                  value={selectedRuleId}
                  onChange={(e) => setSelectedRuleId(e.target.value)}
                  className="w-full px-3 py-2 text-xs rounded-xl border border-[#DCE4EE] bg-white text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
                >
                  {activeAnalysis.findings.map((f) => (
                    <option key={f.rule_id} value={f.rule_id}>
                      {f.rule_name} ({f.rule_id})
                    </option>
                  ))}
                </select>
              </div>
            )}

            {/* Investigating Analyst */}
            <div>
              <label className="block text-xs font-bold text-[#172033] uppercase tracking-wider mb-1.5">
                Investigating Analyst Name
              </label>
              <input
                type="text"
                value={analystName}
                onChange={(e) => setAnalystName(e.target.value)}
                placeholder="e.g. Analyst S. Sharma"
                className="w-full px-3 py-2 text-xs rounded-xl border border-[#DCE4EE] bg-white text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
              />
            </div>

            {/* Receiving Team */}
            <div>
              <label className="block text-xs font-bold text-[#172033] uppercase tracking-wider mb-1.5">
                Target Escalation Team
              </label>
              <select
                value={receivingTeam}
                onChange={(e) => setReceivingTeam(e.target.value)}
                className="w-full px-3 py-2 text-xs rounded-xl border border-[#DCE4EE] bg-white text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
              >
                <option value="SOC Tier 2 Analysts">SOC Tier 2 Analysts</option>
                <option value="Senior Security Operations Analyst">Senior Security Operations Analyst</option>
                <option value="Incident Response (IR) Team">Incident Response (IR) Team</option>
                <option value="Threat Hunting & Forensics">Threat Hunting & Forensics</option>
                <option value="Platform & Infrastructure Engineering">Platform & Infrastructure Engineering</option>
              </select>
            </div>
          </div>

          {/* Escalation Rationale */}
          <div>
            <label className="block text-xs font-bold text-[#172033] uppercase tracking-wider mb-1.5">
              Escalation Rationale & Justification
            </label>
            <textarea
              rows={2}
              value={escalationReason}
              onChange={(e) => setEscalationReason(e.target.value)}
              placeholder="Explain why this requires escalation to Tier 2 or Incident Response..."
              className="w-full px-3 py-2 text-xs rounded-xl border border-[#DCE4EE] bg-white text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
            />
          </div>

          {/* Primary Triage Notes */}
          <div>
            <label className="block text-xs font-bold text-[#172033] uppercase tracking-wider mb-1.5">
              Primary Triage Notes & SIEM Correlation
            </label>
            <textarea
              rows={2}
              value={investigationNotes}
              onChange={(e) => setInvestigationNotes(e.target.value)}
              placeholder="Analyst observations, correlated telemetry, firewall logs..."
              className="w-full px-3 py-2 text-xs rounded-xl border border-[#DCE4EE] bg-white text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
            />
          </div>

          {/* Recommended Next Steps */}
          <div>
            <label className="block text-xs font-bold text-[#172033] uppercase tracking-wider mb-1.5">
              Recommended Investigative Actions for Receiving Team (one per line)
            </label>
            <textarea
              rows={3}
              value={recommendedNextSteps}
              onChange={(e) => setRecommendedNextSteps(e.target.value)}
              placeholder="Specific verification steps for Tier 2 engineers..."
              className="w-full px-3 py-2 text-xs rounded-xl border border-[#DCE4EE] bg-white text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#2563EB]"
            />
          </div>

          {/* Feedback Banners */}
          {errorMsg && (
            <div className="p-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-700 flex items-center space-x-2">
              <AlertTriangle className="w-4 h-4 flex-shrink-0" />
              <span>{errorMsg}</span>
            </div>
          )}
          {successMsg && (
            <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-xs text-emerald-700 flex items-center space-x-2">
              <CheckCircle2 className="w-4 h-4 flex-shrink-0" />
              <span>{successMsg}</span>
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="px-6 py-4 bg-[#F8FAFC] border-t border-[#DCE4EE] flex items-center justify-between">
          <span className="text-xs text-[#64748B]">
            Format: Standard Letter • Two-Pass NumberedCanvas • Microsoft Enterprise Theme
          </span>
          <div className="flex items-center space-x-3">
            <button
              onClick={onClose}
              disabled={generating}
              className="px-4 py-2 text-xs font-semibold rounded-xl text-[#475569] hover:bg-slate-100 transition"
            >
              Cancel
            </button>
            <button
              onClick={handleDownloadPdf}
              disabled={generating}
              className="inline-flex items-center px-4 py-2 rounded-xl text-xs font-bold bg-[#2563EB] hover:bg-[#1D4ED8] text-white shadow-ms-sm transition active:scale-[0.98] disabled:opacity-50"
            >
              {generating ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 mr-2 animate-spin" />
                  Generating PDF...
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5 mr-2" />
                  Compile & Download PDF
                </>
              )}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
