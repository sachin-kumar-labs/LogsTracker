import React from 'react';
import { ShieldAlert, AlertTriangle, Info, ExternalLink, User, Globe, Shield, Search, FileText } from 'lucide-react';
import type { SecurityFinding } from '../types';

interface SecurityFindingsListProps {
  findings: SecurityFinding[];
  onInspectEvidence: (finding: SecurityFinding) => void;
  onInvestigate?: (finding: SecurityFinding) => void;
  onGenerateReport?: (ruleId?: string) => void;
}

export const SecurityFindingsList: React.FC<SecurityFindingsListProps> = ({
  findings,
  onInspectEvidence,
  onInvestigate,
  onGenerateReport,
}) => {
  const getSeverityBadge = (severity: string) => {
    switch (severity.toUpperCase()) {
      case 'HIGH':
      case 'CRITICAL':
        return (
          <span className="inline-flex items-center px-2.5 py-1 rounded-lg text-xs font-bold bg-[#FEF2F2] text-[#E11D48] border border-[#FECACA]">
            <ShieldAlert className="w-3.5 h-3.5 mr-1 text-[#E11D48]" />
            {severity.toUpperCase()}
          </span>
        );
      case 'MEDIUM':
        return (
          <span className="inline-flex items-center px-2.5 py-1 rounded-lg text-xs font-bold bg-[#FFFBEB] text-[#D97706] border border-[#FDE68A]">
            <AlertTriangle className="w-3.5 h-3.5 mr-1 text-[#D97706]" />
            MEDIUM
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center px-2.5 py-1 rounded-lg text-xs font-bold bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE]">
            <Info className="w-3.5 h-3.5 mr-1 text-[#2563EB]" />
            LOW
          </span>
        );
    }
  };

  return (
    <div className="bg-white p-6 rounded-2xl border border-[#DCE4EE] shadow-ms-card">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-6">
        <div>
          <div className="flex items-center space-x-2">
            <h3 className="text-xl font-bold text-[#172033] tracking-tight">Security Findings & Heuristics</h3>
            <span
              className={`text-xs font-bold px-2.5 py-0.5 rounded-full border ${
                findings.length > 0
                  ? 'bg-[#FEF2F2] text-[#E11D48] border-[#FECACA]'
                  : 'bg-[#F0FDF4] text-[#059669] border-[#BBF7D0]'
              }`}
            >
              {findings.length} {findings.length === 1 ? 'Anomaly Flagged' : 'Anomalies Flagged'}
            </span>
          </div>
          <p className="text-sm text-[#64748B] mt-0.5">
            Conservative deterministic detection rules — verify operational context before taking remediation action
          </p>
        </div>

        {onGenerateReport && (
          <button
            onClick={() => onGenerateReport()}
            className="inline-flex items-center self-start sm:self-auto px-4 py-2 rounded-xl text-xs font-bold bg-[#2563EB] hover:bg-[#1D4ED8] text-white shadow-ms-sm transition active:scale-[0.98]"
          >
            <FileText className="w-3.5 h-3.5 mr-1.5" />
            Generate Incident PDF Report
          </button>
        )}
      </div>

      {findings.length === 0 ? (
        <div className="text-center py-10 border-2 border-dashed border-[#DCE4EE] rounded-2xl bg-[#F8FAFC]">
          <div className="w-12 h-12 mx-auto rounded-2xl bg-[#F0FDF4] text-[#059669] flex items-center justify-center mb-3">
            <Shield className="w-6 h-6" />
          </div>
          <p className="text-base font-bold text-[#172033]">Zero Threat Heuristics Triggered</p>
          <p className="text-sm text-[#64748B] mt-1 max-w-md mx-auto">
            The deterministic heuristic engine found no brute-force bursts, path traversal queries, or scanner signatures across this ingestion stream.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {findings.map((finding, idx) => (
            <div
              key={`${finding.rule_id}-${idx}`}
              className="p-5 rounded-xl border border-[#DCE4EE] hover:border-[#BFDBFE] transition bg-[#F8FAFC] hover:bg-white shadow-ms-sm"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-3">
                <div className="flex flex-wrap items-center gap-2">
                  {getSeverityBadge(finding.severity)}
                  <span className="font-bold text-base text-[#172033]">{finding.rule_name}</span>
                  <span className="text-xs font-mono font-medium text-[#475569] bg-white px-2 py-0.5 rounded-md border border-[#DCE4EE]">
                    {finding.rule_id}
                  </span>
                </div>

                <div className="flex items-center space-x-2 self-start sm:self-auto">
                  {onInvestigate && (
                    <button
                      onClick={() => onInvestigate(finding)}
                      className="inline-flex items-center text-xs font-bold text-[#0D9488] hover:text-[#0F766E] bg-[#F0FDFA] hover:bg-[#CCFBF1] px-3.5 py-1.5 rounded-xl border border-[#99F6E4] transition active:scale-[0.98]"
                    >
                      <Search className="w-3.5 h-3.5 mr-1.5" />
                      Investigate & Assess
                    </button>
                  )}
                  <button
                    onClick={() => onInspectEvidence(finding)}
                    className="inline-flex items-center text-xs font-bold text-[#2563EB] hover:text-[#1D4ED8] bg-[#EFF6FF] hover:bg-[#DBEAFE] px-3.5 py-1.5 rounded-xl border border-[#BFDBFE] transition active:scale-[0.98]"
                  >
                    <ExternalLink className="w-3.5 h-3.5 mr-1.5" />
                    Inspect Evidence ({finding.evidence_line_numbers.length})
                  </button>
                </div>
              </div>

              <p className="text-sm text-[#334155] leading-relaxed mb-4">
                {finding.explanation}
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-3 border-t border-[#DCE4EE]/70 text-xs">
                {finding.involved_ips.length > 0 && (
                  <div className="flex items-center space-x-1.5">
                    <Globe className="w-3.5 h-3.5 text-[#0D9488]" />
                    <span className="font-semibold text-[#475569]">Source IPs:</span>
                    {finding.involved_ips.map((ip) => (
                      <span
                        key={ip}
                        className="font-mono bg-white px-2 py-0.5 rounded-md border border-[#DCE4EE] text-[#172033] font-semibold"
                      >
                        {ip}
                      </span>
                    ))}
                  </div>
                )}

                {finding.involved_users.length > 0 && (
                  <div className="flex items-center space-x-1.5">
                    <User className="w-3.5 h-3.5 text-[#2563EB]" />
                    <span className="font-semibold text-[#475569]">Targeted Users:</span>
                    {finding.involved_users.map((user) => (
                      <span
                        key={user}
                        className="font-mono bg-white px-2 py-0.5 rounded-md border border-[#DCE4EE] text-[#172033] font-semibold"
                      >
                        {user}
                      </span>
                    ))}
                  </div>
                )}

                <div className="ml-auto text-xs font-semibold text-[#64748B]">
                  {finding.count} {finding.count === 1 ? 'event' : 'events'} contributing
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
