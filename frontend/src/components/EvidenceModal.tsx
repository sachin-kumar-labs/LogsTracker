import React from 'react';
import { X, ShieldAlert, Globe, User, ArrowUpRight, Hash, Info } from 'lucide-react';
import type { SecurityFinding } from '../types';

interface EvidenceModalProps {
  finding: SecurityFinding | null;
  onClose: () => void;
  onNavigateToLine: (lineNumber: number) => void;
}

export const EvidenceModal: React.FC<EvidenceModalProps> = ({
  finding,
  onClose,
  onNavigateToLine,
}) => {
  if (!finding) return null;

  return (
    <div className="fixed inset-0 z-50 overflow-y-auto bg-slate-900/40 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-white rounded-2xl shadow-2xl border border-[#DCE4EE] max-w-3xl w-full overflow-hidden animate-in fade-in zoom-in-95 duration-150">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-[#DCE4EE] bg-[#F8FAFC]">
          <div className="flex items-center space-x-3">
            <div className="w-10 h-10 rounded-xl bg-[#FEF2F2] text-[#E11D48] border border-[#FECACA] flex items-center justify-center">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <h3 className="font-bold text-base text-[#172033]">Evidence Trail & Line Inspection</h3>
              <p className="text-xs text-[#64748B]">
                {finding.rule_name} • <span className="font-mono">{finding.rule_id}</span>
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 hover:bg-slate-200/50 transition"
            aria-label="Close modal"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 space-y-5 max-h-[72vh] overflow-y-auto">
          {/* Explanation */}
          <div>
            <h4 className="text-xs font-bold text-[#64748B] uppercase tracking-wider mb-1.5">
              Contextual SOC Threat Explanation
            </h4>
            <div className="text-sm sm:text-base text-[#172033] bg-[#F8FAFC] p-4 rounded-xl border border-[#DCE4EE] leading-relaxed">
              {finding.explanation}
            </div>
          </div>

          {/* Involved Entities Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="p-4 rounded-xl bg-[#F0FDFA] border border-[#CCFBF1]">
              <div className="flex items-center space-x-1.5 text-xs font-bold text-[#0D9488] mb-1.5">
                <Globe className="w-4 h-4" />
                <span>Extracted Source IPs</span>
              </div>
              <div className="text-sm font-mono font-semibold text-[#172033]">
                {finding.involved_ips.length > 0 ? finding.involved_ips.join(', ') : 'None extracted'}
              </div>
            </div>

            <div className="p-4 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE]">
              <div className="flex items-center space-x-1.5 text-xs font-bold text-[#2563EB] mb-1.5">
                <User className="w-4 h-4" />
                <span>Targeted Users / Entities</span>
              </div>
              <div className="text-sm font-mono font-semibold text-[#172033]">
                {finding.involved_users.length > 0 ? finding.involved_users.join(', ') : 'None extracted'}
              </div>
            </div>
          </div>

          {/* Evidence Line Buttons (Audit Fix 2 Implementation) */}
          <div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 mb-2">
              <h4 className="text-xs font-bold text-[#64748B] uppercase tracking-wider">
                Offending Evidence Lines ({finding.evidence_line_numbers.length})
              </h4>
              <span className="text-[12px] text-[#0D9488] font-medium">
                Click any line number to jump directly to it in Log Explorer
              </span>
            </div>

            <div className="flex flex-wrap gap-2 max-h-48 overflow-y-auto p-4 bg-[#F8FAFC] rounded-xl border border-[#DCE4EE]">
              {finding.evidence_line_numbers.map((lineNum) => (
                <button
                  key={lineNum}
                  onClick={() => {
                    onNavigateToLine(lineNum);
                    onClose();
                  }}
                  className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-white hover:bg-[#EFF6FF] border border-[#DCE4EE] hover:border-[#2563EB] text-xs font-mono font-bold text-[#172033] hover:text-[#2563EB] shadow-ms-sm transition active:scale-95 group"
                  title={`Jump directly to source log line #${lineNum} and highlight it`}
                >
                  <Hash className="w-3.5 h-3.5 text-[#2563EB]" />
                  <span>Line {lineNum}</span>
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 group-hover:text-[#2563EB] transition" />
                </button>
              ))}
            </div>
          </div>

          {/* Analyst Caveat */}
          <div className="p-4 rounded-xl bg-[#FFFBEB] border border-[#FDE68A] text-xs text-[#92400E] flex items-start space-x-2.5">
            <Info className="w-4 h-4 text-[#D97706] shrink-0 mt-0.5" />
            <div>
              <strong>SOC Analyst Note:</strong> Deterministic heuristic rules highlight suspicious patterns without verifying a breach. Always cross-correlate against SIEM context and service telemetry.
            </div>
          </div>
        </div>

        {/* Modal Footer */}
        <div className="px-6 py-4 border-t border-[#DCE4EE] bg-[#F8FAFC] flex justify-end">
          <button
            onClick={onClose}
            className="px-5 py-2 rounded-xl text-xs font-bold bg-[#E2E8F0] hover:bg-[#CBD5E1] text-[#172033] transition"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
