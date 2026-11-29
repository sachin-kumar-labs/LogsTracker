import React from 'react';
import { Layers, CheckCircle2, AlertTriangle, Percent, FileCode2, ShieldAlert } from 'lucide-react';
import type { AnalysisSummary } from '../types';

interface SummaryCardsProps {
  summary: AnalysisSummary;
}

export const SummaryCards: React.FC<SummaryCardsProps> = ({ summary }) => {
  return (
    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
      {/* 1. Total Lines */}
      <div className="bg-white p-5 rounded-2xl border border-[#DCE4EE] shadow-ms-card hover:border-[#BFDBFE] transition group">
        <div className="flex items-center justify-between text-[#64748B] mb-2">
          <span className="text-sm font-semibold">Total Lines</span>
          <div className="w-8 h-8 rounded-lg bg-[#EFF6FF] text-[#2563EB] flex items-center justify-center">
            <Layers className="w-4 h-4" />
          </div>
        </div>
        <div className="text-[34px] font-bold text-[#172033] tracking-tight leading-none my-1">
          {summary.total_lines.toLocaleString()}
        </div>
        <div className="text-[13px] text-[#64748B] mt-1">Processed log lines</div>
      </div>

      {/* 2. Parsed Lines */}
      <div className="bg-white p-5 rounded-2xl border border-[#DCE4EE] shadow-ms-card hover:border-[#BBF7D0] transition group">
        <div className="flex items-center justify-between text-[#64748B] mb-2">
          <span className="text-sm font-semibold">Parsed Lines</span>
          <div className="w-8 h-8 rounded-lg bg-[#F0FDF4] text-[#059669] flex items-center justify-center">
            <CheckCircle2 className="w-4 h-4" />
          </div>
        </div>
        <div className="text-[34px] font-bold text-[#059669] tracking-tight leading-none my-1">
          {summary.parsed_lines.toLocaleString()}
        </div>
        <div className="text-[13px] text-[#64748B] mt-1">Structured grammar match</div>
      </div>

      {/* 3. Unparsed Lines */}
      <div className="bg-white p-5 rounded-2xl border border-[#DCE4EE] shadow-ms-card hover:border-[#FDE68A] transition group">
        <div className="flex items-center justify-between text-[#64748B] mb-2">
          <span className="text-sm font-semibold">Unparsed Lines</span>
          <div className="w-8 h-8 rounded-lg bg-[#FFFBEB] text-[#D97706] flex items-center justify-center">
            <AlertTriangle className="w-4 h-4" />
          </div>
        </div>
        <div className="text-[34px] font-bold text-[#D97706] tracking-tight leading-none my-1">
          {summary.unparsed_lines.toLocaleString()}
        </div>
        <div className="text-[13px] text-[#64748B] mt-1">Preserved raw text</div>
      </div>

      {/* 4. Success Rate */}
      <div className="bg-white p-5 rounded-2xl border border-[#DCE4EE] shadow-ms-card hover:border-[#BFDBFE] transition group">
        <div className="flex items-center justify-between text-[#64748B] mb-2">
          <span className="text-sm font-semibold">Success Rate</span>
          <div className="w-8 h-8 rounded-lg bg-[#EFF6FF] text-[#2563EB] flex items-center justify-center">
            <Percent className="w-4 h-4" />
          </div>
        </div>
        <div className="text-[34px] font-bold text-[#2563EB] tracking-tight leading-none my-1">
          {summary.parsing_success_rate}%
        </div>
        <div className="text-[13px] text-[#64748B] mt-1">Grammar fidelity</div>
      </div>

      {/* 5. Detected Format */}
      <div className="bg-white p-5 rounded-2xl border border-[#DCE4EE] shadow-ms-card hover:border-[#CCFBF1] transition group">
        <div className="flex items-center justify-between text-[#64748B] mb-2">
          <span className="text-sm font-semibold">Detected Format</span>
          <div className="w-8 h-8 rounded-lg bg-[#F0FDFA] text-[#0D9488] flex items-center justify-center">
            <FileCode2 className="w-4 h-4" />
          </div>
        </div>
        <div
          className="text-lg font-bold text-[#0D9488] truncate leading-tight my-2"
          title={summary.detected_format}
        >
          {summary.detected_format.replace(/_/g, ' ')}
        </div>
        <div className="text-[13px] text-[#64748B] mt-1">Auto-detected schema</div>
      </div>

      {/* 6. Security Findings */}
      <div className="bg-white p-5 rounded-2xl border border-[#DCE4EE] shadow-ms-card hover:border-[#FECACA] transition group">
        <div className="flex items-center justify-between text-[#64748B] mb-2">
          <span className="text-sm font-semibold">Security Findings</span>
          <div className="w-8 h-8 rounded-lg bg-[#FEF2F2] text-[#E11D48] flex items-center justify-center">
            <ShieldAlert className="w-4 h-4" />
          </div>
        </div>
        <div className="text-[34px] font-bold text-[#E11D48] tracking-tight leading-none my-1">
          {summary.security_findings_count}
        </div>
        <div className="text-[13px] text-[#64748B] mt-1">Suspicious patterns flagged</div>
      </div>
    </div>
  );
};
