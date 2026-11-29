import React from 'react';
import {
  Menu,
  CheckCircle2,
  AlertTriangle,
  FileSpreadsheet,
  FileJson,
  FileText,
  RotateCcw,
} from 'lucide-react';
import type { HealthStatus, UploadResponse } from '../types';
import { apiService } from '../services/api';

interface HeaderProps {
  health: HealthStatus | null;
  loadingHealth: boolean;
  activeAnalysis: UploadResponse | null;
  onReset: () => void;
  onOpenSidebar: () => void;
  onOpenReportModal?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  health,
  loadingHealth,
  activeAnalysis,
  onReset,
  onOpenSidebar,
  onOpenReportModal,
}) => {
  const handleExport = (format: 'csv' | 'json') => {
    if (!activeAnalysis) return;
    const url = apiService.getExportUrl(activeAnalysis.analysis_id, format);
    window.open(url, '_blank');
  };

  return (
    <header className="bg-white border-b border-[#DCE4EE] sticky top-0 z-30 h-16">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-full flex items-center justify-between">
        {/* Left: Mobile Menu & Breadcrumb Title */}
        <div className="flex items-center space-x-3">
          <button
            onClick={onOpenSidebar}
            className="p-2 rounded-xl text-slate-500 hover:text-slate-700 hover:bg-slate-100 lg:hidden transition"
            aria-label="Open navigation sidebar"
          >
            <Menu className="w-5 h-5" />
          </button>

          <div className="flex items-center space-x-3">
            <div className="hidden sm:flex items-center space-x-2">
              <span className="text-sm font-semibold text-[#172033]">Enterprise SOC Portal</span>
              <span className="text-[#DCE4EE]">/</span>
            </div>

            {activeAnalysis ? (
              <div className="flex items-center space-x-2 bg-[#F8FAFC] border border-[#DCE4EE] px-3 py-1.5 rounded-xl text-xs">
                <FileText className="w-3.5 h-3.5 text-[#2563EB]" />
                <span className="font-semibold text-[#172033] truncate max-w-[200px] sm:max-w-xs">
                  {activeAnalysis.summary.filename}
                </span>
                <span className="hidden md:inline-flex px-1.5 py-0.5 rounded bg-[#EFF6FF] text-[#2563EB] font-mono text-[11px] font-semibold">
                  {(activeAnalysis.summary.file_size_bytes / 1024).toFixed(1)} KB
                </span>
                <span className="hidden lg:inline-flex px-1.5 py-0.5 rounded bg-[#F0FDFA] text-[#0D9488] font-medium text-[11px]">
                  {activeAnalysis.summary.detected_format.replace(/_/g, ' ')}
                </span>
              </div>
            ) : (
              <span className="text-xs font-medium text-[#64748B]">Ready for Ingestion</span>
            )}
          </div>
        </div>

        {/* Right: Actions & Health Indicator */}
        <div className="flex items-center space-x-2 sm:space-x-3">
          {activeAnalysis && (
            <div className="flex items-center space-x-1.5">
              <button
                onClick={() => handleExport('csv')}
                className="hidden sm:inline-flex items-center px-3 py-1.5 rounded-lg text-xs font-semibold bg-white hover:bg-[#F8FAFC] text-[#475569] hover:text-[#172033] border border-[#DCE4EE] transition shadow-ms-sm"
                title="Export current analysis entries to sanitized CSV"
              >
                <FileSpreadsheet className="w-3.5 h-3.5 mr-1.5 text-[#059669]" />
                CSV
              </button>
              <button
                onClick={() => handleExport('json')}
                className="hidden sm:inline-flex items-center px-3 py-1.5 rounded-lg text-xs font-semibold bg-white hover:bg-[#F8FAFC] text-[#475569] hover:text-[#172033] border border-[#DCE4EE] transition shadow-ms-sm"
                title="Export comprehensive analysis to sanitized JSON"
              >
                <FileJson className="w-3.5 h-3.5 mr-1.5 text-[#2563EB]" />
                JSON
              </button>
              {onOpenReportModal && (
                <button
                  onClick={onOpenReportModal}
                  className="inline-flex items-center px-3 py-1.5 rounded-lg text-xs font-bold bg-[#2563EB] hover:bg-[#1D4ED8] text-white shadow-ms-sm transition active:scale-[0.98]"
                  title="Configure and compile SOC Incident Escalation PDF Report"
                >
                  <FileText className="w-3.5 h-3.5 mr-1.5" />
                  <span className="hidden md:inline">Incident PDF Report</span>
                  <span className="md:hidden">PDF Report</span>
                </button>
              )}
              <button
                onClick={onReset}
                className="inline-flex items-center px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#EFF6FF] hover:bg-[#DBEAFE] text-[#2563EB] border border-[#BFDBFE] transition active:scale-[0.98]"
                title="Reset session and upload another log file"
              >
                <RotateCcw className="w-3.5 h-3.5 mr-1.5 text-[#2563EB]" />
                New Upload
              </button>
            </div>
          )}

          {/* Engine Status Badge */}
          {loadingHealth ? (
            <div className="flex items-center text-xs text-[#64748B] bg-[#F8FAFC] px-2.5 py-1.5 rounded-lg border border-[#DCE4EE]">
              <span className="w-2 h-2 rounded-full bg-slate-300 animate-pulse mr-2" />
              <span className="hidden md:inline">Connecting engine...</span>
            </div>
          ) : health ? (
            <div className="flex items-center text-xs font-semibold text-[#059669] bg-[#F0FDF4] px-3 py-1.5 rounded-xl border border-[#BBF7D0] shadow-ms-sm">
              <CheckCircle2 className="w-3.5 h-3.5 mr-1.5 text-[#059669]" />
              <span className="hidden sm:inline">Engine Online (8001)</span>
              <span className="sm:hidden">8001</span>
            </div>
          ) : (
            <div className="flex items-center text-xs font-semibold text-[#E11D48] bg-[#FEF2F2] px-3 py-1.5 rounded-xl border border-[#FECACA]">
              <AlertTriangle className="w-3.5 h-3.5 mr-1.5 text-[#E11D48]" />
              <span>Engine Offline</span>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
