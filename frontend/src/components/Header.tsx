import React from 'react';
import {
  Menu,
  CheckCircle2,
  AlertTriangle,
  FileSpreadsheet,
  FileJson,
  FileText,
  RotateCcw,
  Loader2,
  RefreshCw,
} from 'lucide-react';
import type { EngineState, HealthStatus, UploadResponse } from '../types';
import { apiService } from '../services/api';

interface HeaderProps {
  engineState: EngineState;
  health: HealthStatus | null;
  activeAnalysis: UploadResponse | null;
  onReset: () => void;
  onOpenSidebar: () => void;
  onOpenReportModal?: () => void;
  onRetryHealth?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  engineState,
  health,
  activeAnalysis,
  onReset,
  onOpenSidebar,
  onOpenReportModal,
  onRetryHealth,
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
          {engineState === 'CHECKING' && (
            <div className="flex items-center text-xs text-[#64748B] bg-[#F8FAFC] px-3 py-1.5 rounded-xl border border-[#DCE4EE]">
              <span className="w-2 h-2 rounded-full bg-slate-400 animate-pulse mr-2" />
              <span className="hidden sm:inline">Checking LogsTracker Engine...</span>
              <span className="sm:hidden">Checking...</span>
            </div>
          )}

          {engineState === 'WAKING_UP' && (
            <div className="flex items-center text-xs font-semibold text-[#92400E] bg-[#FFFBEB] px-3 py-1.5 rounded-xl border border-[#FDE68A] shadow-ms-sm">
              <Loader2 className="w-3.5 h-3.5 mr-1.5 text-[#D97706] animate-spin" />
              <span className="hidden sm:inline">Waking up LogsTracker Engine...</span>
              <span className="sm:hidden">Waking up...</span>
            </div>
          )}

          {engineState === 'ONLINE' && (
            <div
              className="flex items-center text-xs font-semibold text-[#059669] bg-[#F0FDF4] px-3 py-1.5 rounded-xl border border-[#BBF7D0] shadow-ms-sm"
              title={health ? `${health.service} (v${health.version})` : 'LogsTracker Engine'}
            >
              <CheckCircle2 className="w-3.5 h-3.5 mr-1.5 text-[#059669]" />
              <span className="hidden sm:inline">LogsTracker Engine Online</span>
              <span className="sm:hidden">Engine Online</span>
            </div>
          )}

          {engineState === 'UNAVAILABLE' && (
            <div className="flex items-center text-xs font-semibold text-[#E11D48] bg-[#FEF2F2] px-3 py-1.5 rounded-xl border border-[#FECACA] gap-2">
              <div className="flex items-center">
                <AlertTriangle className="w-3.5 h-3.5 mr-1.5 text-[#E11D48]" />
                <span className="hidden sm:inline">Engine temporarily unavailable</span>
                <span className="sm:hidden">Unavailable</span>
              </div>
              {onRetryHealth && (
                <button
                  onClick={onRetryHealth}
                  className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium bg-[#E11D48] text-white hover:bg-[#BE123C] transition active:scale-[0.98]"
                  title="Retry engine connection"
                >
                  <RefreshCw className="w-2.5 h-2.5 mr-1" />
                  Retry
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
