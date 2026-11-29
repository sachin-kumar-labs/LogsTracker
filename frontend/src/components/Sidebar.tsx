import React from 'react';
import {
  LayoutDashboard,
  FileText,
  ShieldAlert,
  BarChart3,
  Activity,
  ShieldCheck,
  AlertTriangle,
  UploadCloud,
  X,
  Database,
  Lock,
  Target,
} from 'lucide-react';
import type { EngineState, HealthStatus, UploadResponse } from '../types';

interface SidebarProps {
  activeTab: string;
  onTabChange: (tab: string) => void;
  activeAnalysis: UploadResponse | null;
  engineState: EngineState;
  health: HealthStatus | null;
  isOpen: boolean;
  onClose: () => void;
  onNewUpload: () => void;
  onRetryHealth?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onTabChange,
  activeAnalysis,
  engineState,
  health,
  isOpen,
  onClose,
  onNewUpload,
  onRetryHealth,
}) => {
  const navItems = [
    {
      id: 'dashboard',
      label: 'Overview',
      icon: LayoutDashboard,
      badge: activeAnalysis ? `${activeAnalysis.summary.total_lines.toLocaleString()} lines` : undefined,
    },
    {
      id: 'explorer',
      label: 'Log Explorer',
      icon: FileText,
      badge: activeAnalysis ? `${activeAnalysis.summary.parsed_lines.toLocaleString()} parsed` : undefined,
    },
    {
      id: 'findings',
      label: 'Security Findings',
      icon: ShieldAlert,
      badge: activeAnalysis && activeAnalysis.findings.length > 0 ? `${activeAnalysis.findings.length}` : undefined,
      badgeColor: 'bg-rose-50 text-rose-700 border-rose-200',
    },
    {
      id: 'distribution',
      label: 'Severity Breakdown',
      icon: BarChart3,
    },
    {
      id: 'activity',
      label: 'Source & Timeline',
      icon: Activity,
    },
    {
      id: 'evaluation',
      label: 'Evaluation & Accuracy',
      icon: Target,
      badge: 'Benchmarks',
      badgeColor: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    },
  ];

  return (
    <>
      {/* Mobile Backdrop */}
      {isOpen && (
        <div
          onClick={onClose}
          className="fixed inset-0 z-40 bg-slate-900/30 backdrop-blur-sm lg:hidden transition-opacity"
        />
      )}

      {/* Sidebar Container */}
      <aside
        className={`fixed top-0 bottom-0 left-0 z-50 w-72 bg-white border-r border-[#DCE4EE] flex flex-col transition-transform duration-200 ease-in-out lg:translate-x-0 ${
          isOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        {/* Brand Header */}
        <div className="h-16 px-6 border-b border-[#DCE4EE] flex items-center justify-between bg-white">
          <div className="flex items-center space-x-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-[#2563EB] to-[#1D4ED8] flex items-center justify-center text-white shadow-sm">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center space-x-1.5">
                <span className="font-bold text-lg text-[#172033] tracking-tight">LogsTracker</span>
                <span className="text-[11px] font-semibold px-2 py-0.5 rounded-full bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE]">
                  v1.0
                </span>
              </div>
              <p className="text-[12px] text-[#64748B]">SOC Telemetry & Detection</p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 hover:bg-slate-100 lg:hidden"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Quick Ingest Button */}
        <div className="p-4 border-b border-[#DCE4EE] bg-[#F8FAFC]">
          <button
            onClick={() => {
              onNewUpload();
              if (isOpen) onClose();
            }}
            className="w-full inline-flex items-center justify-center space-x-2 py-2.5 px-4 rounded-xl text-sm font-semibold bg-[#2563EB] hover:bg-[#1D4ED8] text-white shadow-sm transition active:scale-[0.99]"
          >
            <UploadCloud className="w-4 h-4" />
            <span>Upload New Log</span>
          </button>
        </div>

        {/* Navigation Items */}
        <div className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          <div className="px-3 pb-2 text-[11px] font-bold text-[#64748B] uppercase tracking-wider">
            Analytics & Telemetry
          </div>

          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;

            return (
              <button
                key={item.id}
                onClick={() => {
                  onTabChange(item.id);
                  if (isOpen) onClose();
                }}
                className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-[14px] font-medium transition group ${
                  isActive
                    ? 'bg-[#EFF6FF] text-[#2563EB] font-semibold border-l-4 border-[#2563EB]'
                    : 'text-[#475569] hover:bg-[#F8FAFC] hover:text-[#172033]'
                }`}
              >
                <div className="flex items-center space-x-3">
                  <Icon
                    className={`w-4 h-4 transition ${
                      isActive ? 'text-[#2563EB]' : 'text-[#64748B] group-hover:text-[#172033]'
                    }`}
                  />
                  <span>{item.label}</span>
                </div>

                {item.badge && (
                  <span
                    className={`text-[11px] font-semibold px-2 py-0.5 rounded-full border ${
                      item.badgeColor || (isActive ? 'bg-white text-[#2563EB] border-[#BFDBFE]' : 'bg-[#F1F5F9] text-[#64748B] border-[#E2E8F0]')
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        {/* Active Session Info Card */}
        {activeAnalysis && (
          <div className="p-3 mx-3 mb-3 bg-[#F0FDFA] rounded-xl border border-[#CCFBF1] text-xs">
            <div className="flex items-center space-x-1.5 text-[#0D9488] font-semibold mb-1">
              <span className="w-2 h-2 rounded-full bg-[#0D9488]" />
              <span className="truncate">Active Ingestion</span>
            </div>
            <div className="text-[#172033] font-medium truncate" title={activeAnalysis.summary.filename}>
              {activeAnalysis.summary.filename}
            </div>
            <div className="text-[11px] text-[#475569] mt-0.5">
              Format: {activeAnalysis.summary.detected_format.replace(/_/g, ' ')}
            </div>
          </div>
        )}

        {/* Sidebar Footer — Status and Engine Health */}
        <div className="p-4 border-t border-[#DCE4EE] bg-[#F8FAFC] space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="text-[#64748B] font-medium">Backend Engine</span>
            {engineState === 'CHECKING' && (
              <span className="inline-flex items-center text-[#64748B]">
                <span className="w-2 h-2 rounded-full bg-slate-400 animate-pulse mr-1.5" />
                Checking...
              </span>
            )}
            {engineState === 'WAKING_UP' && (
              <span className="inline-flex items-center font-medium text-[#D97706]">
                <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse mr-1.5" />
                Waking up...
              </span>
            )}
            {engineState === 'ONLINE' && (
              <span
                className="inline-flex items-center font-medium text-[#059669]"
                title={health ? `${health.service} (v${health.version})` : 'Engine Online'}
              >
                <span className="w-2 h-2 rounded-full bg-[#059669] mr-1.5" />
                Engine Online
              </span>
            )}
            {engineState === 'UNAVAILABLE' && (
              <span className="inline-flex items-center font-medium text-[#E11D48] gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5 text-[#E11D48]" />
                <span>Unavailable</span>
                {onRetryHealth && (
                  <button
                    onClick={onRetryHealth}
                    className="text-[10px] underline hover:text-[#BE123C]"
                    title="Retry connection"
                  >
                    Retry
                  </button>
                )}
              </span>
            )}
          </div>

          <div className="flex items-center justify-between text-[11px] text-[#64748B] pt-2 border-t border-[#E2E8F0]">
            <span className="inline-flex items-center">
              <Database className="w-3 h-3 mr-1 text-[#64748B]" />
              In-Memory LRU
            </span>
            <span className="inline-flex items-center text-[#0D9488]">
              <Lock className="w-3 h-3 mr-1" />
              Redacted
            </span>
          </div>
        </div>
      </aside>
    </>
  );
};
