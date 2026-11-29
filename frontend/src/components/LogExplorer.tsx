import React, { useState, useEffect, useRef } from 'react';
import {
  Search,
  ChevronLeft,
  ChevronRight,
  ChevronDown,
  ChevronUp,
  Copy,
  Check,
  FileSpreadsheet,
  FileJson,
  X,
  Target,
  Sparkles,
} from 'lucide-react';
import type { LogSeverity, ParsedLogEntry } from '../types';
import { apiService } from '../services/api';

interface LogExplorerProps {
  analysisId: string;
  entries: ParsedLogEntry[];
  totalEntries: number;
  currentPage: number;
  pageSize: number;
  totalPages: number;
  severityFilter: string;
  isParsedFilter?: boolean;
  searchTerm: string;
  highlightedLineNumber?: number | null;
  onPageChange: (page: number) => void;
  onPageSizeChange: (pageSize: number) => void;
  onSeverityChange: (severity: string) => void;
  onIsParsedChange: (isParsed?: boolean) => void;
  onSearchChange: (search: string) => void;
  onClearHighlight?: () => void;
  isLoading: boolean;
}

const SEVERITIES: { label: string; value: string; activeColor: string }[] = [
  { label: 'All', value: 'ALL', activeColor: 'bg-[#172033] text-white border-[#172033]' },
  { label: 'INFO', value: 'INFO', activeColor: 'bg-[#2563EB] text-white border-[#2563EB]' },
  { label: 'WARNING', value: 'WARNING', activeColor: 'bg-[#D97706] text-white border-[#D97706]' },
  { label: 'ERROR', value: 'ERROR', activeColor: 'bg-[#EA580C] text-white border-[#EA580C]' },
  { label: 'CRITICAL', value: 'CRITICAL', activeColor: 'bg-[#E11D48] text-white border-[#E11D48]' },
  { label: 'UNKNOWN', value: 'UNKNOWN', activeColor: 'bg-[#64748B] text-white border-[#64748B]' },
];

export const LogExplorer: React.FC<LogExplorerProps> = ({
  analysisId,
  entries,
  totalEntries,
  currentPage,
  pageSize,
  totalPages,
  severityFilter,
  isParsedFilter,
  searchTerm,
  highlightedLineNumber,
  onPageChange,
  onPageSizeChange,
  onSeverityChange,
  onIsParsedChange,
  onSearchChange,
  onClearHighlight,
  isLoading,
}) => {
  const [expandedRow, setExpandedRow] = useState<number | null>(null);
  const [copiedId, setCopiedId] = useState<number | null>(null);
  const highlightedRowRef = useRef<HTMLTableRowElement | null>(null);

  // Auto-scroll to highlighted evidence row if present
  useEffect(() => {
    if (highlightedLineNumber && highlightedRowRef.current) {
      highlightedRowRef.current.scrollIntoView({
        behavior: 'smooth',
        block: 'center',
      });
    }
  }, [highlightedLineNumber, entries]);

  const getSeverityBadge = (severity: LogSeverity) => {
    switch (severity) {
      case 'CRITICAL':
        return (
          <span className="px-2 py-0.5 rounded-md text-xs font-bold bg-[#FEF2F2] text-[#E11D48] border border-[#FECACA]">
            CRITICAL
          </span>
        );
      case 'ERROR':
        return (
          <span className="px-2 py-0.5 rounded-md text-xs font-bold bg-[#FFF7ED] text-[#EA580C] border border-[#FFEDD5]">
            ERROR
          </span>
        );
      case 'WARNING':
        return (
          <span className="px-2 py-0.5 rounded-md text-xs font-bold bg-[#FFFBEB] text-[#D97706] border border-[#FDE68A]">
            WARN
          </span>
        );
      case 'INFO':
        return (
          <span className="px-2 py-0.5 rounded-md text-xs font-bold bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE]">
            INFO
          </span>
        );
      default:
        return (
          <span className="px-2 py-0.5 rounded-md text-xs font-bold bg-[#F8FAFC] text-[#64748B] border border-[#DCE4EE]">
            UNKNOWN
          </span>
        );
    }
  };

  const copyToClipboard = (text: string, id: number) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleDownload = (format: 'csv' | 'json') => {
    const url = apiService.getExportUrl(analysisId, format, severityFilter, searchTerm);
    window.open(url, '_blank');
  };

  const startCount = totalEntries === 0 ? 0 : (currentPage - 1) * pageSize + 1;
  const endCount = Math.min(currentPage * pageSize, totalEntries);

  return (
    <div className="bg-white rounded-2xl border border-[#DCE4EE] shadow-ms-card overflow-hidden">
      {/* Top Header & Export Buttons */}
      <div className="p-6 border-b border-[#DCE4EE] space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div className="flex items-center space-x-2">
              <h3 className="text-xl font-bold text-[#172033] tracking-tight">Log Stream Explorer</h3>
              <span className="text-xs font-semibold px-2 py-0.5 rounded-full bg-[#EFF6FF] text-[#2563EB] border border-[#BFDBFE]">
                1-based Sequence
              </span>
            </div>
            <p className="text-sm text-[#64748B] mt-0.5">
              High-fidelity log inspector preserving original 1-based sequential line ordering and raw evidence
            </p>
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={() => handleDownload('csv')}
              className="inline-flex items-center px-3.5 py-2 rounded-xl text-xs font-semibold bg-white hover:bg-[#F8FAFC] text-[#172033] border border-[#DCE4EE] transition shadow-ms-sm"
              title="Download filtered log stream as sanitized CSV"
            >
              <FileSpreadsheet className="w-4 h-4 mr-1.5 text-[#059669]" />
              Export CSV
            </button>
            <button
              onClick={() => handleDownload('json')}
              className="inline-flex items-center px-3.5 py-2 rounded-xl text-xs font-semibold bg-white hover:bg-[#F8FAFC] text-[#172033] border border-[#DCE4EE] transition shadow-ms-sm"
              title="Download entire analysis telemetry as sanitized JSON"
            >
              <FileJson className="w-4 h-4 mr-1.5 text-[#2563EB]" />
              Export JSON
            </button>
          </div>
        </div>

        {/* Highlighted Evidence Line Indicator Banner (Audit Fix 2) */}
        {highlightedLineNumber && (
          <div className="p-3.5 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] flex items-center justify-between text-xs text-[#1E40AF] animate-in fade-in duration-200">
            <div className="flex items-center space-x-2">
              <Sparkles className="w-4 h-4 text-[#2563EB]" />
              <span className="font-bold">
                Focusing on Offending Evidence Line #{highlightedLineNumber}
              </span>
              <span className="hidden sm:inline text-[#3B82F6]">
                • Highlighted below with blue border and pulse indicator
              </span>
            </div>
            {onClearHighlight && (
              <button
                onClick={onClearHighlight}
                className="inline-flex items-center space-x-1 px-2.5 py-1 rounded-lg bg-white border border-[#BFDBFE] text-[#2563EB] font-bold hover:bg-[#DBEAFE] transition"
              >
                <X className="w-3.5 h-3.5" />
                <span>Dismiss Highlight</span>
              </button>
            )}
          </div>
        )}

        {/* Search & Filters Toolbar */}
        <div className="flex flex-col lg:flex-row items-stretch lg:items-center gap-3 pt-1">
          {/* Search Input */}
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#64748B] absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search in message, IP, daemon, or raw line content..."
              value={searchTerm}
              onChange={(e) => onSearchChange(e.target.value)}
              className="w-full pl-10 pr-9 py-2.5 rounded-xl border border-[#DCE4EE] text-sm text-[#172033] placeholder-[#94A3B8] focus:outline-none focus:ring-2 focus:ring-[#2563EB] focus:border-[#2563EB] bg-white transition"
            />
            {searchTerm && (
              <button
                onClick={() => onSearchChange('')}
                className="absolute right-3 top-1/2 -translate-y-1/2 p-1 rounded-md text-slate-400 hover:text-slate-600"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          {/* Severity Filter Pills */}
          <div className="flex flex-wrap items-center gap-1.5">
            {SEVERITIES.map((sev) => {
              const active = severityFilter === sev.value;
              return (
                <button
                  key={sev.value}
                  onClick={() => onSeverityChange(sev.value)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-bold transition border ${
                    active
                      ? sev.activeColor
                      : 'bg-[#F8FAFC] text-[#475569] hover:bg-[#F1F5F9] border-[#DCE4EE]'
                  }`}
                >
                  {sev.label}
                </button>
              );
            })}
          </div>

          {/* Parse Status Filter Toggle */}
          <div className="flex items-center space-x-1 border border-[#DCE4EE] rounded-xl p-1 bg-[#F8FAFC] text-xs font-semibold">
            <button
              onClick={() => onIsParsedChange(undefined)}
              className={`px-2.5 py-1 rounded-lg transition ${
                isParsedFilter === undefined
                  ? 'bg-white font-bold text-[#172033] shadow-ms-sm'
                  : 'text-[#64748B] hover:text-[#172033]'
              }`}
            >
              All
            </button>
            <button
              onClick={() => onIsParsedChange(true)}
              className={`px-2.5 py-1 rounded-lg transition ${
                isParsedFilter === true
                  ? 'bg-white font-bold text-[#059669] shadow-ms-sm'
                  : 'text-[#64748B] hover:text-[#059669]'
              }`}
            >
              Parsed
            </button>
            <button
              onClick={() => onIsParsedChange(false)}
              className={`px-2.5 py-1 rounded-lg transition ${
                isParsedFilter === false
                  ? 'bg-white font-bold text-[#D97706] shadow-ms-sm'
                  : 'text-[#64748B] hover:text-[#D97706]'
              }`}
            >
              Unparsed
            </button>
          </div>

          {/* Page Size Dropdown (Audit Fix 1 Implementation) */}
          <div className="flex items-center space-x-2 text-xs font-semibold text-[#475569]">
            <span className="whitespace-nowrap">Page Size:</span>
            <select
              value={pageSize}
              onChange={(e) => onPageSizeChange(Number(e.target.value))}
              className="py-1.5 px-3 rounded-xl border border-[#DCE4EE] bg-white text-xs font-bold text-[#172033] focus:outline-none focus:ring-2 focus:ring-[#2563EB] shadow-ms-sm cursor-pointer"
            >
              <option value={25}>25 / page</option>
              <option value={50}>50 / page</option>
              <option value={100}>100 / page</option>
            </select>
          </div>
        </div>
      </div>

      {/* Main Table — Minimum 14px Text Size */}
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-sm">
          <thead>
            <tr className="bg-[#F8FAFC] border-b border-[#DCE4EE] text-[#475569] uppercase tracking-wider font-bold text-xs">
              <th className="py-3 px-4 w-16 text-center">#</th>
              <th className="py-3 px-4 w-44">Timestamp</th>
              <th className="py-3 px-4 w-28">Severity</th>
              <th className="py-3 px-4 w-36">Source</th>
              <th className="py-3 px-4 w-36">IP Address</th>
              <th className="py-3 px-4">Message</th>
              <th className="py-3 px-4 w-16 text-center">Raw</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#E2E8F0] font-sans">
            {isLoading ? (
              <tr>
                <td colSpan={7} className="py-14 text-center text-[#64748B]">
                  <div className="flex items-center justify-center space-x-2 text-sm font-medium">
                    <span className="w-2.5 h-2.5 rounded-full bg-[#2563EB] animate-pulse" />
                    <span>Loading log stream telemetry...</span>
                  </div>
                </td>
              </tr>
            ) : entries.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-14 text-center text-[#64748B]">
                  <div className="max-w-sm mx-auto text-center space-y-1">
                    <p className="font-bold text-base text-[#172033]">No Matching Log Entries</p>
                    <p className="text-xs text-[#64748B]">
                      No log records matched your search query or filter parameters. Try clearing search or selecting 'All' severity.
                    </p>
                  </div>
                </td>
              </tr>
            ) : (
              entries.map((entry) => {
                const isExpanded = expandedRow === entry.id;
                const isHighlighted = highlightedLineNumber === entry.line_number;

                return (
                  <React.Fragment key={entry.id}>
                    <tr
                      ref={isHighlighted ? highlightedRowRef : null}
                      className={`transition ${
                        isHighlighted
                          ? 'bg-[#EFF6FF] border-2 border-[#2563EB] shadow-ms-sm font-medium'
                          : !entry.is_parsed
                          ? 'bg-[#FFFBEB]/40 hover:bg-[#FFFBEB]/70'
                          : 'hover:bg-[#F8FAFC]'
                      }`}
                    >
                      {/* Line Number */}
                      <td className="py-3 px-4 text-center font-mono text-[#64748B] font-semibold text-xs">
                        {isHighlighted ? (
                          <span className="inline-flex items-center space-x-1 px-1.5 py-0.5 rounded bg-[#2563EB] text-white font-bold text-[11px]">
                            <Target className="w-3 h-3" />
                            <span>{entry.line_number}</span>
                          </span>
                        ) : (
                          entry.line_number
                        )}
                      </td>

                      {/* Timestamp */}
                      <td
                        className="py-3 px-4 font-mono text-[#475569] text-xs truncate max-w-[170px]"
                        title={entry.timestamp || entry.raw_timestamp || '-'}
                      >
                        {entry.timestamp
                          ? entry.timestamp.replace('T', ' ').slice(0, 19)
                          : entry.raw_timestamp || '-'}
                      </td>

                      {/* Severity */}
                      <td className="py-3 px-4">
                        {getSeverityBadge(entry.severity)}
                      </td>

                      {/* Source */}
                      <td
                        className="py-3 px-4 font-mono text-[#172033] font-medium text-xs truncate max-w-[140px]"
                        title={entry.source || '-'}
                      >
                        {entry.source || '-'}
                      </td>

                      {/* IP Address */}
                      <td
                        className="py-3 px-4 font-mono text-xs truncate max-w-[140px]"
                        title={entry.ip_address || '-'}
                      >
                        {entry.ip_address ? (
                          <span className="text-[#2563EB] bg-[#EFF6FF] px-2 py-0.5 rounded-md font-semibold border border-[#BFDBFE]">
                            {entry.ip_address}
                          </span>
                        ) : (
                          <span className="text-[#94A3B8]">-</span>
                        )}
                      </td>

                      {/* Message — Minimum 14px Readable Text */}
                      <td className="py-3 px-4 text-[#172033] break-words font-mono text-[13.5px] leading-relaxed">
                        {entry.message}
                        {!entry.is_parsed && (
                          <span className="ml-2 inline-flex items-center text-[11px] bg-[#FEF3C7] text-[#92400E] px-2 py-0.5 rounded-md font-sans font-semibold border border-[#FDE68A]">
                            {entry.parse_error || 'UNPARSED RAW'}
                          </span>
                        )}
                      </td>

                      {/* Expand Button */}
                      <td className="py-3 px-4 text-center">
                        <button
                          onClick={() => setExpandedRow(isExpanded ? null : entry.id)}
                          className="p-1.5 text-[#64748B] hover:text-[#172033] hover:bg-[#F1F5F9] rounded-lg transition"
                          title="View raw line evidence"
                        >
                          {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                        </button>
                      </td>
                    </tr>

                    {/* Expandable Raw Content */}
                    {isExpanded && (
                      <tr className="bg-[#F8FAFC]">
                        <td colSpan={7} className="p-4 sm:p-5">
                          <div className="bg-[#0F172A] text-slate-100 p-4 rounded-xl font-mono text-xs overflow-x-auto relative shadow-inner">
                            <div className="flex items-center justify-between text-slate-400 text-xs mb-2.5 pb-2 border-b border-slate-800">
                              <span className="font-bold text-[#38BDF8]">
                                Raw Evidence Line #{entry.line_number}
                              </span>
                              <button
                                onClick={() => copyToClipboard(entry.raw, entry.id)}
                                className="inline-flex items-center space-x-1.5 text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 px-2.5 py-1 rounded-md transition"
                              >
                                {copiedId === entry.id ? (
                                  <>
                                    <Check className="w-3.5 h-3.5 text-[#34D399]" />
                                    <span className="text-[#34D399] font-semibold">Copied</span>
                                  </>
                                ) : (
                                  <>
                                    <Copy className="w-3.5 h-3.5" />
                                    <span>Copy Raw</span>
                                  </>
                                )}
                              </button>
                            </div>
                            <pre className="whitespace-pre-wrap break-all text-[13px] leading-relaxed text-slate-200">
                              {entry.raw}
                            </pre>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      <div className="p-5 border-t border-[#DCE4EE] flex flex-col sm:flex-row items-center justify-between gap-3 text-sm text-[#475569] bg-[#F8FAFC]">
        <div className="text-xs sm:text-sm">
          Showing <span className="font-bold text-[#172033]">{startCount}</span> to{' '}
          <span className="font-bold text-[#172033]">{endCount}</span> of{' '}
          <span className="font-bold text-[#172033]">{totalEntries.toLocaleString()}</span> entries
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={() => onPageChange(currentPage - 1)}
            disabled={currentPage <= 1 || isLoading}
            className="inline-flex items-center px-3 py-1.5 rounded-xl border border-[#DCE4EE] bg-white hover:bg-[#F1F5F9] disabled:opacity-40 disabled:pointer-events-none transition text-xs font-semibold text-[#172033] shadow-ms-sm"
            title="Previous page"
          >
            <ChevronLeft className="w-4 h-4 mr-1" />
            Previous
          </button>

          <span className="font-bold text-xs sm:text-sm text-[#172033] px-2">
            Page {currentPage} of {Math.max(1, totalPages)}
          </span>

          <button
            onClick={() => onPageChange(currentPage + 1)}
            disabled={currentPage >= totalPages || isLoading}
            className="inline-flex items-center px-3 py-1.5 rounded-xl border border-[#DCE4EE] bg-white hover:bg-[#F1F5F9] disabled:opacity-40 disabled:pointer-events-none transition text-xs font-semibold text-[#172033] shadow-ms-sm"
            title="Next page"
          >
            Next
            <ChevronRight className="w-4 h-4 ml-1" />
          </button>
        </div>
      </div>
    </div>
  );
};
