import React, { useEffect, useState, useCallback } from 'react';
import { Sidebar } from './components/Sidebar';
import { Header } from './components/Header';
import { UploadDropzone } from './components/UploadDropzone';
import { EmptyState } from './components/EmptyState';
import { SummaryCards } from './components/SummaryCards';
import { SeverityDistribution } from './components/SeverityDistribution';
import { LogActivityChart } from './components/LogActivityChart';
import { SecurityFindingsList } from './components/SecurityFindingsList';
import { EvidenceModal } from './components/EvidenceModal';
import { LogExplorer } from './components/LogExplorer';
import { ReportConfigModal } from './components/ReportConfigModal';
import { FindingInvestigationDrawer } from './components/FindingInvestigationDrawer';
import { EvaluationDashboard } from './components/EvaluationDashboard';
import { EngineStatusBanner } from './components/EngineStatusBanner';
import { useEngineHealth } from './hooks/useEngineHealth';
import { apiService } from './services/api';
import type {
  ParsedLogEntry,
  SecurityFinding,
  UploadResponse,
} from './types';

export const App: React.FC = () => {
  // Cold-start-aware Smart Engine Wake-up System
  const { engineState, health, retryAttempt, retry: retryHealthCheck } = useEngineHealth();

  // Active analysis session state
  const [activeAnalysis, setActiveAnalysis] = useState<UploadResponse | null>(null);
  const [isUploading, setIsUploading] = useState<boolean>(false);
  const [uploadError, setUploadError] = useState<string | null>(null);

  // Navigation & UI state
  const [activeTab, setActiveTab] = useState<string>('dashboard');
  const [isSidebarOpen, setIsSidebarOpen] = useState<boolean>(false);

  // Log explorer pagination & filter state
  const [entries, setEntries] = useState<ParsedLogEntry[]>([]);
  const [totalEntries, setTotalEntries] = useState<number>(0);
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(50); // Audit Fix 1: configurable 25, 50, 100
  const [totalPages, setTotalPages] = useState<number>(1);
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [isParsedFilter, setIsParsedFilter] = useState<boolean | undefined>(undefined);
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [loadingEntries, setLoadingEntries] = useState<boolean>(false);

  // Evidence modal and line navigation state (Audit Fix 2)
  const [inspectedFinding, setInspectedFinding] = useState<SecurityFinding | null>(null);
  const [highlightedLineNumber, setHighlightedLineNumber] = useState<number | null>(null);

  // SOC Incident Investigation and PDF report state
  const [isReportModalOpen, setIsReportModalOpen] = useState<boolean>(false);
  const [reportInitialRuleId, setReportInitialRuleId] = useState<string | null>(null);
  const [investigatingFinding, setInvestigatingFinding] = useState<SecurityFinding | null>(null);

  // Fetch paginated log entries whenever analysis or filters change
  const fetchEntries = useCallback(async () => {
    if (!activeAnalysis) return;
    setLoadingEntries(true);
    try {
      const res = await apiService.getLogEntries(activeAnalysis.analysis_id, {
        page: currentPage,
        page_size: pageSize,
        severity: severityFilter,
        is_parsed: isParsedFilter,
        search: searchTerm,
      });
      setEntries(res.items);
      setTotalEntries(res.total);
      setTotalPages(res.total_pages);
    } catch (err: any) {
      console.error('Failed to load log entries:', err);
    } finally {
      setLoadingEntries(false);
    }
  }, [activeAnalysis, currentPage, pageSize, severityFilter, isParsedFilter, searchTerm]);

  useEffect(() => {
    fetchEntries();
  }, [fetchEntries]);

  // Handle file upload
  const handleFileUpload = async (file: File) => {
    setIsUploading(true);
    setUploadError(null);
    try {
      const res = await apiService.uploadLog(file);
      setActiveAnalysis(res);
      setCurrentPage(1);
      setSeverityFilter('ALL');
      setIsParsedFilter(undefined);
      setSearchTerm('');
      setHighlightedLineNumber(null);
      setActiveTab('dashboard');
    } catch (err: any) {
      setUploadError(err.message || 'File upload failed');
    } finally {
      setIsUploading(false);
    }
  };

  // Reset session
  const handleReset = () => {
    setActiveAnalysis(null);
    setEntries([]);
    setTotalEntries(0);
    setCurrentPage(1);
    setUploadError(null);
    setSearchTerm('');
    setSeverityFilter('ALL');
    setHighlightedLineNumber(null);
    setActiveTab('dashboard');
  };

  // Audit Fix 1: User changes page size dropdown (25, 50, 100)
  const handlePageSizeChange = (newSize: number) => {
    setPageSize(newSize);
    setCurrentPage(1); // Reset to page 1 on page size change
  };

  // Audit Fix 2: Evidence Line Navigation
  const handleNavigateToLine = (lineNum: number) => {
    // 1. Calculate target page containing this line number in the unfiltered log stream
    const targetPage = Math.floor((lineNum - 1) / pageSize) + 1;

    // 2. Clear conflicting search and severity filters to guarantee the record is in view
    setSeverityFilter('ALL');
    setIsParsedFilter(undefined);
    setSearchTerm('');

    // 3. Set current page to target page
    setCurrentPage(targetPage);

    // 4. Set visual highlight line number
    setHighlightedLineNumber(lineNum);

    // 5. Switch to explorer view and close modal
    setActiveTab('explorer');
    setInspectedFinding(null);
  };

  const handleClearHighlight = () => {
    setHighlightedLineNumber(null);
  };

  const handleOpenReportModal = (ruleId?: string) => {
    setReportInitialRuleId(ruleId || null);
    setIsReportModalOpen(true);
  };

  return (
    <div className="min-h-screen bg-[#F3F6FA] text-[#172033] flex">
      {/* 1. Left Navigation Sidebar */}
      <Sidebar
        activeTab={activeTab}
        onTabChange={(tab) => setActiveTab(tab)}
        activeAnalysis={activeAnalysis}
        engineState={engineState}
        health={health}
        isOpen={isSidebarOpen}
        onClose={() => setIsSidebarOpen(false)}
        onNewUpload={handleReset}
        onRetryHealth={retryHealthCheck}
      />

      {/* 2. Main Content Canvas */}
      <div className="flex-1 flex flex-col min-w-0 lg:pl-72 transition-all duration-200">
        {/* Top Header */}
        <Header
          engineState={engineState}
          health={health}
          activeAnalysis={activeAnalysis}
          onReset={handleReset}
          onOpenSidebar={() => setIsSidebarOpen(true)}
          onOpenReportModal={() => handleOpenReportModal()}
          onRetryHealth={retryHealthCheck}
        />

        {/* Page Content */}
        <main className="flex-1 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 w-full space-y-8">
          {/* Cold Start Engine Status Banner */}
          <EngineStatusBanner
            engineState={engineState}
            retryAttempt={retryAttempt}
            onRetry={retryHealthCheck}
          />
          {/* Tab: Evaluation & Accuracy Benchmarks */}
          {activeTab === 'evaluation' && (
            <div className="space-y-8 animate-in fade-in duration-200">
              <EvaluationDashboard />
            </div>
          )}

          {/* Upload Dropzone (When no file or user clicked New Upload) */}
          {!activeAnalysis && activeTab !== 'evaluation' && (
            <div className="space-y-6">
              <UploadDropzone
                onFileUpload={handleFileUpload}
                isUploading={isUploading}
                error={uploadError}
              />
              {!isUploading && <EmptyState />}
            </div>
          )}

          {/* Active Analysis Dashboard */}
          {activeAnalysis && activeTab !== 'evaluation' && (
            <div className="space-y-8 animate-in fade-in duration-200">
              {/* Tab: Overview (All Cards, Charts, Findings, and Explorer) */}
              {(activeTab === 'dashboard' || activeTab === 'explorer' || activeTab === 'findings' || activeTab === 'distribution' || activeTab === 'activity') && (
                <>
                  {/* KPI Summary Cards */}
                  <section id="section-kpis">
                    <SummaryCards summary={activeAnalysis.summary} />
                  </section>

                  {/* Dual Visualizations: Severity Distribution + Log Activity */}
                  {(activeTab === 'dashboard' || activeTab === 'distribution' || activeTab === 'activity') && (
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                      <SeverityDistribution summary={activeAnalysis.summary} />
                      <LogActivityChart analytics={activeAnalysis.analytics} />
                    </div>
                  )}

                  {/* Security Findings & Heuristic Anomalies */}
                  {(activeTab === 'dashboard' || activeTab === 'findings') && (
                    <section id="section-findings">
                      <SecurityFindingsList
                        findings={activeAnalysis.findings}
                        onInspectEvidence={(f) => setInspectedFinding(f)}
                        onInvestigate={(f) => setInvestigatingFinding(f)}
                        onGenerateReport={(ruleId) => handleOpenReportModal(ruleId)}
                      />
                    </section>
                  )}

                  {/* Log Explorer Table */}
                  {(activeTab === 'dashboard' || activeTab === 'explorer') && (
                    <section id="section-explorer">
                      <LogExplorer
                        analysisId={activeAnalysis.analysis_id}
                        entries={entries}
                        totalEntries={totalEntries}
                        currentPage={currentPage}
                        pageSize={pageSize}
                        totalPages={totalPages}
                        severityFilter={severityFilter}
                        isParsedFilter={isParsedFilter}
                        searchTerm={searchTerm}
                        highlightedLineNumber={highlightedLineNumber}
                        onPageChange={(p) => setCurrentPage(p)}
                        onPageSizeChange={handlePageSizeChange}
                        onSeverityChange={(s) => {
                          setSeverityFilter(s);
                          setCurrentPage(1);
                        }}
                        onIsParsedChange={(p) => {
                          setIsParsedFilter(p);
                          setCurrentPage(1);
                        }}
                        onSearchChange={(s) => {
                          setSearchTerm(s);
                          setCurrentPage(1);
                        }}
                        onClearHighlight={handleClearHighlight}
                        isLoading={loadingEntries}
                      />
                    </section>
                  )}
                </>
              )}
            </div>
          )}
        </main>

        {/* Evidence Trail Inspection Modal (Audit Fix 2) */}
        <EvidenceModal
          finding={inspectedFinding}
          onClose={() => setInspectedFinding(null)}
          onNavigateToLine={handleNavigateToLine}
        />

        {/* SOC Incident Report Configuration & Compilation Modal */}
        <ReportConfigModal
          isOpen={isReportModalOpen}
          onClose={() => setIsReportModalOpen(false)}
          activeAnalysis={activeAnalysis}
          initialRuleId={reportInitialRuleId}
        />

        {/* Finding Investigation Drawer */}
        <FindingInvestigationDrawer
          isOpen={Boolean(investigatingFinding)}
          onClose={() => setInvestigatingFinding(null)}
          finding={investigatingFinding}
          activeAnalysis={activeAnalysis}
          onNavigateToLine={handleNavigateToLine}
          onOpenReportModal={(ruleId) => handleOpenReportModal(ruleId)}
        />

        {/* Footer */}
        <footer className="border-t border-[#DCE4EE] bg-white py-5 mt-auto">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row items-center justify-between text-xs text-[#64748B] gap-2">
            <div>
              <span className="font-bold text-[#172033]">LogsTracker Enterprise</span> • Deterministic Log Analysis & Threat Detection Platform
            </div>
            <div className="text-[11px] text-[#94A3B8]">
              Light Theme Enterprise Edition • Microsoft Blue & Teal Palette • In-Memory Cache Mode
            </div>
          </div>
        </footer>
      </div>
    </div>
  );
};

export default App;
