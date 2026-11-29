import React, { useState, useEffect } from 'react';
import {
  RefreshCw,
  AlertCircle,
  HelpCircle,
  CheckCircle2,
  FileCheck,
  Target,
  BarChart,
  Layers,
  Loader2,
} from 'lucide-react';
import { apiService } from '../services/api';
import type { GroundTruthEvaluationResponse } from '../types';

export const EvaluationDashboard: React.FC = () => {
  const [data, setData] = useState<GroundTruthEvaluationResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const fetchMetrics = async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await apiService.getGroundTruthEvaluation();
      setData(res);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to load ground-truth evaluation benchmark data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchMetrics();
  }, []);

  const formatPercent = (val: number | null | undefined): string => {
    if (val === null || val === undefined) return 'N/A';
    return `${(val * 100).toFixed(1)}%`;
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-white p-6 rounded-2xl border border-[#DCE4EE] shadow-ms-card flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <div className="w-9 h-9 rounded-xl bg-[#EFF6FF] text-[#2563EB] flex items-center justify-center border border-[#BFDBFE]">
              <Target className="w-5 h-5 text-[#2563EB]" />
            </div>
            <div>
              <h2 className="text-xl font-bold text-[#172033] tracking-tight">
                Detection Rule Performance & Ground-Truth Evaluation
              </h2>
              <p className="text-xs text-[#64748B] mt-0.5">
                Empirical Precision, Recall, Accuracy, F1-Score & Confusion Matrix evaluated strictly against verified test fixtures
              </p>
            </div>
          </div>
        </div>

        <button
          onClick={fetchMetrics}
          disabled={loading}
          className="inline-flex items-center self-start sm:self-auto px-4 py-2 rounded-xl text-xs font-bold bg-[#EFF6FF] hover:bg-[#DBEAFE] text-[#2563EB] border border-[#BFDBFE] transition active:scale-[0.98] disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 mr-1.5 ${loading ? 'animate-spin' : ''}`} />
          Re-evaluate Benchmarks
        </button>
      </div>

      {loading && !data && (
        <div className="bg-white p-12 rounded-2xl border border-[#DCE4EE] text-center">
          <Loader2 className="w-8 h-8 mx-auto text-[#2563EB] animate-spin mb-3" />
          <p className="text-sm font-semibold text-[#172033]">
            Executing Detection Engine Against Ground-Truth Benchmark Fixtures...
          </p>
          <p className="text-xs text-[#64748B] mt-1">
            Parsing 5 sample log datasets and comparing line-level annotations
          </p>
        </div>
      )}

      {errorMsg && (
        <div className="p-4 rounded-2xl bg-rose-50 border border-rose-200 text-sm text-rose-700 flex items-center space-x-2">
          <AlertCircle className="w-5 h-5 flex-shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {data && (
        <>
          {/* Methodology Card */}
          <div className="p-5 rounded-2xl bg-[#F0FDFA] border border-[#CCFBF1] shadow-ms-sm">
            <div className="flex items-start space-x-3">
              <HelpCircle className="w-5 h-5 text-[#0D9488] flex-shrink-0 mt-0.5" />
              <div className="space-y-1.5 text-xs text-[#0F766E]">
                <span className="font-bold uppercase tracking-wider text-[#0D9488]">
                  Ground-Truth vs Live Operational Verification
                </span>
                <p className="leading-relaxed">
                  <strong>True Negatives (TN)</strong> and <strong>False Negatives (FN)</strong> are strictly benchmark metrics computed across test suites with full ground-truth line annotations (such as benign RFC 3164 syslogs and positive attack fixtures). In a live operational session, an analyst labels individual flagged findings as <strong>True Positive (TP)</strong> or <strong>False Positive (FP)</strong>. All mathematical computations safely handle zero-denominators without division-by-zero errors.
                </p>
              </div>
            </div>
          </div>

          {/* KPI Summary Cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {/* Precision */}
            <div className="bg-white p-5 rounded-2xl border border-[#DCE4EE] shadow-ms-card">
              <div className="flex items-center justify-between text-xs font-bold text-[#64748B] uppercase mb-1">
                <span>Precision</span>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#EFF6FF] text-[#2563EB]">
                  TP / (TP + FP)
                </span>
              </div>
              <div className="text-2xl font-bold text-[#172033] mt-1">
                {formatPercent(data.summary_metrics.precision)}
              </div>
              <p className="text-[11px] text-[#64748B] mt-1">
                Ratio of correctly flagged threats among all heuristic detections
              </p>
            </div>

            {/* Recall */}
            <div className="bg-white p-5 rounded-2xl border border-[#DCE4EE] shadow-ms-card">
              <div className="flex items-center justify-between text-xs font-bold text-[#64748B] uppercase mb-1">
                <span>Recall (Sensitivity)</span>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#F0FDFA] text-[#0D9488]">
                  TP / (TP + FN)
                </span>
              </div>
              <div className="text-2xl font-bold text-[#172033] mt-1">
                {formatPercent(data.summary_metrics.recall)}
              </div>
              <p className="text-[11px] text-[#64748B] mt-1">
                Ratio of malicious events successfully detected from all malicious traffic
              </p>
            </div>

            {/* F1-Score */}
            <div className="bg-white p-5 rounded-2xl border border-[#DCE4EE] shadow-ms-card">
              <div className="flex items-center justify-between text-xs font-bold text-[#64748B] uppercase mb-1">
                <span>F1-Score</span>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#FEF3C7] text-[#D97706]">
                  2·(P·R)/(P+R)
                </span>
              </div>
              <div className="text-2xl font-bold text-[#172033] mt-1">
                {formatPercent(data.summary_metrics.f1_score)}
              </div>
              <p className="text-[11px] text-[#64748B] mt-1">
                Harmonic balance between precision and recall coverage
              </p>
            </div>

            {/* Overall Accuracy */}
            <div className="bg-white p-5 rounded-2xl border border-[#DCE4EE] shadow-ms-card">
              <div className="flex items-center justify-between text-xs font-bold text-[#64748B] uppercase mb-1">
                <span>Overall Accuracy</span>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#F8FAFC] text-[#475569]">
                  (TP+TN)/Total
                </span>
              </div>
              <div className="text-2xl font-bold text-[#172033] mt-1">
                {formatPercent(data.summary_metrics.accuracy)}
              </div>
              <p className="text-[11px] text-[#64748B] mt-1">
                Overall correct classification rate across {data.summary_metrics.total_samples} benchmark lines
              </p>
            </div>
          </div>

          {/* Confusion Matrix & Totals Breakdown */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Visual Confusion Matrix */}
            <div className="bg-white p-6 rounded-2xl border border-[#DCE4EE] shadow-ms-card">
              <div className="flex items-center justify-between mb-4 pb-2 border-b border-[#E2E8F0]">
                <div className="flex items-center space-x-2">
                  <BarChart className="w-4 h-4 text-[#2563EB]" />
                  <h3 className="text-sm font-bold text-[#172033] uppercase tracking-wider">
                    Empirical 2×2 Confusion Matrix
                  </h3>
                </div>
                <span className="text-xs font-mono font-semibold text-[#64748B]">
                  N = {data.summary_metrics.total_samples} Events
                </span>
              </div>

              <div className="space-y-3">
                <div className="grid grid-cols-2 gap-3 text-center">
                  {/* Top-Left: TP */}
                  <div className="p-4 rounded-xl bg-[#ECFDF5] border-2 border-[#A7F3D0]">
                    <span className="text-[11px] font-bold text-[#059669] uppercase tracking-wider block">
                      True Positives (TP)
                    </span>
                    <span className="text-3xl font-extrabold text-[#065F46] mt-1 block">
                      {data.summary_metrics.true_positives}
                    </span>
                    <span className="text-[11px] text-[#047857] mt-1 block">
                      Malicious lines correctly flagged
                    </span>
                  </div>

                  {/* Top-Right: FP */}
                  <div className="p-4 rounded-xl bg-[#FEF2F2] border-2 border-[#FECACA]">
                    <span className="text-[11px] font-bold text-[#DC2626] uppercase tracking-wider block">
                      False Positives (FP)
                    </span>
                    <span className="text-3xl font-extrabold text-[#991B1B] mt-1 block">
                      {data.summary_metrics.false_positives}
                    </span>
                    <span className="text-[11px] text-[#B91C1C] mt-1 block">
                      Benign lines incorrectly flagged
                    </span>
                  </div>

                  {/* Bottom-Left: FN */}
                  <div className="p-4 rounded-xl bg-[#FFFBEB] border-2 border-[#FDE68A]">
                    <span className="text-[11px] font-bold text-[#D97706] uppercase tracking-wider block">
                      False Negatives (FN)
                    </span>
                    <span className="text-3xl font-extrabold text-[#92400E] mt-1 block">
                      {data.summary_metrics.false_negatives}
                    </span>
                    <span className="text-[11px] text-[#B45309] mt-1 block">
                      Malicious lines missed by rules
                    </span>
                  </div>

                  {/* Bottom-Right: TN */}
                  <div className="p-4 rounded-xl bg-[#F0FDF4] border-2 border-[#BBF7D0]">
                    <span className="text-[11px] font-bold text-[#16A34A] uppercase tracking-wider block">
                      True Negatives (TN)
                    </span>
                    <span className="text-3xl font-extrabold text-[#166534] mt-1 block">
                      {data.summary_metrics.true_negatives}
                    </span>
                    <span className="text-[11px] text-[#15803D] mt-1 block">
                      Benign lines correctly ignored
                    </span>
                  </div>
                </div>
              </div>
            </div>

            {/* Benchmark Test Suite Coverage Breakdown */}
            <div className="bg-white p-6 rounded-2xl border border-[#DCE4EE] shadow-ms-card flex flex-col justify-between">
              <div>
                <div className="flex items-center space-x-2 mb-4 pb-2 border-b border-[#E2E8F0]">
                  <FileCheck className="w-4 h-4 text-[#0D9488]" />
                  <h3 className="text-sm font-bold text-[#172033] uppercase tracking-wider">
                    Benchmark Suite Composition
                  </h3>
                </div>

                <div className="space-y-3 text-xs">
                  <div className="flex items-center justify-between p-2.5 rounded-xl bg-[#F8FAFC] border border-[#E2E8F0]">
                    <span className="font-semibold text-[#172033]">Evaluated Test Fixtures:</span>
                    <span className="font-mono font-bold text-[#2563EB]">5 Real Fixtures</span>
                  </div>
                  <div className="flex items-center justify-between p-2.5 rounded-xl bg-[#F8FAFC] border border-[#E2E8F0]">
                    <span className="font-semibold text-[#172033]">Labeled Ground-Truth Malicious Events:</span>
                    <span className="font-mono font-bold text-[#DC2626]">
                      {data.summary_metrics.labeled_malicious_events} lines
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-2.5 rounded-xl bg-[#F8FAFC] border border-[#E2E8F0]">
                    <span className="font-semibold text-[#172033]">Labeled Ground-Truth Benign Events:</span>
                    <span className="font-mono font-bold text-[#059669]">
                      {data.summary_metrics.labeled_benign_events} lines
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-2.5 rounded-xl bg-[#F8FAFC] border border-[#E2E8F0]">
                    <span className="font-semibold text-[#172033]">Detection Engine State:</span>
                    <span className="font-semibold text-[#059669] flex items-center">
                      <CheckCircle2 className="w-3.5 h-3.5 mr-1" />
                      100% Deterministic Regex + Sliding Window
                    </span>
                  </div>
                </div>
              </div>

              <div className="mt-4 p-3 rounded-xl bg-[#F8FAFC] border border-[#E2E8F0] text-[11px] text-[#64748B] leading-relaxed">
                {data.summary_metrics.evaluation_notes}
              </div>
            </div>
          </div>

          {/* Rule Breakdown Table */}
          <div className="bg-white rounded-2xl border border-[#DCE4EE] shadow-ms-card overflow-hidden">
            <div className="p-5 border-b border-[#E2E8F0] flex items-center justify-between">
              <div className="flex items-center space-x-2">
                <Layers className="w-4 h-4 text-[#2563EB]" />
                <h3 className="text-sm font-bold text-[#172033] uppercase tracking-wider">
                  Rule-by-Rule Empirical Performance Breakdown
                </h3>
              </div>
              <span className="text-xs text-[#64748B]">
                {Object.keys(data.rule_breakdown).length} Heuristic Rules Verified
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#F8FAFC] text-[#475569] font-bold border-b border-[#E2E8F0]">
                  <tr>
                    <th className="py-3 px-4">Rule Identifier</th>
                    <th className="py-3 px-4">Samples</th>
                    <th className="py-3 px-4">TP</th>
                    <th className="py-3 px-4">FP</th>
                    <th className="py-3 px-4">TN</th>
                    <th className="py-3 px-4">FN</th>
                    <th className="py-3 px-4">Precision</th>
                    <th className="py-3 px-4">Recall</th>
                    <th className="py-3 px-4">F1-Score</th>
                    <th className="py-3 px-4">Accuracy</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {Object.entries(data.rule_breakdown).map(([ruleId, ruleMetrics]) => (
                    <tr key={ruleId} className="hover:bg-[#F8FAFC] transition">
                      <td className="py-3 px-4 font-mono font-bold text-[#172033]">
                        {ruleId}
                      </td>
                      <td className="py-3 px-4 text-[#64748B] font-mono">
                        {ruleMetrics.total_samples}
                      </td>
                      <td className="py-3 px-4 text-emerald-700 font-mono font-bold">
                        {ruleMetrics.true_positives}
                      </td>
                      <td className="py-3 px-4 text-rose-700 font-mono font-bold">
                        {ruleMetrics.false_positives}
                      </td>
                      <td className="py-3 px-4 text-slate-600 font-mono">
                        {ruleMetrics.true_negatives}
                      </td>
                      <td className="py-3 px-4 text-amber-700 font-mono font-bold">
                        {ruleMetrics.false_negatives}
                      </td>
                      <td className="py-3 px-4 font-mono font-bold text-[#2563EB]">
                        {formatPercent(ruleMetrics.precision)}
                      </td>
                      <td className="py-3 px-4 font-mono font-bold text-[#0D9488]">
                        {formatPercent(ruleMetrics.recall)}
                      </td>
                      <td className="py-3 px-4 font-mono font-bold text-[#D97706]">
                        {formatPercent(ruleMetrics.f1_score)}
                      </td>
                      <td className="py-3 px-4 font-mono font-semibold text-[#172033]">
                        {formatPercent(ruleMetrics.accuracy)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
