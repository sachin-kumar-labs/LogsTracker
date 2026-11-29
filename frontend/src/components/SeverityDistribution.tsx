import React from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
  CartesianGrid,
} from 'recharts';
import type { AnalysisSummary } from '../types';

interface SeverityDistributionProps {
  summary: AnalysisSummary;
}

const SEVERITY_COLORS: Record<string, string> = {
  INFO: '#2563EB',      // Microsoft Primary Blue
  WARNING: '#D97706',   // Enterprise Amber
  ERROR: '#EA580C',     // Bright Orange
  CRITICAL: '#E11D48',  // Crimson Rose
  UNKNOWN: '#64748B',   // Slate Muted
};

export const SeverityDistribution: React.FC<SeverityDistributionProps> = ({ summary }) => {
  const data = Object.entries(summary.severity_distribution || {}).map(([severity, count]) => ({
    severity,
    count,
    color: SEVERITY_COLORS[severity] || '#64748B',
  }));

  const total = Object.values(summary.severity_distribution || {}).reduce((a, b) => a + b, 0);

  return (
    <div className="bg-white p-6 rounded-2xl border border-[#DCE4EE] shadow-ms-card">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-6">
        <div>
          <h3 className="text-xl font-bold text-[#172033] tracking-tight">Severity Distribution</h3>
          <p className="text-sm text-[#64748B] mt-0.5">
            Normalized event volume classified across operational logging severity tiers
          </p>
        </div>
        <div className="inline-flex items-center space-x-2 text-xs font-semibold bg-[#F8FAFC] border border-[#DCE4EE] px-3 py-1.5 rounded-xl text-[#475569]">
          <span>Total Classified Events:</span>
          <span className="font-bold text-[#172033] text-sm">{total.toLocaleString()}</span>
        </div>
      </div>

      <div className="h-56 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
            <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#E2E8F0" />
            <XAxis
              dataKey="severity"
              tickLine={false}
              axisLine={{ stroke: '#CBD5E1' }}
              tick={{ fill: '#475569', fontSize: 13, fontWeight: 500 }}
            />
            <YAxis
              tickLine={false}
              axisLine={{ stroke: '#CBD5E1' }}
              tick={{ fill: '#64748B', fontSize: 12 }}
              allowDecimals={false}
            />
            <Tooltip
              formatter={(value: any) => [Number(value).toLocaleString(), 'Events']}
              contentStyle={{
                backgroundColor: '#FFFFFF',
                borderColor: '#DCE4EE',
                borderRadius: '12px',
                fontSize: '13px',
                color: '#172033',
                boxShadow: '0 4px 6px -1px rgba(23, 32, 51, 0.08)',
              }}
            />
            <Bar dataKey="count" radius={[6, 6, 0, 0]}>
              {data.map((entry, index) => (
                <Cell key={`cell-${index}`} fill={entry.color} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>

      {/* Breakdown Metrics Footer */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 mt-6 pt-5 border-t border-[#DCE4EE]">
        {data.map((item) => {
          const pct = total > 0 ? ((item.count / total) * 100).toFixed(1) : '0';
          return (
            <div key={item.severity} className="p-2.5 rounded-xl bg-[#F8FAFC] border border-[#DCE4EE]/70">
              <div className="flex items-center space-x-2">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: item.color }} />
                <span className="text-xs font-bold text-[#475569]">{item.severity}</span>
              </div>
              <div className="flex items-baseline justify-between mt-1.5">
                <span className="text-base font-bold text-[#172033]">{item.count.toLocaleString()}</span>
                <span className="text-[11px] font-semibold text-[#64748B]">{pct}%</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
