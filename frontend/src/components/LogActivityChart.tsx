import React, { useState } from 'react';
import {
  BarChart,
  Bar,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from 'recharts';
import { Shield, Globe } from 'lucide-react';
import type { DetailedAnalytics } from '../types';

interface LogActivityChartProps {
  analytics: DetailedAnalytics;
}

export const LogActivityChart: React.FC<LogActivityChartProps> = ({ analytics }) => {
  const [viewMode, setViewMode] = useState<'sources' | 'timeline'>('sources');

  const sourcesData = (analytics.top_sources || []).map((s) => ({
    name: s.source,
    events: s.count,
  }));

  const timelineData = (analytics.timeline || []).map((t) => ({
    time: t.time.slice(5), // Shorten timestamp e.g. "11-27 08:00"
    events: t.count,
  }));

  const topIps = analytics.top_ips || [];

  return (
    <div className="bg-white p-6 rounded-2xl border border-[#DCE4EE] shadow-ms-card">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-6">
        <div>
          <div className="flex items-center space-x-2">
            <h3 className="text-xl font-bold text-[#172033] tracking-tight">Log Telemetry Activity</h3>
            <span className="text-xs font-semibold px-2 py-0.5 rounded-full bg-[#F0FDFA] text-[#0D9488] border border-[#CCFBF1]">
              Live Analytics
            </span>
          </div>
          <p className="text-sm text-[#64748B] mt-0.5">
            Operational event volume aggregated across services, daemon sources, and temporal windows
          </p>
        </div>

        {/* View Toggle */}
        <div className="flex items-center p-1 bg-[#F1F5F9] rounded-xl border border-[#DCE4EE] text-xs font-semibold">
          <button
            onClick={() => setViewMode('sources')}
            className={`px-3 py-1.5 rounded-lg transition ${
              viewMode === 'sources'
                ? 'bg-white text-[#2563EB] shadow-ms-sm font-bold'
                : 'text-[#475569] hover:text-[#172033]'
            }`}
          >
            Top Services ({sourcesData.length})
          </button>
          <button
            onClick={() => setViewMode('timeline')}
            className={`px-3 py-1.5 rounded-lg transition ${
              viewMode === 'timeline'
                ? 'bg-white text-[#0D9488] shadow-ms-sm font-bold'
                : 'text-[#475569] hover:text-[#172033]'
            }`}
          >
            Temporal Timeline ({timelineData.length})
          </button>
        </div>
      </div>

      {/* Chart Canvas */}
      <div className="h-56 w-full">
        <ResponsiveContainer width="100%" height="100%">
          {viewMode === 'sources' ? (
            <BarChart data={sourcesData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#E2E8F0" />
              <XAxis
                dataKey="name"
                tickLine={false}
                axisLine={{ stroke: '#CBD5E1' }}
                tick={{ fill: '#475569', fontSize: 12, fontWeight: 500 }}
              />
              <YAxis
                tickLine={false}
                axisLine={{ stroke: '#CBD5E1' }}
                tick={{ fill: '#64748B', fontSize: 12 }}
                allowDecimals={false}
              />
              <Tooltip
                formatter={(val: any) => [Number(val).toLocaleString(), 'Events']}
                contentStyle={{
                  backgroundColor: '#FFFFFF',
                  borderColor: '#DCE4EE',
                  borderRadius: '12px',
                  fontSize: '13px',
                  boxShadow: '0 4px 6px -1px rgba(23, 32, 51, 0.08)',
                }}
              />
              <Bar dataKey="events" fill="#0D9488" radius={[6, 6, 0, 0]} />
            </BarChart>
          ) : (
            <AreaChart data={timelineData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="colorEvents" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#2563EB" stopOpacity={0.4} />
                  <stop offset="95%" stopColor="#2563EB" stopOpacity={0.0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#E2E8F0" />
              <XAxis
                dataKey="time"
                tickLine={false}
                axisLine={{ stroke: '#CBD5E1' }}
                tick={{ fill: '#475569', fontSize: 12, fontWeight: 500 }}
              />
              <YAxis
                tickLine={false}
                axisLine={{ stroke: '#CBD5E1' }}
                tick={{ fill: '#64748B', fontSize: 12 }}
                allowDecimals={false}
              />
              <Tooltip
                formatter={(val: any) => [Number(val).toLocaleString(), 'Events']}
                contentStyle={{
                  backgroundColor: '#FFFFFF',
                  borderColor: '#DCE4EE',
                  borderRadius: '12px',
                  fontSize: '13px',
                  boxShadow: '0 4px 6px -1px rgba(23, 32, 51, 0.08)',
                }}
              />
              <Area
                type="monotone"
                dataKey="events"
                stroke="#2563EB"
                strokeWidth={2.5}
                fillOpacity={1}
                fill="url(#colorEvents)"
              />
            </AreaChart>
          )}
        </ResponsiveContainer>
      </div>

      {/* Top Source IPs & Security Indicators Strip */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-6 pt-5 border-t border-[#DCE4EE]">
        {/* Failed auth counter */}
        <div className="p-3.5 rounded-xl bg-[#F8FAFC] border border-[#DCE4EE] flex items-center justify-between">
          <div className="flex items-center space-x-2.5">
            <div className="w-8 h-8 rounded-lg bg-[#EFF6FF] text-[#2563EB] flex items-center justify-center">
              <Shield className="w-4 h-4" />
            </div>
            <div>
              <span className="text-xs text-[#64748B] block font-medium">Authentication Failures</span>
              <span className="text-base font-bold text-[#172033]">
                {analytics.failed_auth_count.toLocaleString()} detected
              </span>
            </div>
          </div>
          <span className="text-xs font-semibold px-2.5 py-1 rounded-full bg-white border border-[#DCE4EE] text-[#475569]">
            Credential Audit
          </span>
        </div>

        {/* Top Reporting Source IPs */}
        <div className="p-3.5 rounded-xl bg-[#F8FAFC] border border-[#DCE4EE] flex items-center justify-between">
          <div className="flex items-center space-x-2.5">
            <div className="w-8 h-8 rounded-lg bg-[#F0FDFA] text-[#0D9488] flex items-center justify-center">
              <Globe className="w-4 h-4" />
            </div>
            <div>
              <span className="text-xs text-[#64748B] block font-medium">Top Source IPs Active</span>
              <div className="flex items-center space-x-1.5 mt-0.5">
                {topIps.length > 0 ? (
                  topIps.slice(0, 3).map((ip) => (
                    <span
                      key={ip.ip}
                      className="font-mono text-[11px] bg-white px-1.5 py-0.5 rounded border border-[#CBD5E1] text-[#172033] font-semibold"
                    >
                      {ip.ip}
                    </span>
                  ))
                ) : (
                  <span className="text-xs text-[#64748B]">None extracted</span>
                )}
              </div>
            </div>
          </div>
          <span className="text-xs font-semibold px-2.5 py-1 rounded-full bg-white border border-[#DCE4EE] text-[#475569]">
            {topIps.length} Source{topIps.length === 1 ? '' : 's'}
          </span>
        </div>
      </div>
    </div>
  );
};
