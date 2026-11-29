import React from 'react';
import { Cpu, ShieldAlert, Lock, CheckCircle2, Terminal } from 'lucide-react';

export const EmptyState: React.FC = () => {
  return (
    <div className="mt-8 border border-[#DCE4EE] rounded-2xl bg-white p-8 sm:p-12 text-center shadow-ms-card">
      <div className="max-w-3xl mx-auto">
        <div className="inline-flex items-center justify-center w-12 h-12 rounded-2xl bg-[#EFF6FF] border border-[#BFDBFE] text-[#2563EB] mb-4 shadow-ms-sm">
          <Terminal className="w-6 h-6" />
        </div>

        <h3 className="text-xl sm:text-2xl font-bold text-[#172033] tracking-tight">
          No Log Stream Ingested Yet
        </h3>
        <p className="text-sm sm:text-base text-[#475569] mt-2 max-w-xl mx-auto leading-relaxed">
          Upload a server, firewall, authentication, or application log stream above to activate automated grammar parsing, deterministic threat detection, and the interactive Log Explorer.
        </p>

        {/* 3 Enterprise Pillars */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-8 pt-8 border-t border-[#DCE4EE] text-left">
          <div className="p-5 rounded-xl bg-[#F8FAFC] border border-[#DCE4EE] hover:border-[#BFDBFE] transition">
            <div className="w-10 h-10 rounded-xl bg-[#EFF6FF] text-[#2563EB] flex items-center justify-center mb-3">
              <Cpu className="w-5 h-5" />
            </div>
            <h4 className="text-sm font-bold text-[#172033]">Deterministic Parsing</h4>
            <p className="text-xs text-[#64748B] mt-1.5 leading-relaxed">
              Regex-based grammars for Linux SSH, Nginx web access, BSD/IETF Syslog (RFC 3164), and formatted application logs.
            </p>
          </div>

          <div className="p-5 rounded-xl bg-[#F8FAFC] border border-[#DCE4EE] hover:border-[#FECACA] transition">
            <div className="w-10 h-10 rounded-xl bg-[#FEF2F2] text-[#E11D48] flex items-center justify-center mb-3">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <h4 className="text-sm font-bold text-[#172033]">Threat Heuristics</h4>
            <p className="text-xs text-[#64748B] mt-1.5 leading-relaxed">
              Conservative deterministic rules flag brute-force bursts, path traversal queries, automated scanner probes, and error bursts.
            </p>
          </div>

          <div className="p-5 rounded-xl bg-[#F8FAFC] border border-[#DCE4EE] hover:border-[#CCFBF1] transition">
            <div className="w-10 h-10 rounded-xl bg-[#F0FDFA] text-[#0D9488] flex items-center justify-center mb-3">
              <Lock className="w-5 h-5" />
            </div>
            <h4 className="text-sm font-bold text-[#172033]">Credential Redaction</h4>
            <p className="text-xs text-[#64748B] mt-1.5 leading-relaxed">
              Safe in-memory masking of passwords, Bearer tokens, JWT tokens, AWS access keys, and private key certs.
            </p>
          </div>
        </div>

        {/* Quick Test Fixture Hint */}
        <div className="mt-8 pt-6 border-t border-[#DCE4EE] flex flex-col sm:flex-row items-center justify-between text-xs text-[#64748B] gap-2">
          <div className="flex items-center space-x-2">
            <CheckCircle2 className="w-4 h-4 text-[#059669]" />
            <span>Ready-to-use synthetic test logs available in:</span>
            <code className="bg-[#F1F5F9] px-2 py-0.5 rounded-md font-mono text-[#172033] border border-[#CBD5E1]">
              sample_logs/
            </code>
          </div>
          <span className="text-[#64748B]">Deterministic • Non-Intrusive • No DB</span>
        </div>
      </div>
    </div>
  );
};
