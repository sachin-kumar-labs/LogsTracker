import React from 'react';
import { Loader2, AlertTriangle, RefreshCw } from 'lucide-react';
import type { EngineState } from '../types';

interface EngineStatusBannerProps {
  engineState: EngineState;
  retryAttempt: number;
  onRetry: () => void;
}

export const EngineStatusBanner: React.FC<EngineStatusBannerProps> = ({
  engineState,
  retryAttempt,
  onRetry,
}) => {
  if (engineState === 'ONLINE' || engineState === 'CHECKING') {
    return null;
  }

  if (engineState === 'WAKING_UP') {
    return (
      <div
        className="w-full bg-[#FFFBEB] border border-[#FDE68A] text-[#92400E] rounded-xl p-4 shadow-sm transition-all duration-300 animate-in fade-in slide-in-from-top-2"
        role="status"
        aria-live="polite"
      >
        <div className="flex items-start sm:items-center justify-between gap-3 flex-wrap">
          <div className="flex items-center space-x-3">
            <div className="p-2 rounded-lg bg-[#FEF3C7] text-[#D97706] flex-shrink-0">
              <Loader2 className="w-5 h-5 animate-spin" />
            </div>
            <div>
              <h4 className="text-sm font-semibold text-[#78350F] flex items-center gap-2">
                Waking up LogsTracker Engine...
                {retryAttempt > 0 && (
                  <span className="text-[11px] font-normal px-2 py-0.5 rounded-full bg-[#FDE68A] text-[#92400E]">
                    Attempt {retryAttempt}
                  </span>
                )}
              </h4>
              <p className="text-xs text-[#B45309] mt-0.5">
                The server is starting. This may take a little while. Please wait.
              </p>
            </div>
          </div>
          <div className="text-[11px] text-[#B45309] bg-[#FEF3C7] px-2.5 py-1 rounded-md border border-[#FDE68A] flex-shrink-0">
            Render Cold Start Awareness Active
          </div>
        </div>
      </div>
    );
  }

  if (engineState === 'UNAVAILABLE') {
    return (
      <div
        className="w-full bg-[#FFF1F2] border border-[#FECDD3] text-[#9F1239] rounded-xl p-4 shadow-sm transition-all duration-300 animate-in fade-in slide-in-from-top-2"
        role="alert"
      >
        <div className="flex items-start sm:items-center justify-between gap-4 flex-wrap">
          <div className="flex items-center space-x-3">
            <div className="p-2 rounded-lg bg-[#FFE4E6] text-[#E11D48] flex-shrink-0">
              <AlertTriangle className="w-5 h-5" />
            </div>
            <div>
              <h4 className="text-sm font-semibold text-[#881337]">
                Engine temporarily unavailable
              </h4>
              <p className="text-xs text-[#BE123C] mt-0.5">
                The analysis engine did not respond within the startup window. Render may need an extra moment to complete startup.
              </p>
            </div>
          </div>
          <button
            onClick={onRetry}
            className="inline-flex items-center px-3.5 py-2 rounded-lg text-xs font-semibold bg-[#E11D48] hover:bg-[#BE123C] text-white shadow-sm transition active:scale-[0.98] flex-shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
            Retry Connection
          </button>
        </div>
      </div>
    );
  }

  return null;
};
