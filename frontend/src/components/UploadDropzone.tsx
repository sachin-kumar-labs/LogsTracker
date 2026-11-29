import React, { useRef, useState } from 'react';
import { UploadCloud, AlertCircle, Loader2, FileCode, CheckCircle, ShieldCheck } from 'lucide-react';

interface UploadDropzoneProps {
  onFileUpload: (file: File) => void;
  isUploading: boolean;
  error: string | null;
}

export const UploadDropzone: React.FC<UploadDropzoneProps> = ({
  onFileUpload,
  isUploading,
  error,
}) => {
  const [isDragOver, setIsDragOver] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleDragEnter = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(true);
  };

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      const file = e.dataTransfer.files[0];
      validateAndSend(file);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      const file = e.target.files[0];
      validateAndSend(file);
    }
  };

  const validateAndSend = (file: File) => {
    // 25 MB max limit client check
    if (file.size > 25 * 1024 * 1024) {
      alert(`Selected file (${(file.size / (1024 * 1024)).toFixed(1)} MB) exceeds maximum upload limit of 25 MB.`);
      return;
    }
    onFileUpload(file);
  };

  return (
    <div className="w-full">
      <div
        onDragEnter={handleDragEnter}
        onDragLeave={handleDragLeave}
        onDragOver={handleDragOver}
        onDrop={handleDrop}
        onClick={() => !isUploading && fileInputRef.current?.click()}
        className={`border-2 border-dashed rounded-2xl p-8 sm:p-12 text-center transition cursor-pointer select-none relative overflow-hidden ${
          isDragOver
            ? 'border-[#2563EB] bg-[#EFF6FF] scale-[1.005] shadow-ms-md'
            : 'border-[#DCE4EE] bg-white hover:border-[#2563EB] hover:bg-[#F8FAFC] shadow-ms-card'
        } ${isUploading ? 'opacity-85 pointer-events-none' : ''}`}
      >
        <input
          type="file"
          ref={fileInputRef}
          onChange={handleFileChange}
          accept=".log,.txt,text/plain"
          className="hidden"
        />

        <div className="max-w-xl mx-auto">
          {isUploading ? (
            <div className="flex flex-col items-center py-4">
              <div className="w-16 h-16 rounded-2xl bg-[#EFF6FF] border border-[#BFDBFE] flex items-center justify-center text-[#2563EB] mb-4 shadow-sm animate-pulse">
                <Loader2 className="w-8 h-8 text-[#2563EB] animate-spin" />
              </div>
              <h3 className="text-xl font-bold text-[#172033]">Processing & Analyzing Log Stream...</h3>
              <p className="text-sm text-[#475569] mt-2 max-w-md">
                Executing modular regex grammars, evaluating deterministic threat heuristics, and scrubbing sensitive credentials.
              </p>
              <div className="mt-4 flex items-center space-x-2 text-xs font-semibold text-[#0D9488] bg-[#F0FDFA] px-3 py-1.5 rounded-full border border-[#CCFBF1]">
                <ShieldCheck className="w-4 h-4" />
                <span>Zero Database • Automatic In-Memory Scrubbing</span>
              </div>
            </div>
          ) : (
            <div className="flex flex-col items-center">
              <div className="w-16 h-16 rounded-2xl bg-gradient-to-br from-[#EFF6FF] to-[#F0FDFA] border border-[#BFDBFE] flex items-center justify-center text-[#2563EB] mb-4 shadow-ms-sm group-hover:scale-105 transition">
                <UploadCloud className="w-8 h-8 text-[#2563EB]" />
              </div>

              <h3 className="text-xl sm:text-2xl font-bold text-[#172033]">
                Ingest Log Stream for Analysis
              </h3>
              <p className="text-sm text-[#475569] mt-1.5 mb-5 max-w-lg">
                Drag and drop your raw <span className="font-semibold text-[#2563EB]">.log</span> or <span className="font-semibold text-[#0D9488]">.txt</span> file here, or click to browse local files.
              </p>

              {/* Supported Spec Pills */}
              <div className="flex flex-wrap items-center justify-center gap-2 text-xs text-[#475569]">
                <span className="inline-flex items-center px-3 py-1 rounded-lg bg-[#F8FAFC] border border-[#DCE4EE] font-medium">
                  <CheckCircle className="w-3.5 h-3.5 mr-1.5 text-[#059669]" />
                  Max 25 MB
                </span>
                <span className="inline-flex items-center px-3 py-1 rounded-lg bg-[#F8FAFC] border border-[#DCE4EE] font-medium">
                  <CheckCircle className="w-3.5 h-3.5 mr-1.5 text-[#059669]" />
                  Up to 250,000 lines
                </span>
                <span className="inline-flex items-center px-3 py-1 rounded-lg bg-[#F0FDFA] border border-[#CCFBF1] text-[#0D9488] font-semibold">
                  <FileCode className="w-3.5 h-3.5 mr-1.5" />
                  Linux Auth • Web • Syslog • App Logs
                </span>
              </div>

              <div className="mt-6">
                <button
                  type="button"
                  className="px-5 py-2.5 rounded-xl bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-semibold text-sm shadow-ms-sm transition"
                >
                  Browse Local Files
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Error Banner */}
      {error && (
        <div className="mt-4 p-4 rounded-xl bg-[#FEF2F2] border border-[#FECACA] flex items-start space-x-3 text-[#991B1B] shadow-ms-sm animate-in fade-in duration-150">
          <AlertCircle className="w-5 h-5 text-[#E11D48] shrink-0 mt-0.5" />
          <div className="flex-1">
            <p className="font-bold text-sm text-[#991B1B]">Upload Validation Error</p>
            <p className="text-xs text-[#B91C1C] mt-0.5 leading-relaxed">{error}</p>
          </div>
        </div>
      )}
    </div>
  );
};
