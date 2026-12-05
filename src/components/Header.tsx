import React from "react";
import { ShieldCheck } from "lucide-react";

export function Header() {
  return (
    <header className="border-b border-slate-800/80 bg-[#060B16]/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
        <div className="flex items-center gap-3">
          <div
            className="flex h-10 w-10 items-center justify-center rounded-lg border border-amber-400/30 bg-amber-500/10 text-amber-400"
            aria-hidden="true"
          >
            <svg
              viewBox="0 0 24 24"
              className="h-6 w-6"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.9"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M12 2.5 4.5 5.8v5.7c0 4.9 3.2 9.4 7.5 10.8 4.3-1.4 7.5-5.9 7.5-10.8V5.8L12 2.5Z" />
              <line x1="10" y1="9" x2="10" y2="15" />
              <line x1="14" y1="9" x2="14" y2="15" />
            </svg>
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <span className="text-lg font-semibold tracking-tight text-white">
                PausePoint
              </span>
              <span className="rounded border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[11px] font-medium uppercase tracking-wider text-amber-300">
                The Approach
              </span>
            </div>
            <p className="text-xs text-slate-400">Pause. Verify. Protect.</p>
          </div>
        </div>

        <div className="flex items-center gap-2 rounded-full border border-slate-800 bg-slate-900/80 px-3 py-1.5 text-xs text-slate-300">
          <ShieldCheck className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
          <span>AI-Assisted Text Message Security Tool</span>
        </div>
      </div>
    </header>
  );
}
