"use client";

import React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  HelpCircle,
  Highlighter,
  Info,
  ListChecks,
  Quote,
  Radar,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
} from "lucide-react";
import {
  buildHighlightedSegments,
  decodeScamIntent,
} from "@/lib/intentDecoder";
import type { AnalysisReport as AnalysisReportData, RiskLevel } from "@/lib/types";

interface AnalysisReportProps {
  report: AnalysisReportData;
  analyzedMessage?: string;
  modelName?: string;
}

interface RiskVisualConfig {
  badgeLabel: string;
  heading: string;
  borderClass: string;
  surfaceClass: string;
  badgeClass: string;
  icon: React.ComponentType<{ className?: string; "aria-hidden"?: boolean }>;
}

const RISK_CONFIG: Record<RiskLevel, RiskVisualConfig> = {
  HIGH: {
    badgeLabel: "HIGH RISK",
    heading: "STOP — Do not act on this message.",
    borderClass: "border-red-500/60",
    surfaceClass: "bg-red-950/35",
    badgeClass: "border-red-400/50 bg-red-500/20 text-red-200",
    icon: ShieldAlert,
  },
  MEDIUM: {
    badgeLabel: "MEDIUM RISK",
    heading: "PAUSE — Verify independently before acting.",
    borderClass: "border-amber-400/60",
    surfaceClass: "bg-amber-950/30",
    badgeClass: "border-amber-400/50 bg-amber-500/20 text-amber-200",
    icon: AlertTriangle,
  },
  LOW: {
    badgeLabel: "LOW OBSERVED RISK (NOT GUARANTEED SAFE)",
    heading: "No strong scam indicators detected.",
    borderClass: "border-sky-400/50",
    surfaceClass: "bg-sky-950/30",
    badgeClass: "border-sky-400/50 bg-sky-500/20 text-sky-200",
    icon: Info,
  },
  INSUFFICIENT_INFORMATION: {
    badgeLabel: "INSUFFICIENT INFORMATION",
    heading: "PAUSE — Not enough context to judge safely.",
    borderClass: "border-slate-500/60",
    surfaceClass: "bg-slate-900/70",
    badgeClass: "border-slate-500/50 bg-slate-700/40 text-slate-200",
    icon: HelpCircle,
  },
};

export function AnalysisReport({
  report,
  analyzedMessage,
  modelName,
}: AnalysisReportProps) {
  const config = RISK_CONFIG[report.riskLevel];
  const RiskIcon = config.icon;
  const topProtectiveAction =
    report.recommendedActions[0] ??
    "Do not click links or share OTPs, PINs, or passwords until verified through an official app or website.";
  const decodedIntent = decodeScamIntent(report);
  const highlightedSegments =
    analyzedMessage && report.evidence.length > 0
      ? buildHighlightedSegments(
          analyzedMessage,
          report.evidence.map((item) => item.excerpt)
        )
      : [];
  const hasHighlightedMatch = highlightedSegments.some((seg) => seg.highlighted);

  return (
    <section
      aria-labelledby="report-heading"
      aria-live="polite"
      className="space-y-5"
    >
      {/* Action-First Verdict Banner */}
      <div
        className={`rounded-xl border ${config.borderClass} ${config.surfaceClass} p-5 backdrop-blur-md sm:p-6`}
      >
        <div className="flex items-start gap-3.5">
          <div className="mt-0.5 rounded-lg border border-white/10 bg-slate-950/60 p-2.5">
            <RiskIcon className="h-6 w-6 text-amber-300" aria-hidden={true} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center rounded-md border px-2.5 py-0.5 text-xs font-bold tracking-wider ${config.badgeClass}`}
              >
                {config.badgeLabel}
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900/80 px-2.5 py-0.5 text-xs font-medium text-slate-300">
                <Cpu className="h-3.5 w-3.5 text-amber-400" aria-hidden={true} />
                {report.isAiVerified
                  ? `AI + Rule-Based Hybrid${modelName ? ` (${modelName})` : ""}`
                  : "Rule-Based Pre-Scan Only (Not AI-Verified)"}
              </span>
            </div>

            <h2
              id="report-heading"
              className="mt-2.5 text-xl font-bold tracking-tight text-white sm:text-2xl"
            >
              {config.heading}
            </h2>
            <p className="mt-1.5 text-base leading-relaxed text-slate-100">
              {report.shortVerdict}
            </p>
          </div>
        </div>

        {/* Most Important Protective Action Directly Below Verdict */}
        <div className="mt-4 rounded-lg border border-amber-400/50 bg-[#060B16]/85 p-4">
          <div className="flex items-start gap-3">
            <ShieldCheck
              className="mt-0.5 h-5 w-5 shrink-0 text-amber-400"
              aria-hidden={true}
            />
            <div>
              <div className="text-xs font-bold uppercase tracking-wider text-amber-300">
                Most Important Protective Action
              </div>
              <p className="mt-1 text-base font-medium leading-relaxed text-white">
                {topProtectiveAction}
              </p>
            </div>
          </div>
        </div>

        {!report.isAiVerified && (
          <div
            role="status"
            className="mt-4 rounded-lg border border-amber-400/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-100"
          >
            <strong>Notice:</strong> This summary was generated only from
            deterministic text rules because Gemini AI analysis did not complete.
            It is <strong>not AI-verified</strong>.
          </div>
        )}
      </div>

      {/* Scam Intent Decoder */}
      <div
        aria-labelledby="intent-decoder-heading"
        className="rounded-xl border border-slate-800/90 bg-[#091224]/90 p-5 backdrop-blur-sm sm:p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Radar className="h-4 w-4 text-amber-400" aria-hidden={true} />
            <h3
              id="intent-decoder-heading"
              className="text-sm font-semibold uppercase tracking-wider text-amber-300"
            >
              Scam Intent Decoder
            </h3>
          </div>
          <span className="text-xs text-slate-400">
            Structured breakdown from verified message signals
          </span>
        </div>

        {decodedIntent.lowRiskNote && (
          <p className="mt-3 rounded-lg border border-sky-400/30 bg-sky-950/25 px-3.5 py-2.5 text-sm text-sky-100">
            {decodedIntent.lowRiskNote}
          </p>
        )}

        <dl className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="rounded-lg border border-slate-800 bg-[#060B16]/80 p-3.5">
            <dt className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Claimed Identity
            </dt>
            <dd className="mt-1 text-sm leading-relaxed text-slate-100">
              {decodedIntent.claimedIdentity}
            </dd>
          </div>
          <div className="rounded-lg border border-slate-800 bg-[#060B16]/80 p-3.5">
            <dt className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Requested Action
            </dt>
            <dd className="mt-1 text-sm leading-relaxed text-slate-100">
              {decodedIntent.requestedAction}
            </dd>
          </div>
          <div className="rounded-lg border border-slate-800 bg-[#060B16]/80 p-3.5">
            <dt className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Pressure Tactic
            </dt>
            <dd className="mt-1 text-sm leading-relaxed text-slate-100">
              {decodedIntent.pressureTactic}
            </dd>
          </div>
          <div className="rounded-lg border border-slate-800 bg-[#060B16]/80 p-3.5">
            <dt className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Potential Consequence
            </dt>
            <dd className="mt-1 text-sm leading-relaxed text-slate-100">
              {decodedIntent.potentialConsequence}
            </dd>
          </div>
          <div className="rounded-lg border border-amber-400/25 bg-[#060B16]/80 p-3.5 sm:col-span-2">
            <dt className="text-xs font-semibold uppercase tracking-wider text-amber-300">
              Safe Alternative
            </dt>
            <dd className="mt-1 text-sm leading-relaxed text-slate-100">
              {decodedIntent.safeAlternative}
            </dd>
          </div>
        </dl>
      </div>

      {/* Verified Evidence Highlighting */}
      {hasHighlightedMatch && (
        <div
          aria-labelledby="highlighted-message-heading"
          className="rounded-xl border border-slate-800/90 bg-slate-900/65 p-5 sm:p-6"
        >
          <div className="flex items-center gap-2">
            <Highlighter className="h-4 w-4 text-amber-400" aria-hidden={true} />
            <h3
              id="highlighted-message-heading"
              className="text-sm font-semibold uppercase tracking-wider text-slate-200"
            >
              Verified Evidence Highlighted in Your Message
            </h3>
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Highlighted phrases are warning signals identified in your message.
          </p>
          <div className="mt-3 rounded-lg border border-slate-800 bg-[#060B16]/90 p-4 font-mono text-sm leading-relaxed whitespace-pre-wrap break-words text-slate-200">
            {highlightedSegments.map((segment, index) =>
              segment.highlighted ? (
                <mark
                  key={`${index}-${segment.text.slice(0, 12)}`}
                  className="rounded bg-amber-400/25 px-1 py-0.5 text-amber-100 ring-1 ring-amber-400/50"
                >
                  {segment.text}
                </mark>
              ) : (
                <span key={`${index}-${segment.text.slice(0, 12)}`}>
                  {segment.text}
                </span>
              )
            )}
          </div>
        </div>
      )}

      {/* Plain-English Explanation */}
      <div className="rounded-xl border border-slate-800/90 bg-slate-900/65 p-5 backdrop-blur-sm sm:p-6">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-amber-300">
          What This Means in Plain English
        </h3>
        <p className="mt-2.5 text-base leading-relaxed text-slate-200">
          {report.explanation}
        </p>
      </div>

      {/* All Recommended Actions */}
      <div className="rounded-xl border border-amber-400/30 bg-[#0B1426]/90 p-5 sm:p-6">
        <div className="flex items-center gap-2">
          <ListChecks className="h-5 w-5 text-amber-400" aria-hidden={true} />
          <h3 className="text-base font-semibold text-white">
            What You Should Do Next
          </h3>
        </div>
        <ol className="mt-3.5 space-y-2.5">
          {report.recommendedActions.map((action, index) => (
            <li
              key={`${index}-${action.slice(0, 24)}`}
              className="flex items-start gap-3 rounded-lg border border-slate-800/80 bg-slate-950/50 p-3 text-sm leading-relaxed text-slate-100 sm:text-base"
            >
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-amber-500/20 text-xs font-bold text-amber-300">
                {index + 1}
              </span>
              <span>{action}</span>
            </li>
          ))}
        </ol>
      </div>

      {/* Evidence and Patterns Grid */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/65 p-5 sm:p-6">
          <div className="flex items-center gap-2">
            <Quote className="h-4 w-4 text-amber-400" aria-hidden={true} />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Evidence From Your Message
            </h3>
          </div>

          {report.evidence.length === 0 ? (
            <p className="mt-3 text-sm text-slate-400">
              No specific suspicious phrases were isolated in the message text.
            </p>
          ) : (
            <ul className="mt-3.5 space-y-3">
              {report.evidence.map((item, idx) => (
                <li
                  key={`${idx}-${item.excerpt.slice(0, 20)}`}
                  className="rounded-lg border border-slate-800 bg-[#060B16]/80 p-3.5"
                >
                  <blockquote className="border-l-2 border-amber-400 pl-3 font-mono text-xs leading-relaxed text-amber-200 sm:text-sm">
                    &ldquo;{item.excerpt}&rdquo;
                  </blockquote>
                  <p className="mt-2 text-sm leading-relaxed text-slate-300">
                    {item.explanation}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="space-y-5">
          <div className="rounded-xl border border-slate-800/90 bg-slate-900/65 p-5 sm:p-6">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Identified Scam Patterns
            </h3>
            {report.detectedPatterns.length === 0 ? (
              <p className="mt-3 text-sm text-slate-400">
                No classic scam pattern category was confirmed.
              </p>
            ) : (
              <ul className="mt-3 flex flex-wrap gap-2">
                {report.detectedPatterns.map((pattern) => (
                  <li
                    key={pattern}
                    className="rounded-md border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-100"
                  >
                    {pattern}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="rounded-xl border border-slate-800/90 bg-slate-900/65 p-5 sm:p-6">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Warning Signals Flagged
            </h3>
            {report.warningSignals.length === 0 ? (
              <p className="mt-3 flex items-center gap-2 text-sm text-slate-400">
                <CheckCircle2 className="h-4 w-4 text-sky-400" aria-hidden={true} />
                No high-priority warning signals matched in the text.
              </p>
            ) : (
              <ul className="mt-3 space-y-2">
                {report.warningSignals.map((signal) => (
                  <li
                    key={signal}
                    className="flex items-start gap-2.5 text-sm leading-relaxed text-slate-300"
                  >
                    <span
                      className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-amber-400"
                      aria-hidden="true"
                    />
                    <span>{signal}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>

      {/* Limitations & Scope */}
      <div className="rounded-xl border border-slate-800/80 bg-[#060B16]/85 p-5 sm:p-6">
        <div className="flex items-center gap-2">
          <ShieldQuestion className="h-4 w-4 text-slate-400" aria-hidden={true} />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Important Limitations
          </h3>
        </div>
        <ul className="mt-3 space-y-1.5 text-sm leading-relaxed text-slate-400">
          {report.limitations.map((limitation) => (
            <li key={limitation} className="flex items-start gap-2">
              <span aria-hidden="true">•</span>
              <span>{limitation}</span>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
