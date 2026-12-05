"use client";

import React, { useRef, useState } from "react";
import {
  AlertCircle,
  Eraser,
  Loader2,
  SearchCheck,
  ServerCrash,
} from "lucide-react";
import { MAX_MESSAGE_LENGTH } from "@/lib/validation";
import type { AnalysisReport as AnalysisReportData, AnalyzeApiResponse } from "@/lib/types";
import { AnalysisReport } from "./AnalysisReport";
import { SampleMessages } from "./SampleMessages";

export function MessageAnalyzer() {
  const [message, setMessage] = useState("");
  const [analyzedMessage, setAnalyzedMessage] = useState<string>("");
  const [isLoading, setIsLoading] = useState(false);
  const [errorBanner, setErrorBanner] = useState<{
    title: string;
    detail: string;
    isConfigError?: boolean;
  } | null>(null);
  const [report, setReport] = useState<AnalysisReportData | null>(null);
  const [modelName, setModelName] = useState<string | undefined>(undefined);
  const [sampleAnnouncement, setSampleAnnouncement] = useState("");

  const textareaRef = useRef<HTMLTextAreaElement>(null);

  const trimmedLength = message.trim().length;
  const rawLength = message.length;
  const isOverLimit = trimmedLength > MAX_MESSAGE_LENGTH;

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorBanner(null);

    const trimmed = message.trim();
    if (!trimmed) {
      setErrorBanner({
        title: "Message required",
        detail:
          "Please paste or type the suspicious SMS, WhatsApp message, or alert before selecting Check for Scam.",
      });
      textareaRef.current?.focus();
      return;
    }

    if (trimmed.length > MAX_MESSAGE_LENGTH) {
      setErrorBanner({
        title: "Message exceeds character limit",
        detail: `Please shorten the message to ${MAX_MESSAGE_LENGTH.toLocaleString()} characters or fewer.`,
      });
      textareaRef.current?.focus();
      return;
    }

    setIsLoading(true);
    setReport(null);
    setModelName(undefined);
    setAnalyzedMessage(trimmed);

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ message: trimmed }),
      });

      const payload = (await response.json()) as AnalyzeApiResponse;

      if (payload.ok) {
        setReport(payload.report);
        setModelName(payload.model);
      } else {
        const isConfigError = payload.code === "MISSING_API_KEY";
        setErrorBanner({
          title: isConfigError
            ? "Gemini AI Configuration Required"
            : payload.code === "RATE_LIMITED"
              ? "Service Temporarily Busy"
              : "AI Analysis Unavailable",
          detail: payload.error,
          isConfigError,
        });

        if (payload.fallbackReport) {
          setReport(payload.fallbackReport);
        }
      }
    } catch {
      setErrorBanner({
        title: "Network or Server Error",
        detail:
          "PausePoint could not reach the analysis service. Please check your connection and try again.",
      });
    } finally {
      setIsLoading(false);
    }
  }

  function handleSelectSample(sampleText: string, title: string) {
    setMessage(sampleText);
    setAnalyzedMessage("");
    setErrorBanner(null);
    setReport(null);
    setModelName(undefined);
    setSampleAnnouncement(
      `Loaded "${title}" into the message box. Select Check for Scam to inspect it.`
    );
    textareaRef.current?.focus();
  }

  function handleClear() {
    setMessage("");
    setAnalyzedMessage("");
    setErrorBanner(null);
    setReport(null);
    setModelName(undefined);
    setSampleAnnouncement("");
    textareaRef.current?.focus();
  }

  return (
    <div className="space-y-6">
      {/* Investigation Form */}
      <section
        aria-labelledby="analyzer-heading"
        className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-5 shadow-2xl shadow-black/40 backdrop-blur-md sm:p-7"
      >
        <form onSubmit={handleSubmit} noValidate className="space-y-4">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <label
              id="analyzer-heading"
              htmlFor="suspicious-message-input"
              className="text-base font-semibold text-white sm:text-lg"
            >
              Paste the suspicious message here
            </label>
            <span
              className={`text-xs font-medium tabular-nums ${
                isOverLimit ? "text-red-300" : "text-slate-400"
              }`}
            >
              {rawLength.toLocaleString()} /{" "}
              {MAX_MESSAGE_LENGTH.toLocaleString()} characters
            </span>
          </div>

          <p id="message-help-text" className="text-sm text-slate-400">
            Paste any SMS, WhatsApp text, bank warning, courier notice, or job
            offer. PausePoint analyses text only — it never opens links inside
            the message or stores what you paste.
          </p>

          <textarea
            ref={textareaRef}
            id="suspicious-message-input"
            name="message"
            rows={6}
            value={message}
            onChange={(e) => {
              setMessage(e.target.value);
              if (errorBanner) setErrorBanner(null);
            }}
            aria-describedby="message-help-text message-privacy-notice"
            placeholder="Example: URGENT: Your bank account will be blocked today. Click http://bit.ly/verify-kyc and share your OTP immediately..."
            className="w-full resize-y rounded-lg border border-slate-700/90 bg-[#060B16]/90 p-4 text-base leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-amber-400 focus:outline-none focus:ring-2 focus:ring-amber-400/30"
          />

          <p
            id="message-privacy-notice"
            className="rounded-lg border border-slate-800 bg-[#060B16]/75 px-3.5 py-2.5 text-xs leading-relaxed text-slate-300"
          >
            Remove personal details and actual secret codes before checking. When
            AI analysis is enabled, message text is sent to Gemini for analysis.
          </p>

          {sampleAnnouncement && (
            <p
              role="status"
              aria-live="polite"
              className="text-xs font-medium text-amber-300"
            >
              {sampleAnnouncement}
            </p>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="submit"
                disabled={isLoading || isOverLimit}
                className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-lg bg-amber-400 px-6 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-amber-300 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-amber-300 disabled:cursor-not-allowed disabled:opacity-50 sm:text-base"
              >
                {isLoading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                    <span>Checking Message...</span>
                  </>
                ) : (
                  <>
                    <SearchCheck className="h-4 w-4" aria-hidden="true" />
                    <span>Check for Scam</span>
                  </>
                )}
              </button>

              {message.length > 0 && (
                <button
                  type="button"
                  onClick={handleClear}
                  disabled={isLoading}
                  className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-800/70 px-4 py-2.5 text-sm font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-amber-400 disabled:opacity-50"
                >
                  <Eraser className="h-4 w-4" aria-hidden="true" />
                  <span>Clear</span>
                </button>
              )}
            </div>

            <span className="text-xs text-slate-400">
              Text-only inspection · Links are never opened
            </span>
          </div>
        </form>
      </section>

      {/* Loading Indicator */}
      {isLoading && (
        <div
          role="status"
          aria-live="polite"
          className="flex items-center gap-3 rounded-xl border border-amber-400/30 bg-slate-900/75 p-5 text-slate-200"
        >
          <Loader2
            className="h-5 w-5 shrink-0 animate-spin text-amber-400"
            aria-hidden="true"
          />
          <div>
            <p className="text-sm font-semibold text-white">
              Inspecting message signals and context...
            </p>
            <p className="text-xs text-slate-400">
              Checking urgency, credential requests, payment pressure, and URL
              structure without opening any links.
            </p>
          </div>
        </div>
      )}

      {/* Validation / Configuration / API Error Banner */}
      {errorBanner && (
        <div
          role="alert"
          className={`rounded-xl border p-4 sm:p-5 ${
            errorBanner.isConfigError
              ? "border-amber-400/50 bg-amber-950/30 text-amber-100"
              : "border-red-400/50 bg-red-950/35 text-red-100"
          }`}
        >
          <div className="flex items-start gap-3">
            {errorBanner.isConfigError ? (
              <ServerCrash
                className="mt-0.5 h-5 w-5 shrink-0 text-amber-300"
                aria-hidden="true"
              />
            ) : (
              <AlertCircle
                className="mt-0.5 h-5 w-5 shrink-0 text-red-300"
                aria-hidden="true"
              />
            )}
            <div>
              <h3 className="text-sm font-semibold sm:text-base">
                {errorBanner.title}
              </h3>
              <p className="mt-1 text-sm leading-relaxed opacity-90">
                {errorBanner.detail}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Results Report */}
      {report && (
        <AnalysisReport
          report={report}
          analyzedMessage={analyzedMessage}
          modelName={modelName}
        />
      )}

      {/* Sample Scenarios */}
      <SampleMessages onSelectSample={handleSelectSample} disabled={isLoading} />
    </div>
  );
}
