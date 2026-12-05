import React from "react";
import { LockKeyhole, Shield } from "lucide-react";
import { Header } from "@/components/Header";
import { MessageAnalyzer } from "@/components/MessageAnalyzer";

export default function HomePage() {
  return (
    <div className="relative min-h-screen bg-[#060B16]">
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 top-0 h-[420px] bg-[radial-gradient(ellipse_75%_55%_at_50%_-10%,rgba(245,158,11,0.09),transparent)]"
      />

      <Header />

      <main className="relative mx-auto max-w-5xl px-4 py-8 sm:px-6 sm:py-12">
        {/* Hero */}
        <section aria-labelledby="hero-title" className="mb-8 max-w-3xl">
          <p className="inline-flex items-center gap-2 rounded-full border border-amber-400/30 bg-amber-500/10 px-3 py-1 text-xs font-semibold uppercase tracking-wider text-amber-300">
            <Shield className="h-3.5 w-3.5" aria-hidden="true" />
            Check Before You Act
          </p>
          <h1
            id="hero-title"
            className="mt-4 text-3xl font-bold tracking-tight text-white sm:text-4xl"
          >
            Pause before you click, reply, or transfer money.
          </h1>
          <p className="mt-3 text-base leading-relaxed text-slate-300 sm:text-lg">
            Scammers rely on urgency and fear — threatening blocked bank
            accounts, missed parcels, arrest warrants, or expiring job offers so
            you act without checking. Paste the message below to inspect
            suspicious patterns, read the evidence in plain English, and get
            calm next steps.
          </p>
        </section>

        {/* Core Message Investigation Area, Report & Sample Scenarios */}
        <MessageAnalyzer />

        {/* Safety Reminder */}
        <section
          aria-labelledby="safety-reminder-heading"
          className="mt-8 rounded-xl border border-amber-400/30 bg-[#0A1324] p-5 sm:p-6"
        >
          <div className="flex items-start gap-3.5">
            <div className="mt-0.5 rounded-lg border border-amber-400/30 bg-amber-500/10 p-2 text-amber-300">
              <LockKeyhole className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h2
                id="safety-reminder-heading"
                className="text-base font-semibold text-white"
              >
                Golden Safety Rule: Never Share Secret Codes
              </h2>
              <p className="mt-1.5 text-sm leading-relaxed text-slate-300 sm:text-base">
                Never share your{" "}
                <strong className="text-amber-200">
                  OTP, UPI PIN, ATM PIN, CVV, passwords, or banking login
                  details
                </strong>{" "}
                with anyone who contacts you by SMS, WhatsApp, email, or phone —
                even if they claim to be your bank, courier company, or police.
                PausePoint inspects text messages only (not audio, video, or
                images) and does not replace official verification with your
                bank or authorities.
              </p>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-800/80 py-6 text-center text-xs text-slate-400">
        <div className="mx-auto max-w-5xl px-4 sm:px-6">
          PausePoint · Pause. Verify. Protect. · Built for PromptWars x Quad
          Bengaluru 2026 (Fraud Shield — The Approach)
        </div>
      </footer>
    </div>
  );
}
