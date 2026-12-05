"use client";

import React from "react";
import { FileText } from "lucide-react";

export interface SampleScenario {
  id: string;
  title: string;
  channel: string;
  description: string;
  message: string;
}

export const SAMPLE_SCENARIOS: SampleScenario[] = [
  {
    id: "bank-kyc",
    title: "Bank KYC Warning",
    channel: "SMS",
    description: "Claims an account will be blocked without immediate KYC update.",
    message:
      "URGENT: Dear Customer, your SBI YONO account will be suspended within 24 hours due to pending PAN & KYC verification. Update immediately at http://bit.ly/sbi-kyc-verify-now or call 98XXXXXX12 to avoid permanent block.",
  },
  {
    id: "courier-penalty",
    title: "Courier Penalty",
    channel: "SMS / WhatsApp",
    description: "Asks for a small redelivery fee and card details for a held parcel.",
    message:
      "India Post Notice: Your parcel IN8849201 could not be delivered due to incomplete address. Pay Rs. 25 redelivery fee within 12 hours at https://indiapost-parcel-track.top/pay or your package will be returned.",
  },
  {
    id: "job-offer",
    title: "Part-Time Job Offer",
    channel: "WhatsApp",
    description: "Promises high daily pay for simple online tasks via Telegram.",
    message:
      "Hello! I am Priya from HR Recruitment Team. You are shortlisted for a Work From Home part-time job. Earn Rs. 3,000 to Rs. 8,000 per day just by liking YouTube videos. No experience needed. Message our HR manager on Telegram @hr_task_desk now to start today!",
  },
  {
    id: "urgent-otp",
    title: "Urgent OTP Request",
    channel: "SMS / Call Follow-up",
    description: "Pressures the user to share an OTP to stop a supposed deduction.",
    message:
      "Alert from Bank Fraud Desk: A transaction of Rs. 49,500 is being processed from your account. If this was NOT you, reply immediately with the 6-digit OTP sent to your phone to cancel the debit. Do not share with anyone else except this desk.",
  },
  {
    id: "legitimate-warning",
    title: "Legitimate Bank Safety Notice",
    channel: "SMS",
    description: "Ordinary bank advisory reminding users never to share secret codes.",
    message:
      "Your bank will never ask you to share your OTP, PIN or password. If you receive a suspicious request, contact your bank through its official application.",
  },
];

interface SampleMessagesProps {
  onSelectSample: (message: string, title: string) => void;
  disabled?: boolean;
}

export function SampleMessages({
  onSelectSample,
  disabled = false,
}: SampleMessagesProps) {
  return (
    <section
      aria-labelledby="samples-heading"
      className="rounded-xl border border-slate-800/80 bg-slate-900/55 p-5 backdrop-blur-sm sm:p-6"
    >
      <div className="mb-3 flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
        <h2
          id="samples-heading"
          className="text-sm font-semibold uppercase tracking-wider text-slate-200"
        >
          Try a Sample Message
        </h2>
        <p className="text-xs text-slate-400">
          Loads text into the box above so you can run an analysis.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        {SAMPLE_SCENARIOS.map((sample) => (
          <button
            key={sample.id}
            type="button"
            disabled={disabled}
            onClick={() => onSelectSample(sample.message, sample.title)}
            className="group flex flex-col items-start rounded-lg border border-slate-800 bg-[#0A1120]/80 p-3.5 text-left transition-colors hover:border-amber-400/50 hover:bg-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-amber-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <div className="flex w-full items-center justify-between gap-2">
              <span className="flex items-center gap-2 text-sm font-medium text-white group-hover:text-amber-300">
                <FileText className="h-4 w-4 text-amber-400" aria-hidden="true" />
                {sample.title}
              </span>
              <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                {sample.channel}
              </span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              {sample.description}
            </p>
          </button>
        ))}
      </div>
    </section>
  );
}
