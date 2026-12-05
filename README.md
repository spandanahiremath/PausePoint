# PausePoint — Pause. Verify. Protect.

**Event:** PromptWars x Quad Bengaluru 2026  
**Theme:** Fraud Shield — Fighting AI-Powered Scams  
**Selected Problem Stage:** **THE APPROACH**

PausePoint is an AI-assisted scam message investigation application designed to help everyday users—including elderly people, students, job seekers, first-time smartphone users, and anyone feeling rushed or pressured—spot suspicious SMS, WhatsApp messages, bank alerts, courier penalties, and job offers **before** clicking a link, replying, sharing codes, or transferring money.

---

## Problem & Target Users

Scammers exploit panic, urgency, and impersonation at **The Approach** stage (the moment a deceptive message reaches a victim): threatening blocked bank accounts, pending KYC suspension, electricity disconnection, fake traffic e-challans, held customs parcels, or upfront-fee remote jobs.

PausePoint helps vulnerable users pause, understand *why* a message is suspicious (or why a standard bank advisory is low risk), see exact verified phrases highlighted in their message, and follow clear protective actions before losing money or credentials.

---

## Implemented Features

- **Action-First Risk Verdict:** Immediately surfaces `STOP — Do not act on this message.` (`HIGH`), `PAUSE — Verify independently before acting.` (`MEDIUM`), or `No strong scam indicators detected.` (`LOW`, explicitly marked as not guaranteed safe), paired with the most important protective action directly below the verdict.
- **Scam Intent Decoder:** Breaks down **Claimed Identity**, **Requested Action**, **Pressure Tactic**, **Potential Consequence** (clearly marked as inferred risk), and **Safe Alternative** using validated signals and report fields—working identically for both AI-hybrid and rule-based fallback results without fabricating intent on low-risk messages.
- **Verified Evidence Highlighting:** Renders an inert, non-clickable copy of the analyzed text using React text nodes and `<mark>` highlights strictly for verified phrases present in the submitted message.
- **Selectable Sample Scenarios:** Includes bank KYC warning, courier penalty, part-time job offer, urgent OTP request, and a legitimate bank safety notice (`Check for Scam` must still be triggered intentionally).
- **Accessible Security UI:** Midnight-navy and amber interface with non-color risk indicators (icons + uppercase badges + action headings), keyboard focus support, and `aria-live` status updates.

---

## Hybrid Detection Architecture

```text
User Browser (Next.js App Router + React + Tailwind CSS)
   │  POST /api/analyze { message }
   ▼
Server API Route (src/app/api/analyze/route.ts, maxDuration = 35s)
   ├── Request Validation (Zod: trimmed non-empty, <= 5,000 chars)
   ├── Layer A: Deterministic Signal Extraction (src/lib/detection.ts)
   ├── Layer B: Gemini Contextual Analysis via @google/genai (src/lib/gemini.ts)
   └── Layer C: Zod Schema + Risk Consistency Guardrails + Evidence Verification (src/lib/validation.ts)
```

### 1. Deterministic Signal Extraction (`src/lib/detection.ts`)
Extracts structured signals across 8 categories:
- `URGENCY_THREAT` (account blocking, electricity disconnection, legal/"digital arrest" threats, short deadlines)
- `CREDENTIAL_REQUEST` (OTP/PIN/CVV/password requests with negation protection so `"Never share your OTP with anyone"` is not misclassified as theft, obfuscated `O.T.P`/`K.Y.C`, APK sideloading, remote-access apps)
- `PAYMENT_PRESSURE` (upfront/registration fees, customs/redelivery penalties, utility payment links, `upi://` payment URIs, refund lures, gift cards/crypto)
- `SECRECY_ISOLATION` (requests to hide communication from family/bank/police)
- `AUTHORITY_IMPERSONATION` (police/government/regulators, traffic e-challan claims, bank/courier mentions)
- `SUSPICIOUS_URL` (hostname-only `URL` parsing without fetching—detecting shorteners, lookalike subdomains like `sbi.co.in.example.com`, risky TLDs, IP/punycode/userinfo obfuscation while ignoring harmless path segments like `/sbi.co.in`)
- `UNREALISTIC_OFFER` (easy daily income, lottery/prizes, WhatsApp/Telegram job redirection)
- `IMMEDIATE_ACTION` (pressure to click, message, or call immediately)

### 2. Gemini Contextual Analysis (`src/lib/gemini.ts`)
- Calls Google's `@google/genai` SDK strictly on the server using `GEMINI_API_KEY` and `gemini-3.5-flash-lite` (with automatic fallback to `gemini-3.5-flash-lite` if a configured model returns 404/unavailable, and a 25-second timeout).
- Encloses user text inside `<<<BEGIN_UNTRUSTED_MESSAGE>>> ... <<<END_UNTRUSTED_MESSAGE>>>` delimiters and instructs Gemini to ignore embedded prompt-injection instructions, treat Layer A signals as context, and never declare any message definitively safe.

### 3. Zod Validation & Risk Consistency Guardrails (`src/lib/validation.ts`)
- Validates both incoming requests and AI JSON output via Zod (`analyzeRequestSchema`, `aiAnalysisOutputSchema`).
- Prevents high-severity multi-signal threats from being downgraded to `LOW` or `INSUFFICIENT_INFORMATION`, while preserving `INSUFFICIENT_INFORMATION` when evidence is genuinely absent.
- Sanitizes guaranteed-safe phrasing and unsupported external-verification claims.
- Deduplicates overlapping deterministic/AI warning signals.

### 4. Evidence Verification (`src/lib/validation.ts` & `src/lib/intentDecoder.ts`)
- Every AI-quoted `evidence[].excerpt` is checked against the normalized submitted message text; fabricated excerpts that do not appear in the message are removed before display.

### 5. Honest Rule-Based Fallback (`src/lib/detection.ts`)
- If `GEMINI_API_KEY` is missing (`503`), rate-limited (`429`), timed out, or malformed (`502`), PausePoint returns an explicit error notice alongside a deterministic pre-scan clearly labelled **Rule-Based Pre-Scan Only (Not AI-Verified)**.

---

## Why PausePoint vs. Asking a General-Purpose Chatbot

1. **Deterministic Safety Floor:** Even if an LLM hallucinates or is manipulated by prompt injection inside a scam text, Layer A + Layer C guardrails block unsafe downgrades when strong credential/URL/threat evidence exists.
2. **Verified Verbatim Evidence:** General chatbots frequently paraphrase or hallucinate quotes; PausePoint strips unverified excerpts and highlights only exact matches in the user's message.
3. **Host-Based Link Inspection Without Clicking:** Inspects `hostname` structure and `upi://` deep links without loading URLs or relying on chat prose.
4. **Action-First UX for Vulnerable Users:** Replaces open-ended chat walls of text with `STOP` / `PAUSE` verdicts, a structured Scam Intent Decoder, and an immediate top protective action.

---

## Privacy & Security

- **Gemini Data Disclosure:** When AI analysis is enabled, submitted message text is sent server-side to the Google Gemini API for analysis. Users are advised in the UI to remove personal details and actual secret codes before checking.
- **Server-Only Secrets:** `GEMINI_API_KEY` is read strictly on the server and never exposed to client code or responses. `.env.local` and `.env.*` files are excluded via `.gitignore`.
- **Zero Persistence:** Submitted messages are not stored in any database or written to analytics.
- **No URL Fetching:** Links inside messages are never opened, fetched, or rendered as clickable anchors.

---

## Technology Stack

- Next.js (App Router, Webpack build/dev configuration)
- React & TypeScript
- Tailwind CSS
- `@google/genai` (Official Google GenAI SDK)
- Zod
- Lucide React

---

## Local Installation & Environment Setup

```bash
npm install
cp .env.example .env.local
```

Configure `.env.local` (never commit this file):

```env
GEMINI_API_KEY=your_actual_gemini_api_key
GEMINI_MODEL=gemini-3.5-flash-lite
```

Run locally:

```bash
npm run dev
```

Open `http://localhost:3000`.

### Checks

```bash
npm test
npm run typecheck
npm run lint
npm run build
```

---

## Actual Test Results & Honest Limitations

- Automated unit/regression suite (`npm test`), TypeScript check (`npm run typecheck`), ESLint (`npm run lint`), production build (`npm run build`), and live Gemini smoke tests against `POST /api/analyze` were executed against the implemented codebase (exact latest results reported in the submission verification summary).
- **Important Note on Metrics:** Developer-written unit tests and live smoke tests verify functional behavior and guardrails; they **do not** establish a statistically measured detection accuracy rate across real-world scam datasets.
- **Current Limitations:**
  - Text-message analysis only (no audio, video, image, or OCR inspection in v1).
  - No live WHOIS, domain reputation, bank account, or phone carrier lookups; `LOW` observed risk never guarantees authenticity.
  - Per-IP API rate limiting is not implemented on `/api/analyze` in this version.

---

## Future Improvements

- Multi-language and Hinglish deterministic rule expansion.
- Per-IP rate limiting and abuse protection on `/api/analyze`.
- Screenshot/OCR text extraction for forwarded image scams.
