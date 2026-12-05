import { z } from "zod";
import type {
  AnalysisReport,
  DeterministicAnalysis,
  EvidenceItem,
  RiskLevel,
} from "./types";

export const MAX_MESSAGE_LENGTH = 5000;

export const analyzeRequestSchema = z.object({
  message: z
    .string({ error: "Please provide a text message to analyse." })
    .transform((val) => val.trim())
    .refine((val) => val.length > 0, {
      message: "Please paste or type a message before selecting Check for Scam.",
    })
    .refine((val) => val.length <= MAX_MESSAGE_LENGTH, {
      message: `Message is too long. Please limit input to ${MAX_MESSAGE_LENGTH.toLocaleString()} characters.`,
    }),
});

export const aiAnalysisOutputSchema = z.object({
  riskLevel: z.enum([
    "HIGH",
    "MEDIUM",
    "LOW",
    "INSUFFICIENT_INFORMATION",
  ]),
  shortVerdict: z.string().trim().min(5).max(300),
  confidence: z.number().min(0).max(100),
  explanation: z.string().trim().min(10).max(2500),
  detectedPatterns: z.array(z.string().trim().min(1).max(200)).max(12),
  evidence: z
    .array(
      z.object({
        excerpt: z.string().trim().min(1).max(320),
        explanation: z.string().trim().min(3).max(500),
      })
    )
    .max(12),
  warningSignals: z.array(z.string().trim().min(1).max(300)).max(12),
  recommendedActions: z.array(z.string().trim().min(1).max(350)).min(1).max(10),
  limitations: z.array(z.string().trim().min(1).max(350)).min(1).max(8),
});

export type AiAnalysisOutput = z.infer<typeof aiAnalysisOutputSchema>;

export function parseAnalyzeRequest(body: unknown):
  | { success: true; message: string }
  | { success: false; error: string; details: string[] } {
  const parsed = analyzeRequestSchema.safeParse(body);
  if (!parsed.success) {
    const details = parsed.error.issues.map((issue) => issue.message);
    return {
      success: false,
      error: details[0] ?? "Invalid request payload.",
      details,
    };
  }
  return { success: true, message: parsed.data.message };
}

export function validateAiOutputJson(rawText: string):
  | { success: true; data: AiAnalysisOutput }
  | { success: false; error: string } {
  const cleaned = rawText
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(cleaned);
  } catch {
    return {
      success: false,
      error: "AI response was not valid JSON.",
    };
  }

  const validated = aiAnalysisOutputSchema.safeParse(parsedJson);
  if (!validated.success) {
    return {
      success: false,
      error: "AI response failed structured schema validation.",
    };
  }

  return { success: true, data: validated.data };
}

const UNSAFE_SAFE_CLAIM_REGEX =
  /\b(?:definitely\s+safe|100%\s+safe|guaranteed\s+safe|completely\s+safe|totally\s+safe|safe\s+to\s+(?:click|open|reply|pay|trust|proceed)|verified\s+(?:as\s+)?legitimate|confirmed\s+(?:as\s+)?(?:authentic|legitimate|genuine)|proven\s+genuine|no\s+risk\s+at\s+all|zero\s+risk)\b/gi;

const UNSUPPORTED_EXTERNAL_VERIFICATION_REGEX =
  /\b(?:we\s+(?:have\s+)?verified\s+(?:the\s+)?(?:sender|domain|phone\s+number|transaction|link)|confirmed\s+with\s+(?:your\s+)?bank)\b/gi;

function sanitizeUnsupportedClaims(text: string): string {
  return text
    .replace(
      UNSAFE_SAFE_CLAIM_REGEX,
      "low observed text risk (not guaranteed safe)"
    )
    .replace(
      UNSUPPORTED_EXTERNAL_VERIFICATION_REGEX,
      "unverified externally (cannot confirm sender, domain, or transaction)"
    );
}

function normalizeForComparison(text: string): string {
  return text
    .replace(/[\u200B-\u200D\uFEFF]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
}

function excerptAppearsInMessage(
  excerpt: string,
  originalMessage: string
): boolean {
  const normalizedExcerpt = normalizeForComparison(excerpt);
  const normalizedMessage = normalizeForComparison(originalMessage);

  if (!normalizedExcerpt) {
    return false;
  }

  return normalizedMessage.includes(normalizedExcerpt);
}

/**
 * Layer C: Combines AI reasoning with deterministic signals, enforces safety
 * boundaries (never declares a message definitively SAFE, verifies evidence
 * excerpts verbatim against the submitted message, resolves contradictory
 * risk/confidence pairs, and prevents strong deterministic evidence from
 * being downgraded to LOW or INSUFFICIENT_INFORMATION).
 */
export function buildValidatedReport(
  aiOutput: AiAnalysisOutput,
  deterministic: DeterministicAnalysis,
  originalMessage?: string
): AnalysisReport {
  let riskLevel: RiskLevel = aiOutput.riskLevel;
  let shortVerdict = sanitizeUnsupportedClaims(aiOutput.shortVerdict);
  let explanation = sanitizeUnsupportedClaims(aiOutput.explanation);

  const highSignals = deterministic.signals.filter(
    (s) => s.severity === "high"
  );
  const hasCredentialSignal = deterministic.categoriesDetected.includes(
    "CREDENTIAL_REQUEST"
  );
  const hasStrongMultiSignalRisk =
    highSignals.length >= 2 ||
    (hasCredentialSignal && deterministic.signals.length >= 2);

  // 1. Prevent unsafe downgrades when strong high-severity indicators exist
  if (
    hasStrongMultiSignalRisk &&
    (riskLevel === "LOW" ||
      riskLevel === "INSUFFICIENT_INFORMATION" ||
      (riskLevel === "MEDIUM" && deterministic.categoriesDetected.length >= 3))
  ) {
    riskLevel = "HIGH";
    shortVerdict =
      "High-risk scam indicators detected across multiple warning categories.";
    explanation = `${explanation} Additionally, PausePoint's rule-based detector flagged strong high-severity indicators (${highSignals
      .map((s) => s.label)
      .join(", ")}), elevating the overall risk rating.`;
  } else if (
    highSignals.length >= 1 &&
    (riskLevel === "LOW" || riskLevel === "INSUFFICIENT_INFORMATION")
  ) {
    riskLevel = "MEDIUM";
    shortVerdict =
      "Suspicious indicators detected — verify independently before acting.";
    explanation = `${explanation} A high-severity indicator (${highSignals
      .map((s) => s.label)
      .join(", ")}) was detected, so this message should not be treated as low risk or ignored.`;
  }

  // 2. Resolve contradictory riskLevel <-> confidence combinations
  let boundedConfidence = Math.min(
    95,
    Math.max(5, Math.round(aiOutput.confidence))
  );
  let confidenceAdjustedNote = "";

  if (riskLevel === "HIGH" && boundedConfidence < 55) {
    boundedConfidence = highSignals.length >= 2 ? 75 : 65;
    confidenceAdjustedNote =
      " Confidence estimate aligned with the high-risk indicators detected.";
  } else if (riskLevel === "MEDIUM" && boundedConfidence < 35) {
    boundedConfidence = 45;
    confidenceAdjustedNote =
      " Confidence estimate aligned with observed suspicious indicators.";
  } else if (riskLevel === "MEDIUM" && boundedConfidence > 85) {
    boundedConfidence = 80;
  } else if (
    riskLevel === "INSUFFICIENT_INFORMATION" &&
    boundedConfidence > 50
  ) {
    boundedConfidence = 40;
    confidenceAdjustedNote =
      " Confidence capped because there is insufficient evidence in the text.";
  }

  // 3. Guard against verdict text contradicting elevated/high risk
  if (
    (riskLevel === "HIGH" || riskLevel === "MEDIUM") &&
    /\b(?:no\s+red\s+flags|harmless|looks\s+benign|low\s+observed\s+text\s+risk)\b/i.test(
      shortVerdict
    )
  ) {
    shortVerdict =
      riskLevel === "HIGH"
        ? "High-risk scam indicators detected — pause and verify independently."
        : "Suspicious indicators detected — verify independently before acting.";
  }

  // 4. Verify evidence excerpts actually appear in the original submitted message
  let removedFabricatedEvidence = false;
  let verifiedEvidence: EvidenceItem[] = aiOutput.evidence
    .filter((item) => {
      if (typeof originalMessage === "string") {
        const valid = excerptAppearsInMessage(item.excerpt, originalMessage);
        if (!valid) {
          removedFabricatedEvidence = true;
        }
        return valid;
      }
      return true;
    })
    .map((item) => ({
      excerpt: item.excerpt,
      explanation: sanitizeUnsupportedClaims(item.explanation),
    }));

  if (verifiedEvidence.length === 0 && deterministic.signals.length > 0) {
    verifiedEvidence = deterministic.signals.slice(0, 5).map((s) => ({
      excerpt: s.matchedText,
      explanation: s.explanation,
    }));
  }

  // Merge high-priority deterministic warning signals while avoiding obvious duplicates
  const normalizedAiWarnings = aiOutput.warningSignals.map((w) =>
    sanitizeUnsupportedClaims(w)
  );
  const existingWarningLower = normalizedAiWarnings.map((w) => w.toLowerCase());
  const extraDeterministicWarnings = deterministic.signals
    .filter((s) => s.severity === "high")
    .filter((s) => {
      const labelLower = s.label.toLowerCase();
      const matchLower = s.matchedText.toLowerCase();
      return !existingWarningLower.some(
        (existing) =>
          existing.includes(labelLower) || existing.includes(matchLower)
      );
    })
    .map((s) => `${s.label}: "${s.matchedText}"`);

  const mergedWarnings = Array.from(
    new Set([...normalizedAiWarnings, ...extraDeterministicWarnings])
  ).slice(0, 10);

  const mandatoryLimitations = [
    "PausePoint analyses message text only and cannot verify sender phone numbers, email headers, domains, or bank records externally.",
    "Even a LOW risk result does not guarantee that a message is safe or authentic.",
  ];

  if (removedFabricatedEvidence) {
    mandatoryLimitations.unshift(
      "AI-generated quote(s) that did not match the exact submitted message text were removed during safety validation."
    );
  }

  const mergedLimitations = Array.from(
    new Set([
      ...aiOutput.limitations.map(sanitizeUnsupportedClaims),
      ...mandatoryLimitations,
    ])
  ).slice(0, 8);

  return {
    riskLevel,
    shortVerdict,
    confidence: boundedConfidence,
    confidenceNote: `Estimated confidence based on message text and rule-based indicators only — not external verification.${confidenceAdjustedNote}`,
    explanation,
    detectedPatterns: aiOutput.detectedPatterns.map(sanitizeUnsupportedClaims),
    evidence: verifiedEvidence,
    warningSignals: mergedWarnings,
    recommendedActions: aiOutput.recommendedActions.map(
      sanitizeUnsupportedClaims
    ),
    limitations: mergedLimitations,
    analysisMode: "ai-hybrid",
    isAiVerified: true,
    deterministicSignals: deterministic.signals,
  };
}
