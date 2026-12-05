import type { AnalysisReport, DeterministicSignal } from "./types";

export interface DecodedScamIntent {
  claimedIdentity: string;
  requestedAction: string;
  pressureTactic: string;
  potentialConsequence: string;
  safeAlternative: string;
  lowRiskNote?: string;
}

export interface HighlightSegment {
  text: string;
  highlighted: boolean;
}

const NOT_ESTABLISHED = "Not established from this message.";

function findSignalByCategories(
  signals: DeterministicSignal[],
  categories: DeterministicSignal["category"][]
): DeterministicSignal | undefined {
  return signals.find((s) => categories.includes(s.category));
}

/**
 * Derives a compact, non-fabricated intent summary strictly from the existing
 * validated report and deterministic signals without calling Gemini again.
 */
export function decodeScamIntent(report: AnalysisReport): DecodedScamIntent {
  const signals = report.deterministicSignals ?? [];
  const primarySafeAlternative =
    report.recommendedActions[0] ??
    "Verify independently using an official app, website, or phone number printed on your card.";

  const hasStrongRiskSignals =
    report.riskLevel === "HIGH" || report.riskLevel === "MEDIUM";

  if (!hasStrongRiskSignals) {
    return {
      claimedIdentity: NOT_ESTABLISHED,
      requestedAction: NOT_ESTABLISHED,
      pressureTactic: NOT_ESTABLISHED,
      potentialConsequence: NOT_ESTABLISHED,
      safeAlternative: primarySafeAlternative,
      lowRiskNote:
        "No strong scam indicators were identified in this message, though sender authenticity remains unverified.",
    };
  }

  const identitySignal = findSignalByCategories(signals, [
    "AUTHORITY_IMPERSONATION",
  ]);
  const actionSignal = findSignalByCategories(signals, [
    "CREDENTIAL_REQUEST",
    "PAYMENT_PRESSURE",
    "IMMEDIATE_ACTION",
    "SUSPICIOUS_URL",
  ]);
  const pressureSignal = findSignalByCategories(signals, [
    "URGENCY_THREAT",
    "SECRECY_ISOLATION",
    "UNREALISTIC_OFFER",
  ]);

  const claimedIdentity = identitySignal
    ? `${identitySignal.label} ("${identitySignal.matchedText}")`
    : report.detectedPatterns.find((p) =>
          /impersonat|authority|bank|courier|police|government|hr|employer/i.test(
            p
          )
        ) ?? NOT_ESTABLISHED;

  const requestedAction = actionSignal
    ? `${actionSignal.label} ("${actionSignal.matchedText}")`
    : report.detectedPatterns.find((p) =>
          /otp|pin|kyc|pay|fee|link|url|apk|download|reply|click|remote/i.test(p)
        ) ?? NOT_ESTABLISHED;

  const pressureTactic = pressureSignal
    ? `${pressureSignal.label} ("${pressureSignal.matchedText}")`
    : report.detectedPatterns.find((p) =>
          /urgen|threat|fear|deadline|secret|arrest|suspend|block|reward|job/i.test(
            p
          )
        ) ?? NOT_ESTABLISHED;

  let potentialConsequence = NOT_ESTABLISHED;
  const categories = new Set(signals.map((s) => s.category));
  if (
    categories.has("CREDENTIAL_REQUEST") &&
    (categories.has("PAYMENT_PRESSURE") || categories.has("SUSPICIOUS_URL"))
  ) {
    potentialConsequence =
      "Inferred risk: Could expose account credentials or lead to unauthorized money transfer if acted upon.";
  } else if (categories.has("CREDENTIAL_REQUEST")) {
    potentialConsequence =
      "Inferred risk: Could give an unverified sender access to your bank, identity, or device.";
  } else if (categories.has("PAYMENT_PRESSURE")) {
    potentialConsequence =
      "Inferred risk: Could result in irreversible financial loss via upfront fees or payment links.";
  } else if (
    categories.has("SUSPICIOUS_URL") ||
    categories.has("IMMEDIATE_ACTION")
  ) {
    potentialConsequence =
      "Inferred risk: Could direct you to an unverified phishing site or malicious download.";
  } else if (report.riskLevel === "HIGH") {
    potentialConsequence =
      "Inferred risk: Shows strong fraud indicators that could lead to financial or data loss.";
  }

  return {
    claimedIdentity,
    requestedAction,
    pressureTactic,
    potentialConsequence,
    safeAlternative: primarySafeAlternative,
  };
}

/**
 * Splits message text into plain and highlighted segments using verified
 * evidence phrases, safely handling overlaps and non-matching phrases.
 */
export function buildHighlightedSegments(
  messageText: string,
  evidencePhrases: string[]
): HighlightSegment[] {
  if (!messageText) {
    return [];
  }

  const lowerText = messageText.toLowerCase();
  const uniquePhrases = Array.from(
    new Set(
      evidencePhrases
        .map((p) => p.trim())
        .filter((p) => p.length >= 2)
    )
  ).sort((a, b) => b.length - a.length);

  const intervals: Array<{ start: number; end: number }> = [];

  for (const phrase of uniquePhrases) {
    const lowerPhrase = phrase.toLowerCase();
    let searchFrom = 0;

    while (searchFrom < lowerText.length) {
      const idx = lowerText.indexOf(lowerPhrase, searchFrom);
      if (idx === -1) {
        break;
      }

      const start = idx;
      const end = idx + phrase.length;
      const overlaps = intervals.some(
        (existing) => start < existing.end && end > existing.start
      );

      if (!overlaps) {
        intervals.push({ start, end });
      }

      searchFrom = end;
    }
  }

  if (intervals.length === 0) {
    return [{ text: messageText, highlighted: false }];
  }

  intervals.sort((a, b) => a.start - b.start);

  const segments: HighlightSegment[] = [];
  let cursor = 0;

  for (const interval of intervals) {
    if (interval.start > cursor) {
      segments.push({
        text: messageText.slice(cursor, interval.start),
        highlighted: false,
      });
    }
    segments.push({
      text: messageText.slice(interval.start, interval.end),
      highlighted: true,
    });
    cursor = interval.end;
  }

  if (cursor < messageText.length) {
    segments.push({
      text: messageText.slice(cursor),
      highlighted: false,
    });
  }

  return segments;
}
