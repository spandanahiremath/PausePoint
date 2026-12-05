export type RiskLevel =
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "INSUFFICIENT_INFORMATION";

export type SignalCategory =
  | "URGENCY_THREAT"
  | "CREDENTIAL_REQUEST"
  | "PAYMENT_PRESSURE"
  | "SECRECY_ISOLATION"
  | "AUTHORITY_IMPERSONATION"
  | "SUSPICIOUS_URL"
  | "UNREALISTIC_OFFER"
  | "IMMEDIATE_ACTION";

export type SignalSeverity = "high" | "medium" | "low";

export interface DeterministicSignal {
  id: string;
  category: SignalCategory;
  label: string;
  severity: SignalSeverity;
  matchedText: string;
  explanation: string;
}

export interface DeterministicAnalysis {
  signals: DeterministicSignal[];
  categoriesDetected: SignalCategory[];
  extractedUrls: string[];
  signalScore: number;
  summary: string;
}

export interface EvidenceItem {
  excerpt: string;
  explanation: string;
}

export interface AnalysisReport {
  riskLevel: RiskLevel;
  shortVerdict: string;
  confidence: number;
  confidenceNote: string;
  explanation: string;
  detectedPatterns: string[];
  evidence: EvidenceItem[];
  warningSignals: string[];
  recommendedActions: string[];
  limitations: string[];
  analysisMode: "ai-hybrid" | "rule-based-fallback";
  isAiVerified: boolean;
  deterministicSignals: DeterministicSignal[];
}

export type AnalyzeErrorCode =
  | "VALIDATION_ERROR"
  | "MISSING_API_KEY"
  | "RATE_LIMITED"
  | "AI_INVALID_OUTPUT"
  | "AI_UPSTREAM_ERROR";

export interface AnalyzeSuccessResponse {
  ok: true;
  report: AnalysisReport;
  model: string;
}

export interface AnalyzeErrorResponse {
  ok: false;
  code: AnalyzeErrorCode;
  error: string;
  details?: string[];
  fallbackReport?: AnalysisReport;
}

export type AnalyzeApiResponse = AnalyzeSuccessResponse | AnalyzeErrorResponse;
