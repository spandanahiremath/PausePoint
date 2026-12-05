import type {
  AnalysisReport,
  DeterministicAnalysis,
  DeterministicSignal,
  RiskLevel,
  SignalCategory,
  SignalSeverity,
} from "./types";

interface SignalRule {
  id: string;
  category: SignalCategory;
  label: string;
  severity: SignalSeverity;
  weight: number;
  pattern: RegExp;
  explanation: string;
  matchDeobfuscated?: boolean;
  rejectIfPrecededByNegation?: boolean;
}

const URL_SHORTENER_DOMAINS = [
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "rebrand.ly",
  "cutt.ly",
  "rb.gy",
  "tiny.cc",
  "shorturl.at",
  "s.id",
  "v.gd",
  "lnkd.in",
  "bl.ink",
  "short.io",
  "tiny.one",
  "t.ly",
  "clck.ru",
];

const TRUSTED_OFFICIAL_DOMAINS = [
  "gov.in",
  "nic.in",
  "gov",
  "sbi.co.in",
  "onlinesbi.sbi",
  "hdfcbank.com",
  "icicibank.com",
  "axisbank.com",
  "kotak.com",
  "npci.org.in",
  "indiapost.gov.in",
  "parivahan.gov.in",
  "incometax.gov.in",
];

const RISKY_TLDS = [
  "xyz",
  "top",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "click",
  "link",
  "biz",
  "cc",
  "icu",
  "vip",
  "shop",
  "online",
  "site",
];

const LOOKALIKE_HOST_TOKENS =
  /(?:^|[.-])(?:sbi|hdfc|icici|axis|kotak|paytm|phonepe|gpay|fedex|dhl|bluedart|indiapost|parivahan|echallan|challan|kyc|verify|reverify|update|secure|login|refund|electricity|bescom|msedcl|trai|rbi|uidai|aadhaar|customs)(?:[.-]|$)/i;

const NEGATION_PREFIX_REGEX =
  /\b(?:never|do\s+not|don't|don’t|will\s+not|won't|not\s+to|avoid|should\s+not|shouldn't|must\s+not|mustn't)\b[^,;.!?\n]{0,30}$/i;

const OBFUSCATED_TERM_RULES: Array<{
  pattern: RegExp;
  replacement: string;
}> = [
  { pattern: /\bO[\s._-]+T[\s._-]+P\b/gi, replacement: "OTP" },
  { pattern: /\bK[\s._-]+Y[\s._-]+C\b/gi, replacement: "KYC" },
  { pattern: /\bP[\s._-]+I[\s._-]+N\b/gi, replacement: "PIN" },
  { pattern: /\bC[\s._-]+V[\s._-]+V\b/gi, replacement: "CVV" },
  { pattern: /\bU[\s._-]+P[\s._-]+I\b/gi, replacement: "UPI" },
];

function deobfuscateCommonTerms(text: string): string {
  let result = text;
  for (const entry of OBFUSCATED_TERM_RULES) {
    result = result.replace(entry.pattern, entry.replacement);
  }
  return result;
}

const SIGNAL_RULES: SignalRule[] = [
  // 1. Urgent deadlines and threats
  {
    id: "urgency-deadline-hours",
    category: "URGENCY_THREAT",
    label: "Short deadline pressure",
    severity: "medium",
    weight: 16,
    pattern:
      /\b(?:within\s+(?:\d+\s*(?:minutes?|mins?|hours?|hrs?|days?)|today|24\s*h)|tonight|expires?\s+(?:today|soon|in\s+\d+)|last\s+(?:chance|warning|notice|reminder)|final\s+(?:warning|notice)|immediate\s+action\s+required)\b/i,
    explanation:
      "Uses a tight deadline to push you into acting before you can check with someone or verify independently.",
  },
  {
    id: "threat-account-suspension",
    category: "URGENCY_THREAT",
    label: "Account blocking or suspension threat",
    severity: "high",
    weight: 22,
    pattern:
      /\b(?:account\s+(?:will\s+be\s+|has\s+been\s+)?(?:blocked|suspended|frozen|deactivated|closed|terminated|restricted)|card\s+(?:will\s+be\s+|is\s+)?(?:blocked|suspended)|sim\s+(?:will\s+be\s+)?(?:blocked|disconnected|deactivated)|service\s+will\s+be\s+stopped)\b/i,
    explanation:
      "Threatens loss of access to a bank account, card, or phone number—a common fear tactic.",
  },
  {
    id: "threat-electricity-disconnect",
    category: "URGENCY_THREAT",
    label: "Electricity or utility disconnection threat",
    severity: "high",
    weight: 26,
    pattern:
      /\b(?:electricity|power|meter|water|gas)\s+(?:connection|supply|meter|service)?\s*(?:will\s+be\s+|is\s+scheduled\s+to\s+be\s+|shall\s+be\s+)?(?:disconnected|cut\s*off|terminated)\b/i,
    explanation:
      "Threatens immediate electricity or utility disconnection unless you pay or call right away—a widespread utility scam pattern.",
  },
  {
    id: "threat-legal-arrest",
    category: "URGENCY_THREAT",
    label: "Legal, police, or arrest threat",
    severity: "high",
    weight: 28,
    pattern:
      /\b(?:digital\s+arrest|arrest\s+warrant|non[- ]bailable|money\s+laundering|narcotics|contraband|illegal\s+(?:parcel|package|items?)|fir\s+(?:registered|filed)|legal\s+action|prosecution|court\s+summons|cyber\s+crime\s+case|stay\s+on\s+(?:video\s+call|skype|whatsapp\s+video))\b/i,
    explanation:
      "Uses fear of arrest, police investigation, or criminal charges ('digital arrest' or fake legal action).",
  },

  // 2. Requests for OTP, PIN, passwords, banking info, or risky installs
  {
    id: "credential-otp-pin",
    category: "CREDENTIAL_REQUEST",
    label: "Request for OTP, PIN, or secret code",
    severity: "high",
    weight: 34,
    pattern:
      /\b(?:share|send|provide|enter|confirm|verify|forward|reply(?:\s+\w+){0,3}\s+with|read(?:\s+out)?|dictate|tell(?:\s+us|\s+me)?|give(?:\s+us|\s+me)?)\b[^.!?\n]{0,45}\b(?:otp|one[- ]time\s+password|pin|cvv|mpin|upi\s*pin|atm\s*pin|password|passcode|login\s+(?:details|credentials)|card\s+number|expiry\s+date)\b/i,
    explanation:
      "Asks you to share or enter an OTP, PIN, CVV, or password. Legitimate banks and agencies never ask for these.",
    matchDeobfuscated: true,
    rejectIfPrecededByNegation: true,
  },
  {
    id: "credential-kyc-details",
    category: "CREDENTIAL_REQUEST",
    label: "KYC or identity document request",
    severity: "medium",
    weight: 18,
    pattern:
      /\b(?:update|complete|re-?verify|verify)\b[^.!?\n]{0,35}\b(?:kyc|pan\s*(?:card|number)?|aadhaar|aadhar|bank\s+details|account\s+details)\b|\b(?:kyc\s+(?:pending|expired|suspended|update|verification))\b/i,
    explanation:
      "Asks to update KYC or share identity/banking details through an unverified message.",
    matchDeobfuscated: true,
    rejectIfPrecededByNegation: true,
  },
  {
    id: "credential-obfuscated-term",
    category: "CREDENTIAL_REQUEST",
    label: "Obfuscated sensitive term (e.g., O.T.P or K.Y.C)",
    severity: "medium",
    weight: 18,
    pattern:
      /\b(?:O[\s._-]+T[\s._-]+P|K[\s._-]+Y[\s._-]+C|P[\s._-]+I[\s._-]+N|C[\s._-]+V[\s._-]+V)\b/i,
    explanation:
      "Spells out sensitive banking terms with dots, spaces, or dashes (such as O.T.P or K.Y.C), a common technique to evade spam filters.",
  },
  {
    id: "credential-apk-sideload",
    category: "CREDENTIAL_REQUEST",
    label: "Request to download or install an APK app file",
    severity: "high",
    weight: 30,
    pattern:
      /\b(?:download|install|open|update)\b[^.!?\n]{0,45}\b(?:this\s+apk|apk\s+file|the\s+apk|attached\s+app)\b|[a-z0-9_-]+\.apk\b/i,
    explanation:
      "Urges you to install an Android APK file outside an official app store. Scammers use malicious APKs to steal OTPs and banking access.",
  },
  {
    id: "credential-remote-app",
    category: "CREDENTIAL_REQUEST",
    label: "Screen-sharing or remote access request",
    severity: "high",
    weight: 32,
    pattern:
      /\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|ammyy|zoho\s+assist|screen\s*share|share\s+your\s+screen|remote\s+(?:access|control|support)\s+app)\b/i,
    explanation:
      "Mentions remote access or screen-sharing apps that allow scammers to watch your phone and steal banking credentials.",
  },

  // 3. Suspicious payment instructions
  {
    id: "payment-fee-penalty",
    category: "PAYMENT_PRESSURE",
    label: "Upfront fee, penalty, or clearance payment",
    severity: "high",
    weight: 24,
    pattern:
      /\b(?:pay|transfer|send|deposit|clear)\b[^.!?\n]{0,45}\b(?:fee|penalty|fine|customs\s+(?:duty|charges?)|redelivery\s+(?:fee|charge)|clearance\s+(?:fee|charge)|registration\s+(?:fee|charge)|security\s+deposit|processing\s+fee|verification\s+charge|refundable\s+deposit)\b/i,
    explanation:
      "Requests an upfront fee, penalty, or refundable deposit before releasing a parcel, job, or prize.",
  },
  {
    id: "payment-parcel-customs",
    category: "PAYMENT_PRESSURE",
    label: "Parcel held with customs or redelivery penalty claim",
    severity: "medium",
    weight: 18,
    pattern:
      /\b(?:parcel|package|consignment|shipment)\b[\s\S]{0,60}\b(?:customs\s+(?:duty|fee|charge|clearance)|redelivery\s+(?:fee|charge)|penalty|seized|held\s+at\s+customs)\b/i,
    explanation:
      "Claims a parcel is held or blocked and requires a fee or customs payment to release.",
  },
  {
    id: "payment-urgent-link-utility",
    category: "PAYMENT_PRESSURE",
    label: "Urgent payment demanded through an unverified link",
    severity: "medium",
    weight: 20,
    pattern:
      /\b(?:pay|clear|settle|update\s+(?:your\s+)?(?:electricity|power|utility)\s+(?:bill|dues))\b[^.!?\n]{0,50}\b(?:immediately|tonight|today|now|through\s+this\s+link|via\s+this\s+link|using\s+this\s+link)\b/i,
    explanation:
      "Pressures you to pay a bill or amount immediately through a link inside the message instead of your official provider app.",
  },
  {
    id: "payment-upi-collect",
    category: "PAYMENT_PRESSURE",
    label: "UPI PIN or payment transfer instruction",
    severity: "high",
    weight: 26,
    pattern:
      /\b(?:approve\s+(?:the\s+)?(?:upi\s+)?(?:collect\s+)?request|enter\s+(?:your\s+)?upi\s*pin\s+to\s+receive|scan\s+(?:this\s+)?qr\s+code\s+to\s+receive|send\s+(?:rs\.?|inr|₹|\$)\s*\d+|transfer\s+(?:rs\.?|inr|₹|\$)\s*\d+)\b/i,
    explanation:
      "Instructs you to approve a payment request, scan a QR code, or enter a PIN—note that receiving money never requires entering a UPI PIN.",
    matchDeobfuscated: true,
  },
  {
    id: "payment-refund-lure",
    category: "PAYMENT_PRESSURE",
    label: "Urgent refund claim requiring action or details",
    severity: "medium",
    weight: 18,
    pattern:
      /\b(?:tax|gst|income\s+tax|electricity|bill|excess)\s+refund\b[\s\S]{0,65}\b(?:claim|verify|click|bank\s+details|upi|link|approved|pending)\b/i,
    explanation:
      "Claims a government, tax, or utility refund is waiting and directs you to verify details or click a link.",
    matchDeobfuscated: true,
  },
  {
    id: "payment-giftcard-crypto",
    category: "PAYMENT_PRESSURE",
    label: "Unusual payment method (gift cards or crypto)",
    severity: "high",
    weight: 28,
    pattern:
      /\b(?:gift\s*card|itunes\s+card|google\s+play\s+card|amazon\s+voucher|usdt|bitcoin|btc|crypto\s+wallet)\b/i,
    explanation:
      "Requests payment through gift cards or cryptocurrency, which are nearly impossible to reverse.",
  },

  // 4. Requests to keep communication secret / isolate victim
  {
    id: "secrecy-keep-confidential",
    category: "SECRECY_ISOLATION",
    label: "Secrecy or isolation instruction",
    severity: "high",
    weight: 26,
    pattern:
      /\b(?:do\s+not\s+(?:tell|inform|discuss\s+with)\s+(?:anyone|family|friends|your\s+bank|local\s+police)|do\s+not\s+share\s+(?:this|the\s+call|this\s+matter|details)\s+with\s+(?:anyone|family|friends)|do\s+not\s+share\s+with\s+anyone\s+else\s+except|keep\s+(?:this|it)\s+(?:strictly\s+)?(?:confidential|secret|between\s+us)|strictly\s+confidential|do\s+not\s+disconnect\s+the\s+call|don't\s+tell\s+anyone)\b/i,
    explanation:
      "Asks you to keep the matter or call secret from family, friends, or your bank—scammers isolate victims so nobody can warn them.",
  },

  // 5. Impersonation of police, banks, government bodies or companies
  {
    id: "impersonation-authority",
    category: "AUTHORITY_IMPERSONATION",
    label: "Claims to be police, government, or regulator",
    severity: "medium",
    weight: 16,
    pattern:
      /\b(?:rbi|reserve\s+bank|trai|cbi|ncb|ed\b|enforcement\s+directorate|income\s+tax|cyber\s*(?:cell|police|crime)|police\s+(?:department|station|headquarters)|customs\s+(?:department|office)|supreme\s+court|uidai|ministry\s+of)\b/i,
    explanation:
      "References law enforcement, tax, telecom, or government authorities. Claims in unsolicited messages cannot verify identity.",
  },
  {
    id: "impersonation-echallan-notice",
    category: "AUTHORITY_IMPERSONATION",
    label: "Traffic e-challan payment or legal notice claim",
    severity: "medium",
    weight: 16,
    pattern:
      /\b(?:e-?challan|traffic\s+challan|vehicle\s+challan|rto\s+challan)\b[\s\S]{0,65}\b(?:pending|unpaid|pay|fine|penalty|legal|court|apk|link|download)\b/i,
    explanation:
      "Claims a traffic or vehicle e-challan is pending and pushes you to pay or download a file. Real challans should only be checked on official parivahan.gov.in portals.",
  },
  {
    id: "impersonation-bank-courier",
    category: "AUTHORITY_IMPERSONATION",
    label: "References bank, payment app, or courier service",
    severity: "low",
    weight: 8,
    pattern:
      /\b(?:sbi|hdfc|icici|axis\s+bank|kotak|paytm|phonepe|gpay|google\s+pay|india\s+post|fedex|dhl|bluedart|delhivery|dtdc|amazon|flipkart)\b/i,
    explanation:
      "Mentions a well-known bank, payment service, or courier brand. Alone this is not proof of a scam, so context matters.",
  },

  // 6. Unusual promises of jobs, rewards, or investments
  {
    id: "offer-easy-income",
    category: "UNREALISTIC_OFFER",
    label: "High pay for simple tasks or guaranteed returns",
    severity: "high",
    weight: 24,
    pattern:
      /\b(?:earn\s+(?:rs\.?|inr|₹|\$)?\s*[\d,]+\s*(?:per\s+day|daily|weekly|monthly)|work\s+from\s+home\s+(?:part[- ]time|job)|like\s+(?:youtube\s+)?videos?\s+and\s+earn|guaranteed\s+(?:returns?|profit)|100%\s+profit|double\s+your\s+money|pre-?approved\s+loan\s+without\s+documents)\b/i,
    explanation:
      "Promises unusually easy money, guaranteed investment returns, or high daily pay for simple online tasks.",
  },
  {
    id: "offer-prize-lottery",
    category: "UNREALISTIC_OFFER",
    label: "Unexpected prize, lottery, or reward claim",
    severity: "high",
    weight: 24,
    pattern:
      /\b(?:congratulations!?\s+you\s+(?:have\s+)?won|lottery\s+winner|lucky\s+draw|unclaimed\s+(?:reward|prize|cashback)|claim\s+your\s+(?:prize|reward|bonus|cashback\s+now))\b/i,
    explanation:
      "Claims you won a prize, lottery, or unexpected cashback that requires action to claim.",
  },
  {
    id: "offer-unsolicited-job-telegram",
    category: "UNREALISTIC_OFFER",
    label: "Job offer moving to Telegram/WhatsApp or requesting registration",
    severity: "medium",
    weight: 18,
    pattern:
      /\b(?:hr\s+(?:recruitment\s+)?team|recruitment\s+team|shortlisted\s+for|selected\s+for\s+(?:a\s+)?(?:job|role|interview)|part[- ]time\s+job)\b[\s\S]{0,160}\b(?:telegram|whatsapp|click\s+the\s+link|joining\s+fee|registration|hr\s+manager)\b/i,
    explanation:
      "Presents an unsolicited job pitch directing you to private chat apps or asking for quick registration.",
  },

  // 7. Pressure to click or act immediately
  {
    id: "action-click-now",
    category: "IMMEDIATE_ACTION",
    label: "Pressure to click a link, message, or call immediately",
    severity: "medium",
    weight: 16,
    pattern:
      /\b(?:click\s+(?:here|the\s+link|below|now|immediately)|tap\s+(?:here|the\s+link)|open\s+this\s+link|through\s+this\s+link|via\s+this\s+link|call\s+(?:this\s+number\s+)?(?:immediately|urgently|now)|reply\s+(?:immediately|urgently|asap)|message\s+(?:our\s+|us\s+)?[\w\s]{0,30}\b(?:now|immediately|today))\b/i,
    explanation:
      "Pressures you to click a link, message an unverified contact, call an unverified number, or reply right away.",
  },
];

const UPI_URI_REGEX = /\bupi:\/\/[^\s<>"')\]}]+/gi;

const URL_REGEX =
  /\b(?<!upi:\/\/)((?:https?:\/\/|www\.)[^\s<>"')\]}]+|(?:[a-z0-9-]+\.)+(?:com|in|net|org|co|io|ly|me|xyz|top|info|biz|click|link|cc|tk|ml|ga|cf|gq|icu|vip|shop|online|site|app|live|ru|t\.ly)(?:\/[^\s<>"')\]}]*)?)/gi;

interface ParsedUrlInfo {
  hostname: string;
  pathname: string;
  hasUserInfo: boolean;
  isIpHost: boolean;
}

function parseUrlSafely(rawUrl: string): ParsedUrlInfo | null {
  const trimmed = rawUrl.trim();
  if (!trimmed || /\s/.test(trimmed)) {
    return null;
  }

  const candidate = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  try {
    const parsed = new URL(candidate);
    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
    if (!hostname || hostname.includes("..")) {
      return null;
    }

    const isIpv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname);
    const isIpv6 = hostname.startsWith("[") && hostname.endsWith("]");
    const hasDot = hostname.includes(".");

    if (!hasDot && !isIpv4 && !isIpv6) {
      return null;
    }

    return {
      hostname,
      pathname: parsed.pathname.toLowerCase(),
      hasUserInfo: Boolean(parsed.username || parsed.password),
      isIpHost: isIpv4 || isIpv6,
    };
  } catch {
    return null;
  }
}

function isTrustedOfficialHostname(hostname: string): boolean {
  return TRUSTED_OFFICIAL_DOMAINS.some(
    (trusted) => hostname === trusted || hostname.endsWith(`.${trusted}`)
  );
}

export function isShortenerUrl(rawUrl: string): boolean {
  const parsed = parseUrlSafely(rawUrl);
  if (!parsed) {
    return false;
  }

  return URL_SHORTENER_DOMAINS.some(
    (domain) =>
      parsed.hostname === domain || parsed.hostname.endsWith(`.${domain}`)
  );
}

export function looksLikeLookalikeOrRiskyUrl(rawUrl: string): boolean {
  const parsed = parseUrlSafely(rawUrl);
  if (!parsed) {
    return false;
  }

  const { hostname, hasUserInfo, isIpHost } = parsed;

  if (isIpHost || hasUserInfo) {
    return true;
  }

  if (hostname.includes("xn--")) {
    return true;
  }

  if (isTrustedOfficialHostname(hostname)) {
    return false;
  }

  const tld = hostname.split(".").pop() ?? "";
  if (RISKY_TLDS.includes(tld)) {
    return true;
  }

  // Detect embedded trusted domain prefixes in a different domain, e.g. sbi.co.in.example.com
  const embedsTrustedDomain = TRUSTED_OFFICIAL_DOMAINS.some(
    (trusted) => trusted.includes(".") && hostname.includes(trusted)
  );
  if (embedsTrustedDomain) {
    return true;
  }

  // Detect deceptive bank/brand/verification words inside an untrusted hostname
  if (LOOKALIKE_HOST_TOKENS.test(hostname)) {
    return true;
  }

  return false;
}

function isRulePrecededByNegation(text: string, matchIndex: number): boolean {
  const prefixStart = Math.max(0, matchIndex - 32);
  const prefix = text.slice(prefixStart, matchIndex);
  return NEGATION_PREFIX_REGEX.test(prefix);
}

export function extractDeterministicSignals(
  message: string
): DeterministicAnalysis {
  const normalized = message.trim();
  const deobfuscated = deobfuscateCommonTerms(normalized);
  const signals: DeterministicSignal[] = [];
  const seenIds = new Set<string>();
  let totalScore = 0;

  for (const rule of SIGNAL_RULES) {
    const targetText = rule.matchDeobfuscated ? deobfuscated : normalized;
    const match = rule.pattern.exec(targetText);
    if (!match || seenIds.has(rule.id)) {
      continue;
    }

    if (
      rule.rejectIfPrecededByNegation &&
      isRulePrecededByNegation(targetText, match.index)
    ) {
      continue;
    }

    seenIds.add(rule.id);
    totalScore += rule.weight;
    signals.push({
      id: rule.id,
      category: rule.category,
      label: rule.label,
      severity: rule.severity,
      matchedText: match[0].trim(),
      explanation: rule.explanation,
    });
  }

  // Extract UPI payment deep links safely (never execute or open)
  const rawUpiUris = normalized.match(UPI_URI_REGEX) ?? [];
  const upiUris = Array.from(
    new Set(rawUpiUris.map((u) => u.replace(/[.,!?;:]+$/, "")))
  );

  for (const upiUri of upiUris) {
    const id = `payment-upi-uri-${upiUri.toLowerCase()}`;
    if (!seenIds.has(id)) {
      seenIds.add(id);
      totalScore += 18;
      signals.push({
        id,
        category: "PAYMENT_PRESSURE",
        label: "UPI payment deep-link (upi://)",
        severity: "medium",
        matchedText: upiUri,
        explanation:
          "Contains a direct UPI payment link that launches a payment app. Verify who is requesting funds before opening or entering a UPI PIN.",
      });
    }
  }

  // Extract web URLs safely (never fetch or open them)
  const textWithoutUpi = normalized.replace(UPI_URI_REGEX, " ");
  const rawUrls = textWithoutUpi.match(URL_REGEX) ?? [];
  const extractedUrls = Array.from(
    new Set(rawUrls.map((u) => u.replace(/[.,!?;:]+$/, "")))
  );

  for (const url of extractedUrls) {
    const parsed = parseUrlSafely(url);
    if (!parsed) {
      const id = `url-malformed-${url.toLowerCase()}`;
      if (!seenIds.has(id)) {
        seenIds.add(id);
        totalScore += 8;
        signals.push({
          id,
          category: "SUSPICIOUS_URL",
          label: "Malformed or irregular web link text",
          severity: "low",
          matchedText: url,
          explanation:
            "Contains link-like text that could not be parsed as a standard web address. Avoid copying or opening irregular links.",
        });
      }
      continue;
    }

    if (isShortenerUrl(url)) {
      const id = `url-shortener-${url.toLowerCase()}`;
      if (!seenIds.has(id)) {
        seenIds.add(id);
        totalScore += 22;
        signals.push({
          id,
          category: "SUSPICIOUS_URL",
          label: "Shortened URL hides real destination",
          severity: "high",
          matchedText: url,
          explanation:
            "Uses a link shortener, which hides the actual website address before you click.",
        });
      }
    } else if (looksLikeLookalikeOrRiskyUrl(url)) {
      const id = `url-risky-${url.toLowerCase()}`;
      if (!seenIds.has(id)) {
        seenIds.add(id);
        totalScore += 22;
        signals.push({
          id,
          category: "SUSPICIOUS_URL",
          label: "Suspicious hostname or lookalike domain pattern",
          severity: "high",
          matchedText: url,
          explanation:
            "Uses a deceptive subdomain, untrusted domain extension, IP host, or brand-like hostname that does not match an official verified domain.",
        });
      }
    } else {
      const id = `url-present-${url.toLowerCase()}`;
      if (!seenIds.has(id)) {
        seenIds.add(id);
        totalScore += 8;
        signals.push({
          id,
          category: "SUSPICIOUS_URL",
          label: "Contains an external web link",
          severity: "low",
          matchedText: url,
          explanation:
            "Includes a web link. Always confirm the domain through an official app or bookmark before opening.",
        });
      }
    }
  }

  const categoriesDetected = Array.from(
    new Set(signals.map((s) => s.category))
  );

  const summary =
    signals.length === 0
      ? "No obvious deterministic scam indicators matched in the message text."
      : `Detected ${signals.length} rule-based indicator(s) across ${categoriesDetected.length} category/categories: ${categoriesDetected.join(", ")}.`;

  return {
    signals,
    categoriesDetected,
    extractedUrls,
    signalScore: Math.min(100, totalScore),
    summary,
  };
}

/**
 * Builds an honest, explicitly rule-based fallback report when AI analysis is
 * unavailable. It never claims AI verification and never declares a message safe.
 * Note: A single low-severity keyword alone will not trigger HIGH risk.
 */
export function buildRuleBasedFallbackReport(
  message: string,
  deterministic: DeterministicAnalysis,
  unavailableReason: string
): AnalysisReport {
  const { signals, categoriesDetected, signalScore } = deterministic;
  const trimmed = message.trim();

  const highSeverityCount = signals.filter((s) => s.severity === "high").length;

  let riskLevel: RiskLevel = "INSUFFICIENT_INFORMATION";
  let shortVerdict =
    "Rule-based pre-scan only: AI analysis was unavailable, and there is not enough clear evidence from text rules alone.";

  if (trimmed.length < 15 && signals.length === 0) {
    riskLevel = "INSUFFICIENT_INFORMATION";
    shortVerdict =
      "Too little information to assess reliably (rule-based pre-scan only).";
  } else if (
    (highSeverityCount >= 2 ||
      (highSeverityCount >= 1 && categoriesDetected.length >= 2) ||
      signalScore >= 45) &&
    signals.length >= 2
  ) {
    riskLevel = "HIGH";
    shortVerdict =
      "High risk indicators detected by rule-based scan (AI verification unavailable).";
  } else if (signalScore >= 18 || highSeverityCount >= 1) {
    riskLevel = "MEDIUM";
    shortVerdict =
      "Suspicious indicators detected by rule-based scan (AI verification unavailable).";
  } else {
    riskLevel = "LOW";
    shortVerdict =
      "No major rule-based red flags matched, though this does not guarantee safety (AI unavailable).";
  }

  const confidence =
    riskLevel === "INSUFFICIENT_INFORMATION"
      ? 25
      : Math.min(78, Math.max(35, 30 + Math.round(signalScore * 0.45)));

  const evidence = signals.slice(0, 6).map((s) => ({
    excerpt: s.matchedText,
    explanation: s.explanation,
  }));

  const detectedPatterns = Array.from(new Set(signals.map((s) => s.label)));

  return {
    riskLevel,
    shortVerdict,
    confidence,
    confidenceNote:
      "Estimated rule-based confidence only — AI context analysis did not run.",
    explanation: `${unavailableReason} Based strictly on automated pattern matching, PausePoint found ${signals.length} indicator(s). Because rule-based matching cannot read full context or tone, please verify independently before acting.`,
    detectedPatterns,
    evidence,
    warningSignals: signals.map((s) => `${s.label}: "${s.matchedText}"`),
    recommendedActions: [
      "Do not click any links, call numbers listed in the message, or reply until you verify independently.",
      "Never share an OTP, PIN, CVV, password, or bank login details with anyone.",
      "If the message claims to be your bank, courier, or a government office, check directly through their official app, website, or phone number printed on your card.",
      "Ask a trusted family member or friend to review the message with you if you feel rushed or pressured.",
    ],
    limitations: [
      "This result is rule-based only and NOT AI-verified.",
      "PausePoint does not open URLs, verify phone numbers, or check real bank or courier records.",
      "Even when few indicators match, a message is never guaranteed safe.",
    ],
    analysisMode: "rule-based-fallback",
    isAiVerified: false,
    deterministicSignals: signals,
  };
}
