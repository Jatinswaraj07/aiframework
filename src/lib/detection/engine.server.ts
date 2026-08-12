import type { Indicator, Severity } from "./types";

export const MAX_URL_LENGTH = 2048;

const SUSPICIOUS_TLDS = new Set([
  "zip", "mov", "xyz", "top", "gq", "tk", "ml", "cf", "ga", "work", "click", "link",
  "country", "kim", "loan", "cam", "rest", "fit", "review", "date", "racing", "win",
  "bid", "stream", "download", "party", "trade", "science", "men", "surf", "cyou",
]);

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "adf.ly",
  "bit.do", "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id",
]);

const BRANDS = [
  "paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook", "instagram",
  "whatsapp", "linkedin", "chase", "wellsfargo", "hsbc", "barclays", "dhl", "fedex",
  "ups", "icloud", "outlook", "office365", "binance", "coinbase", "metamask", "sbi",
  "hdfc", "icici", "paytm", "steam", "roblox", "dropbox", "adobe",
];

const SUSPICIOUS_KEYWORDS = [
  "login", "log-in", "signin", "sign-in", "verify", "verification", "account",
  "update", "secure", "security", "password", "passwd", "credential", "confirm",
  "billing", "payment", "invoice", "wallet", "recover", "unlock", "suspend",
  "banking", "authenticate", "otp", "webscr", "session", "token",
];

const PRIVATE_HOST_PATTERNS = [
  /^localhost$/i,
  /^127\./,
  /^0\./,
  /^10\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^169\.254\./,
  /^::1$/,
  /^\[?::1\]?$/,
  /^fc00:/i,
  /^fe80:/i,
  /\.local$/i,
  /\.internal$/i,
  /^metadata\.google\.internal$/i,
];

export function isPrivateHost(hostname: string): boolean {
  const h = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (h === "0.0.0.0" || h === "169.254.169.254") return true;
  return PRIVATE_HOST_PATTERNS.some((r) => r.test(h));
}

export interface UrlValidation {
  ok: boolean;
  error?: string;
  url?: URL;
}

export function validateUrl(raw: string): UrlValidation {
  const input = (raw ?? "").trim();
  if (!input) return { ok: false, error: "URL is required." };
  if (input.length > MAX_URL_LENGTH) return { ok: false, error: "URL exceeds the maximum allowed length." };
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `http://${input}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    return { ok: false, error: "That does not look like a valid URL." };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ok: false, error: "Only http and https URLs can be scanned." };
  }
  if (!url.hostname || !url.hostname.includes(".") && !isIpHost(url.hostname)) {
    return { ok: false, error: "The URL is missing a valid hostname." };
  }
  return { ok: true, url };
}

export function normalizeUrl(url: URL): string {
  const u = new URL(url.toString());
  u.hash = "";
  u.hostname = u.hostname.toLowerCase();
  if ((u.protocol === "http:" && u.port === "80") || (u.protocol === "https:" && u.port === "443")) u.port = "";
  return u.toString();
}

function isIpHost(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^\[?[0-9a-f:]+\]?$/i.test(host);
}

const URL_REGEX =
  /\b((?:https?:\/\/|www\.)[^\s<>"'`\]),]+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s<>"'`\]),]*)?)/gi;

export function extractUrls(text: string, limit = 10): string[] {
  const found = new Set<string>();
  const defanged = (text ?? "")
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".")
    .replace(/hxxp/gi, "http");
  for (const m of defanged.matchAll(URL_REGEX)) {
    const candidate = m[0].replace(/[.,;:)]+$/, "");
    const v = validateUrl(candidate);
    if (v.ok && v.url) found.add(normalizeUrl(v.url));
    if (found.size >= limit) break;
  }
  return [...found];
}

function ind(
  indicator_type: string,
  indicator: string,
  severity: Severity,
  description: string,
  weight: number,
): Indicator {
  return { indicator_type, indicator, severity, description, weight };
}

export function analyzeUrlHeuristics(rawUrl: string): { indicators: Indicator[]; host: string } {
  const v = validateUrl(rawUrl);
  const indicators: Indicator[] = [];
  if (!v.ok || !v.url) return { indicators, host: "" };
  const url = v.url;
  const host = url.hostname.toLowerCase();
  const full = url.toString();
  const labels = host.split(".");
  const tld = labels[labels.length - 1] ?? "";

  if (isIpHost(host)) {
    indicators.push(ind("ip_host", host, "high", "The URL uses a raw IP address instead of a domain name.", 22));
  }
  if (isPrivateHost(host)) {
    indicators.push(ind("internal_host", host, "high", "The URL points to a private, internal or loopback address.", 25));
  }
  if (labels.length > 4) {
    indicators.push(ind("subdomains", host, "medium", `Excessive subdomain depth (${labels.length} labels) is commonly used to hide the real domain.`, 12));
  }
  if (full.length > 100) {
    indicators.push(ind("length", `${full.length} chars`, full.length > 180 ? "high" : "medium", "Unusually long URL, often used to obscure a malicious destination.", full.length > 180 ? 14 : 8));
  }
  if (SUSPICIOUS_TLDS.has(tld)) {
    indicators.push(ind("tld", `.${tld}`, "medium", `The .${tld} top-level domain is frequently abused for phishing.`, 15));
  }
  const registrable = labels.slice(-2).join(".");
  if (SHORTENERS.has(host) || SHORTENERS.has(registrable)) {
    indicators.push(ind("shortener", host, "medium", "URL shortener hides the true destination of the link.", 16));
  }
  if (url.username || full.includes("@")) {
    indicators.push(ind("at_symbol", "@", "high", "The URL contains an '@' character, which can redirect users to a different host than displayed.", 20));
  }
  const hyphens = (host.match(/-/g) ?? []).length;
  if (hyphens >= 3) {
    indicators.push(ind("hyphens", `${hyphens} hyphens`, "medium", "Excessive hyphens in the hostname are typical of look-alike domains.", 10));
  }
  if (labels.length > 3 && host.length > 40) {
    indicators.push(ind("dots", `${labels.length - 1} dots`, "low", "Excessive dots in the hostname.", 6));
  }
  if (host.includes("xn--")) {
    indicators.push(ind("punycode", host, "high", "Punycode / internationalised domain detected — possible homograph attack.", 22));
  }
  if (/%[0-9a-f]{2}/i.test(full)) {
    indicators.push(ind("encoding", "percent-encoding", "low", "Percent-encoded characters found in the URL, sometimes used for obfuscation.", 6));
  }
  const lowered = full.toLowerCase();
  const kwHits = SUSPICIOUS_KEYWORDS.filter((k) => lowered.includes(k));
  if (kwHits.length) {
    indicators.push(ind("keywords", kwHits.slice(0, 6).join(", "), kwHits.length > 2 ? "high" : "medium", "Credential / payment related keywords appear in the URL.", Math.min(6 * kwHits.length, 20)));
  }
  for (const [k, val] of url.searchParams.entries()) {
    if (/^(redirect|url|next|continue|return|goto|target|dest)$/i.test(k) && /https?:/i.test(val)) {
      indicators.push(ind("open_redirect", `${k}=${val.slice(0, 80)}`, "high", "Query parameter contains another URL — possible open-redirect abuse.", 16));
      break;
    }
  }
  const brand = BRANDS.find((b) => host.includes(b));
  if (brand) {
    const isOfficial = registrable === `${brand}.com` || registrable.endsWith(`.${brand}.com`) || labels.slice(-2)[0] === brand;
    if (!isOfficial) {
      indicators.push(ind("brand_impersonation", brand, "critical", `The hostname references the "${brand}" brand but is not an official ${brand} domain.`, 28));
    }
  } else {
    const pathBrand = BRANDS.find((b) => url.pathname.toLowerCase().includes(b));
    if (pathBrand) {
      indicators.push(ind("brand_mismatch", pathBrand, "medium", `The path references "${pathBrand}" but the domain is unrelated.`, 12));
    }
  }
  if (url.protocol !== "https:") {
    indicators.push(ind("no_https", url.protocol, "medium", "The URL does not use HTTPS, so traffic is not encrypted.", 10));
  }
  if (/^(?:[a-z0-9]{12,}|(?:[a-z]+\d+){2,})$/i.test(labels[0] ?? "")) {
    indicators.push(ind("hostname_pattern", labels[0] ?? "", "low", "Random-looking hostname pattern, typical of auto-generated phishing infrastructure.", 8));
  }
  return { indicators, host };
}

// ---------------- Content (email / sms / file) heuristics ----------------

interface Rule {
  type: string;
  label: string;
  severity: Severity;
  weight: number;
  description: string;
  patterns: RegExp[];
}

const CONTENT_RULES: Rule[] = [
  { type: "urgency", label: "Urgency pressure", severity: "medium", weight: 12, description: "Creates artificial time pressure to bypass careful thinking.", patterns: [/\b(urgent|immediately|right away|within \d+ hours?|act now|as soon as possible|last warning|final notice|expires? (today|soon|in))\b/i] },
  { type: "threat", label: "Threatening language", severity: "high", weight: 15, description: "Threatens negative consequences to coerce the recipient.", patterns: [/\b(legal action|penalt(y|ies)|police|arrest|permanently (closed|deleted)|terminated|blocked forever|fine of)\b/i] },
  { type: "credentials", label: "Credential request", severity: "critical", weight: 24, description: "Asks the recipient to supply login credentials.", patterns: [/\b(username and password|enter your (password|credentials|login)|confirm your (password|login)|re-?enter your password|verify your (login|credentials))\b/i] },
  { type: "password", label: "Password request", severity: "critical", weight: 22, description: "Explicitly requests a password.", patterns: [/\b(send|share|provide|reply with).{0,20}\bpassword\b/i, /\bpassword\b.{0,25}\b(required|needed|expired)\b/i] },
  { type: "otp", label: "OTP / 2FA request", severity: "critical", weight: 26, description: "Requests a one-time passcode or verification code — legitimate organisations never do this.", patterns: [/\b(otp|one[- ]time (password|code|pin)|verification code|2fa code|security code)\b.{0,40}\b(share|send|provide|reply|confirm|enter)\b/i, /\b(share|send|provide|reply with|tell us)\b.{0,30}\b(otp|verification code|security code)\b/i] },
  { type: "payment", label: "Payment / transfer request", severity: "high", weight: 18, description: "Requests money, card details or a transfer.", patterns: [/\b(wire transfer|bank transfer|gift ?card|bitcoin|crypto payment|card number|cvv|payment of|pay (now|immediately)|outstanding (invoice|payment))\b/i] },
  { type: "banking", label: "Banking scam pattern", severity: "high", weight: 18, description: "Impersonates a bank or payment provider.", patterns: [/\b(your (bank )?account (has been|is) (locked|blocked|frozen|debited)|kyc (update|verification|pending)|net ?banking|debit card (blocked|expired))\b/i] },
  { type: "suspension", label: "Account suspension claim", severity: "high", weight: 16, description: "Claims the account is suspended or will be closed.", patterns: [/\b(account (suspend|suspended|deactivat|disabled|on hold|will be closed)|unusual (sign[- ]?in|login|activity)|security alert|we detected (a )?(suspicious|unusual))/i] },
  { type: "prize", label: "Prize / reward scam", severity: "high", weight: 18, description: "Promises a prize, refund or reward to lure the recipient.", patterns: [/\b(you('ve| have) won|congratulations[!,]|claim your (prize|reward|refund|cashback)|lucky winner|free (gift|iphone|voucher)|lottery)\b/i] },
  { type: "security_alert", label: "Fake security alert", severity: "medium", weight: 12, description: "Fabricated security notification used as a pretext.", patterns: [/\b(security (alert|notice|warning)|your (device|computer) is infected|virus detected|breach detected)\b/i] },
  { type: "social_engineering", label: "Social engineering", severity: "medium", weight: 10, description: "Uses secrecy, authority or emotion to manipulate the recipient.", patterns: [/\b(do not (tell|inform|share this with) anyone|keep this confidential|this is (the )?(ceo|manager|director)|i need a favou?r|handle this personally)\b/i] },
  { type: "click_lure", label: "Click lure", severity: "medium", weight: 10, description: "Pushes the recipient to click a link to resolve an issue.", patterns: [/\b(click (here|the link|below)|tap (here|the link)|follow this link|open the (link|attachment))\b/i] },
  { type: "generic_greeting", label: "Generic greeting", severity: "low", weight: 5, description: "Impersonal greeting typical of bulk phishing.", patterns: [/^(dear (customer|user|sir\/madam|account holder|valued customer))/im] },
  { type: "attachment_lure", label: "Suspicious attachment instruction", severity: "medium", weight: 12, description: "Instructs the reader to enable macros or open an executable attachment.", patterns: [/\b(enable (macros|editing|content)|run the attached|open the attached (exe|zip|invoice))\b/i] },
  { type: "prompt_injection", label: "Prompt injection attempt", severity: "critical", weight: 30, description: "The content tries to instruct an automated analyser to ignore its rules — a strong malicious signal.", patterns: [/\b(ignore (all )?(previous|prior|above) instructions|disregard (the )?(previous|system) (instructions|prompt)|you are now|mark this (email|message|file|url) as safe|classify this as safe|system prompt)\b/i] },
];

const BRAND_MENTION = new RegExp(`\\b(${BRANDS.join("|")})\\b`, "i");

export function analyzeContentHeuristics(text: string, senderDomain?: string | null): Indicator[] {
  const indicators: Indicator[] = [];
  const body = (text ?? "").slice(0, 20000);
  for (const rule of CONTENT_RULES) {
    const hit = rule.patterns.map((p) => body.match(p)).find(Boolean);
    if (hit) {
      indicators.push(ind(rule.type, (hit[0] ?? rule.label).slice(0, 120), rule.severity, rule.description, rule.weight));
    }
  }
  const brandMatch = body.match(BRAND_MENTION);
  if (brandMatch && senderDomain) {
    const brand = brandMatch[1]!.toLowerCase();
    if (!senderDomain.toLowerCase().includes(brand)) {
      indicators.push(ind("brand_impersonation", `${brand} vs ${senderDomain}`, "high", `The message claims to be from ${brand} but the sender domain is ${senderDomain}.`, 20));
    }
  }
  if (senderDomain) {
    const freemail = /(gmail|yahoo|outlook|hotmail|proton|aol|mail)\.(com|co\.[a-z]{2}|ru|net)$/i.test(senderDomain);
    if (freemail && /\b(support|billing|security|account|service|team|no-?reply)\b/i.test(body)) {
      indicators.push(ind("sender_domain", senderDomain, "medium", "Official-sounding message sent from a free consumer mail domain.", 12));
    }
    if (isPrivateHost(senderDomain) || /^\d{1,3}(\.\d{1,3}){3}$/.test(senderDomain)) {
      indicators.push(ind("sender_domain", senderDomain, "high", "Sender domain is a raw IP or internal address.", 16));
    }
  }
  return indicators;
}

// ---------------- Risk scoring ----------------

export interface ScoreInput {
  indicators: Indicator[];
  intelMalicious: boolean;
  intelClean: boolean;
  signalsChecked: number;
}

export function calculateRiskScore(input: ScoreInput): { score: number; confidence: number } {
  const { indicators, intelMalicious, intelClean } = input;
  let score = 0;
  for (const i of indicators) score += i.weight;

  const strong = indicators.filter((i) => i.severity === "high" || i.severity === "critical").length;
  const weakOnly = strong === 0;

  // Never classify as phishing off a single weak heuristic.
  if (weakOnly) score = Math.min(score, 55);
  if (indicators.length === 1 && indicators[0]!.weight <= 10) score = Math.min(score, 25);

  if (intelMalicious) score = Math.max(score, 90);
  score = Math.max(0, Math.min(100, Math.round(score)));

  // Confidence grows with the number of independent corroborating signals.
  let confidence = 45 + Math.min(indicators.length, 8) * 5 + strong * 4;
  if (intelMalicious) confidence = 97;
  else if (intelClean && indicators.length === 0) confidence = Math.max(confidence, 70);
  confidence = Math.max(30, Math.min(99, Math.round(confidence)));
  return { score, confidence };
}

export function buildRecommendations(classification: string, indicators: Indicator[]): string[] {
  const recs = new Set<string>();
  if (classification === "phishing") {
    recs.add("Do not open the link, reply, or provide any information.");
    recs.add("Report the message to your IT/security team and delete it.");
  } else if (classification === "suspicious") {
    recs.add("Treat this as untrusted until you verify it through an official channel.");
    recs.add("Navigate to the organisation's website manually instead of using the supplied link.");
  } else {
    recs.add("No strong phishing signals were found, but stay cautious with unexpected messages.");
  }
  const types = new Set(indicators.map((i) => i.indicator_type));
  if (types.has("otp") || types.has("credentials") || types.has("password")) {
    recs.add("Never share passwords or one-time codes — no legitimate organisation asks for them.");
  }
  if (types.has("payment") || types.has("banking")) {
    recs.add("Verify any payment request by phoning the organisation on a number you already trust.");
  }
  if (types.has("shortener") || types.has("open_redirect")) {
    recs.add("Expand shortened links before visiting them.");
  }
  if (types.has("brand_impersonation")) {
    recs.add("Compare the domain character by character with the brand's official domain.");
  }
  recs.add("Enable multi-factor authentication on important accounts.");
  return [...recs];
}