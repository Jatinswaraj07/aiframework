export type Classification = "safe" | "suspicious" | "phishing";
export type Severity = "low" | "medium" | "high" | "critical";
export type ScanKind = "url" | "email" | "sms" | "file";

export interface Indicator {
  indicator_type: string;
  indicator: string;
  severity: Severity;
  description: string;
  weight: number;
}

export interface IntelResult {
  provider: string;
  status: "clean" | "malicious" | "unavailable";
  detail: string;
}

export interface ScanResult {
  id?: string;
  scan_type: ScanKind;
  target: string;
  classification: Classification;
  risk_score: number;
  confidence: number;
  explanation: string;
  reasons: string[];
  recommendations: string[];
  indicators: Indicator[];
  intel: IntelResult[];
  extracted_urls: string[];
  ai_available: boolean;
  created_at: string;
}

export const DISCLAIMER =
  "Detection results are based on available threat intelligence, heuristics and AI analysis. No automated scanner can guarantee complete safety.";

export function classify(score: number): Classification {
  if (score >= 60) return "phishing";
  if (score >= 30) return "suspicious";
  return "safe";
}