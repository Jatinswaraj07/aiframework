import type { SupabaseClient } from "@supabase/supabase-js";
import {
  analyzeContentHeuristics,
  analyzeUrlHeuristics,
  buildRecommendations,
  calculateRiskScore,
  extractUrls,
  normalizeUrl,
  validateUrl,
} from "./engine.server";
import { lookupIntel } from "./intel.server";
import { generateAIExplanation } from "./ai.server";
import { classify, type Indicator, type IntelResult, type ScanKind, type ScanResult } from "./types";

export class ScanError extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

export const LIMITS = {
  scansPerHour: Number(process.env["RATE_LIMIT_SCANS_HOUR"] ?? 30),
  scansPerDay: Number(process.env["RATE_LIMIT_SCANS_DAY"] ?? 100),
  aiPerHour: Number(process.env["RATE_LIMIT_AI_HOUR"] ?? 10),
};

async function admin() {
  const { supabaseAdmin } = await import("@/integrations/supabase/client.server");
  return supabaseAdmin as unknown as SupabaseClient;
}

export async function logAudit(
  userId: string | null,
  action: string,
  resourceType?: string,
  resourceId?: string,
  metadata: Record<string, unknown> = {},
) {
  try {
    const db = await admin();
    await db.from("audit_logs").insert({
      user_id: userId,
      action,
      resource_type: resourceType ?? null,
      resource_id: resourceId ?? null,
      metadata,
    });
  } catch (e) {
    console.error("audit log failed", e instanceof Error ? e.message : "unknown");
  }
}

async function countSince(userId: string, bucket: string, since: Date): Promise<number> {
  const db = await admin();
  const { count } = await db
    .from("rate_limits")
    .select("id", { count: "exact", head: true })
    .eq("user_id", userId)
    .eq("bucket", bucket)
    .gte("created_at", since.toISOString());
  return count ?? 0;
}

export async function enforceRateLimit(userId: string, bucket: "scan" | "ai") {
  const now = Date.now();
  const hourAgo = new Date(now - 3600_000);
  if (bucket === "scan") {
    const dayAgo = new Date(now - 86_400_000);
    const [h, d] = await Promise.all([countSince(userId, "scan", hourAgo), countSince(userId, "scan", dayAgo)]);
    if (h >= LIMITS.scansPerHour || d >= LIMITS.scansPerDay) {
      await logAudit(userId, "rate_limit_violation", "scan", undefined, { hourly: h, daily: d });
      throw new ScanError("Scan rate limit reached. Please try again later.", 429);
    }
  } else {
    const h = await countSince(userId, "ai", hourAgo);
    if (h >= LIMITS.aiPerHour) return false;
  }
  const db = await admin();
  await db.from("rate_limits").insert({ user_id: userId, bucket });
  return true;
}

interface BuildArgs {
  scanType: ScanKind;
  target: string;
  inputData: string;
  indicators: Indicator[];
  intel: IntelResult[];
  extractedUrls: string[];
  contentExcerpt?: string | undefined;
  userId: string;
  filePath?: string | null | undefined;
}

export async function finalizeScan(args: BuildArgs): Promise<ScanResult> {
  const intelMalicious = args.intel.some((i) => i.status === "malicious");
  const intelClean = args.intel.some((i) => i.status === "clean");
  const { score, confidence } = calculateRiskScore({
    indicators: args.indicators,
    intelMalicious,
    intelClean,
    signalsChecked: args.indicators.length + args.intel.length,
  });
  let classification = classify(score);
  if (intelMalicious) classification = "phishing";

  let aiAvailable = false;
  let explanation = deterministicExplanation(classification, score, args.indicators, args.intel);
  let reasons = args.indicators.slice(0, 8).map((i) => i.description);
  let recommendations = buildRecommendations(classification, args.indicators);
  let finalConfidence = confidence;

  const aiAllowed = await enforceRateLimit(args.userId, "ai");
  if (aiAllowed) {
    const ai = await generateAIExplanation({
      scanType: args.scanType,
      target: args.target,
      riskScore: score,
      deterministic: classification,
      indicators: args.indicators,
      intel: args.intel,
      extractedUrls: args.extractedUrls,
      contentExcerpt: args.contentExcerpt,
    });
    if (ai) {
      aiAvailable = true;
      explanation = ai.summary;
      if (ai.reasons.length) reasons = ai.reasons;
      if (ai.recommendations.length) recommendations = ai.recommendations;
      if (!intelMalicious) finalConfidence = Math.round((confidence + ai.confidence) / 2);
    }
  }

  const db = await admin();
  const { data, error } = await db
    .from("scans")
    .insert({
      user_id: args.userId,
      scan_type: args.scanType,
      input_data: args.inputData.slice(0, 20000),
      target: args.target.slice(0, 500),
      result: classification,
      risk_score: score,
      confidence: finalConfidence,
      explanation,
      recommendations,
      intel: { providers: args.intel, reasons },
      extracted_urls: args.extractedUrls,
      ai_available: aiAvailable,
      file_path: args.filePath ?? null,
    })
    .select("id, created_at")
    .single();
  if (error) {
    console.error("scan persist failed", error.message);
    throw new ScanError("Could not save the scan result. Please try again.", 500);
  }

  if (args.indicators.length) {
    await db.from("threat_indicators").insert(
      args.indicators.slice(0, 40).map((i) => ({
        scan_id: data.id,
        indicator_type: i.indicator_type,
        indicator: i.indicator.slice(0, 300),
        severity: i.severity,
        description: i.description,
      })),
    );
  }

  await logAudit(args.userId, "scan_created", "scan", data.id, {
    scan_type: args.scanType,
    classification,
    risk_score: score,
  });

  return {
    id: data.id,
    scan_type: args.scanType,
    target: args.target,
    classification,
    risk_score: score,
    confidence: finalConfidence,
    explanation,
    reasons,
    recommendations,
    indicators: args.indicators,
    intel: args.intel,
    extracted_urls: args.extractedUrls,
    ai_available: aiAvailable,
    created_at: data.created_at,
  };
}

function deterministicExplanation(
  classification: string,
  score: number,
  indicators: Indicator[],
  intel: IntelResult[],
): string {
  const mal = intel.filter((i) => i.status === "malicious").map((i) => i.provider);
  const parts: string[] = [];
  parts.push(
    `Deterministic analysis produced a risk score of ${score}/100, classified as ${classification.toUpperCase()}.`,
  );
  if (mal.length) parts.push(`Confirmed malicious by threat intelligence: ${mal.join(", ")}.`);
  if (indicators.length) {
    parts.push(
      `${indicators.length} heuristic indicator(s) were triggered, the strongest being: ${indicators
        .slice()
        .sort((a, b) => b.weight - a.weight)
        .slice(0, 3)
        .map((i) => i.indicator_type)
        .join(", ")}.`,
    );
  } else {
    parts.push("No heuristic indicators were triggered.");
  }
  parts.push("AI explanation was unavailable, so this verdict comes from the deterministic engine only.");
  return parts.join(" ");
}

/** Runs the shared URL detection engine over one or many URLs. */
export async function analyzeUrls(urls: string[]): Promise<{ indicators: Indicator[]; intel: IntelResult[] }> {
  const indicators: Indicator[] = [];
  const intel: IntelResult[] = [];
  for (const u of urls.slice(0, 5)) {
    const { indicators: heur } = analyzeUrlHeuristics(u);
    for (const h of heur) indicators.push({ ...h, indicator: `${h.indicator} (${hostOf(u)})` });
    const res = await lookupIntel(u);
    for (const r of res) intel.push({ ...r, provider: `${r.provider} · ${hostOf(u)}` });
  }
  return { indicators, intel };
}

function hostOf(u: string): string {
  const v = validateUrl(u);
  return v.ok && v.url ? v.url.hostname : u.slice(0, 40);
}

export { analyzeContentHeuristics, extractUrls, normalizeUrl, validateUrl, analyzeUrlHeuristics };