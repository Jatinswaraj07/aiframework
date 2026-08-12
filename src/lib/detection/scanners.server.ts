import type { Indicator, IntelResult, ScanResult } from "./types";
import {
  analyzeContentHeuristics,
  analyzeUrlHeuristics,
  extractUrls,
  normalizeUrl,
  validateUrl,
} from "./engine.server";
import { lookupIntel } from "./intel.server";
import { analyzeUrls, enforceRateLimit, finalizeScan, logAudit, ScanError } from "./orchestrator.server";
import { detectKind, extractText, MAX_FILE_BYTES, sanitizeFilename } from "./extract.server";

export async function runUrlScan(userId: string, raw: string): Promise<ScanResult> {
  const v = validateUrl(raw);
  if (!v.ok || !v.url) throw new ScanError(v.error ?? "Invalid URL.", 400);
  await enforceRateLimit(userId, "scan");
  const normalized = normalizeUrl(v.url);
  const { indicators } = analyzeUrlHeuristics(normalized);
  const intel = await lookupIntel(normalized);
  return finalizeScan({
    scanType: "url",
    target: normalized,
    inputData: normalized,
    indicators,
    intel,
    extractedUrls: [normalized],
    userId,
  });
}

interface MessageInput {
  subject?: string;
  sender?: string;
  body: string;
}

export async function runMessageScan(
  userId: string,
  kind: "email" | "sms",
  input: MessageInput,
): Promise<ScanResult> {
  const body = (input.body ?? "").trim();
  if (!body) throw new ScanError("Message content is required.", 400);
  await enforceRateLimit(userId, "scan");
  const sender = (input.sender ?? "").trim();
  const senderDomain = sender.includes("@") ? (sender.split("@").pop() ?? null) : null;
  const combined = [input.subject, sender, body].filter(Boolean).join("\n");
  const indicators: Indicator[] = analyzeContentHeuristics(combined, senderDomain);
  const urls = extractUrls(combined);
  const urlAnalysis = urls.length ? await analyzeUrls(urls) : { indicators: [], intel: [] as IntelResult[] };
  indicators.push(...urlAnalysis.indicators);
  const target = kind === "email" ? input.subject?.trim() || sender || "Email message" : sender || "SMS message";
  return finalizeScan({
    scanType: kind,
    target,
    inputData: combined,
    indicators,
    intel: urlAnalysis.intel,
    extractedUrls: urls,
    contentExcerpt: body,
    userId,
  });
}

export async function runFileScan(
  userId: string,
  file: { path: string; filename: string; mime: string; size: number },
): Promise<ScanResult> {
  const safeName = sanitizeFilename(file.filename);
  if (file.size > MAX_FILE_BYTES) throw new ScanError("Files larger than 10 MB are not supported.", 400);
  const kind = detectKind(safeName, file.mime);
  if (!kind) throw new ScanError("Unsupported file type. Only PDF, DOCX and TXT files can be scanned.", 400);
  if (!file.path.startsWith(`${userId}/`) || file.path.includes("..")) {
    await logAudit(userId, "unauthorized_access_attempt", "storage", file.path, { reason: "path_mismatch" });
    throw new ScanError("You do not have access to that file.", 403);
  }
  await enforceRateLimit(userId, "scan");

  const { supabaseAdmin } = await import("@/integrations/supabase/client.server");
  const { data: blob, error } = await supabaseAdmin.storage.from("phishing-scans").download(file.path);
  if (error || !blob) throw new ScanError("The uploaded file could not be read.", 500);
  const bytes = new Uint8Array(await blob.arrayBuffer());
  if (bytes.byteLength > MAX_FILE_BYTES) throw new ScanError("Files larger than 10 MB are not supported.", 400);

  const { text, error: extractError } = await extractText(kind, bytes);
  if (extractError) throw new ScanError(extractError, 400);
  if (!text.trim()) throw new ScanError("No readable text could be extracted from this file.", 400);

  await logAudit(userId, "file_uploaded", "storage", file.path, { kind, size: file.size });

  const indicators = analyzeContentHeuristics(text, null);
  const urls = extractUrls(text);
  const urlAnalysis = urls.length ? await analyzeUrls(urls) : { indicators: [], intel: [] as IntelResult[] };
  indicators.push(...urlAnalysis.indicators);

  return finalizeScan({
    scanType: "file",
    target: safeName,
    // Only a short excerpt is retained; full document contents are not stored.
    inputData: `${safeName} · ${kind.toUpperCase()} · ${Math.round(file.size / 1024)} KB\n\nExcerpt:\n${text.slice(0, 1500)}`,
    indicators,
    intel: urlAnalysis.intel,
    extractedUrls: urls,
    contentExcerpt: text.slice(0, 4000),
    userId,
    filePath: file.path,
  });
}