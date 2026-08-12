import type { IntelResult } from "./types";
import { isPrivateHost, validateUrl } from "./engine.server";

const TIMEOUT_MS = 6000;

async function post(url: string, body: URLSearchParams, headers: Record<string, string> = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    return await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
      body,
      signal: ctrl.signal,
      redirect: "error",
    });
  } finally {
    clearTimeout(t);
  }
}

/**
 * URLhaus (abuse.ch) reputation lookup. Only the URL string is submitted to the
 * provider's API — the scanned URL is never fetched directly (SSRF protection).
 */
export async function checkUrlhaus(rawUrl: string): Promise<IntelResult> {
  const v = validateUrl(rawUrl);
  if (!v.ok || !v.url || isPrivateHost(v.url.hostname)) {
    return { provider: "URLhaus", status: "unavailable", detail: "Lookup skipped for internal or invalid address." };
  }
  const key = process.env["URLHAUS_AUTH_KEY"];
  try {
    const res = await post(
      "https://urlhaus-api.abuse.ch/v1/url/",
      new URLSearchParams({ url: v.url.toString() }),
      key ? { "Auth-Key": key } : {},
    );
    if (!res.ok) return { provider: "URLhaus", status: "unavailable", detail: `Provider returned HTTP ${res.status}.` };
    const data = (await res.json()) as { query_status?: string; threat?: string; url_status?: string; tags?: string[] };
    if (data.query_status === "ok") {
      return {
        provider: "URLhaus",
        status: "malicious",
        detail: `Listed on URLhaus (${data.threat ?? "malicious url"}, status: ${data.url_status ?? "unknown"}${data.tags?.length ? `, tags: ${data.tags.slice(0, 4).join("/")}` : ""}).`,
      };
    }
    if (data.query_status === "no_results") {
      return { provider: "URLhaus", status: "clean", detail: "Not listed in the URLhaus malware URL database." };
    }
    return { provider: "URLhaus", status: "unavailable", detail: "Provider did not return a usable answer." };
  } catch {
    return { provider: "URLhaus", status: "unavailable", detail: "Provider unreachable." };
  }
}

/** PhishTank confirmed-phishing lookup. Credentials stay server-side. */
export async function checkPhishTank(rawUrl: string): Promise<IntelResult> {
  const v = validateUrl(rawUrl);
  if (!v.ok || !v.url || isPrivateHost(v.url.hostname)) {
    return { provider: "PhishTank", status: "unavailable", detail: "Lookup skipped for internal or invalid address." };
  }
  const appKey = process.env["PHISHTANK_APP_KEY"];
  const params = new URLSearchParams({ url: v.url.toString(), format: "json" });
  if (appKey) params.set("app_key", appKey);
  try {
    const res = await post("https://checkurl.phishtank.com/checkurl/", params, {
      "User-Agent": "phishtank/aegis-phishing-scanner",
    });
    if (!res.ok) return { provider: "PhishTank", status: "unavailable", detail: `Provider returned HTTP ${res.status}.` };
    const data = (await res.json()) as {
      results?: { in_database?: boolean; valid?: boolean; verified?: boolean; phish_detail_page?: string };
    };
    const r = data.results;
    if (!r) return { provider: "PhishTank", status: "unavailable", detail: "Provider did not return a usable answer." };
    if (r.in_database && r.valid) {
      return {
        provider: "PhishTank",
        status: "malicious",
        detail: `Confirmed phishing entry in PhishTank${r.verified ? " (verified)" : ""}.`,
      };
    }
    return { provider: "PhishTank", status: "clean", detail: "No confirmed phishing entry in PhishTank." };
  } catch {
    return { provider: "PhishTank", status: "unavailable", detail: "Provider unreachable." };
  }
}

export async function lookupIntel(url: string): Promise<IntelResult[]> {
  const [pt, uh] = await Promise.all([checkPhishTank(url), checkUrlhaus(url)]);
  return [pt, uh];
}

export async function providerHealth(): Promise<IntelResult[]> {
  return lookupIntel("https://example.com/");
}