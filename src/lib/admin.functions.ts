import { createServerFn } from "@tanstack/react-start";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { z } from "zod";

/** Server-side admin authorisation. Never trust a client-supplied role. */
async function assertAdmin(context: { supabase: any; userId: string }) {
  const { data, error } = await context.supabase.rpc("has_role", { _user_id: context.userId, _role: "admin" });
  if (error || data !== true) {
    const { logAudit } = await import("@/lib/detection/orchestrator.server");
    await logAudit(context.userId, "unauthorized_access_attempt", "admin", undefined, {});
    throw new Error("Admin access required.");
  }
  const { supabaseAdmin } = await import("@/integrations/supabase/client.server");
  return supabaseAdmin;
}

export const getAdminOverview = createServerFn({ method: "GET" })
  .middleware([requireSupabaseAuth])
  .handler(async ({ context }) => {
    const db = await assertAdmin(context);
    const dayAgo = new Date(Date.now() - 86400000).toISOString();
    const anyDb = db as any;
    const count = async (table: string, build: (q: any) => any) => {
      const { count: c } = await build(anyDb.from(table).select("id", { count: "exact", head: true }));
      return c ?? 0;
    };
    const [users, totalScans, scansToday, phishing, suspicious, safe, files, ai, rateViolations, activeUsers] =
      await Promise.all([
        count("profiles", (q: any) => q),
        count("scans", (q: any) => q),
        count("scans", (q: any) => q.gte("created_at", dayAgo)),
        count("scans", (q: any) => q.eq("result", "phishing")),
        count("scans", (q: any) => q.eq("result", "suspicious")),
        count("scans", (q: any) => q.eq("result", "safe")),
        count("scans", (q: any) => q.eq("scan_type", "file")),
        count("scans", (q: any) => q.eq("ai_available", true)),
        count("audit_logs", (q: any) => q.eq("action", "rate_limit_violation")),
        anyDb
          .from("scans")
          .select("user_id")
          .gte("created_at", new Date(Date.now() - 7 * 86400000).toISOString())
          .limit(2000)
          .then((r: any) => new Set((r.data ?? []).map((x: any) => x.user_id)).size),
      ]);
    return { users, activeUsers, totalScans, scansToday, phishing, suspicious, safe, files, ai, rateViolations };
  });

export const getAdminUsers = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) =>
    z.object({ search: z.string().max(200).default(""), page: z.number().int().min(1).default(1) }).parse(d),
  )
  .handler(async ({ data, context }) => {
    const db = await assertAdmin(context);
    const pageSize = 20;
    const from = (data.page - 1) * pageSize;
    let q = db.from("profiles").select("id, full_name, email, created_at", { count: "exact" });
    if (data.search.trim()) {
      const s = data.search.trim().replace(/[%_,]/g, "");
      q = q.or(`email.ilike.%${s}%,full_name.ilike.%${s}%`);
    }
    const { data: rows, count } = await q.order("created_at", { ascending: false }).range(from, from + pageSize - 1);
    const ids = (rows ?? []).map((r: any) => r.id);
    const { data: roles } = await db.from("user_roles").select("user_id, role").in("user_id", ids.length ? ids : [""]);
    const { data: scans } = await db.from("scans").select("user_id, created_at").in("user_id", ids.length ? ids : [""]);
    const users = (rows ?? []).map((r: any) => {
      const userScans = (scans ?? []).filter((s: any) => s.user_id === r.id);
      return {
        ...r,
        roles: (roles ?? []).filter((x: any) => x.user_id === r.id).map((x: any) => x.role),
        scanCount: userScans.length,
        lastActivity:
          userScans.map((s: any) => s.created_at).sort().reverse()[0] ?? null,
      };
    });
    return { users, total: count ?? 0, pageSize };
  });

export const setUserRole = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) =>
    z.object({ userId: z.string().uuid(), role: z.enum(["user", "admin"]), grant: z.boolean() }).parse(d),
  )
  .handler(async ({ data, context }) => {
    const db = await assertAdmin(context);
    if (data.userId === context.userId && data.role === "admin" && !data.grant) {
      throw new Error("You cannot remove your own admin role.");
    }
    if (data.grant) {
      await db.from("user_roles").upsert({ user_id: data.userId, role: data.role }, { onConflict: "user_id,role" });
    } else {
      await db.from("user_roles").delete().eq("user_id", data.userId).eq("role", data.role);
    }
    const { logAudit } = await import("@/lib/detection/orchestrator.server");
    await logAudit(context.userId, "role_changed", "user", data.userId, { role: data.role, granted: data.grant });
    return { ok: true };
  });

export const getAdminScans = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) =>
    z
      .object({
        search: z.string().max(200).default(""),
        result: z.enum(["all", "safe", "suspicious", "phishing"]).default("all"),
        scanType: z.enum(["all", "url", "email", "sms", "file"]).default("all"),
        sort: z.enum(["newest", "risk_desc"]).default("newest"),
        page: z.number().int().min(1).default(1),
      })
      .parse(d),
  )
  .handler(async ({ data, context }) => {
    const db = await assertAdmin(context);
    const pageSize = 20;
    const from = (data.page - 1) * pageSize;
    let q = db.from("scans").select("id, user_id, scan_type, target, result, risk_score, confidence, created_at", {
      count: "exact",
    });
    if (data.result !== "all") q = q.eq("result", data.result);
    if (data.scanType !== "all") q = q.eq("scan_type", data.scanType);
    if (data.search.trim()) q = q.ilike("target", `%${data.search.trim().replace(/[%_]/g, "")}%`);
    q = data.sort === "risk_desc" ? q.order("risk_score", { ascending: false }) : q.order("created_at", { ascending: false });
    const { data: rows, count } = await q.range(from, from + pageSize - 1);
    return { rows: rows ?? [], total: count ?? 0, pageSize };
  });

export const getThreatIntelligence = createServerFn({ method: "GET" })
  .middleware([requireSupabaseAuth])
  .handler(async ({ context }) => {
    const db = await assertAdmin(context);
    const { data: scans } = await db
      .from("scans")
      .select("scan_type, target, result, risk_score, created_at, intel")
      .neq("result", "safe")
      .order("created_at", { ascending: false })
      .limit(1000);
    const { data: indicators } = await db
      .from("threat_indicators")
      .select("indicator_type, indicator, severity")
      .limit(5000);
    const rows = scans ?? [];
    const domainCount = new Map<string, { domain: string; hits: number; worst: number }>();
    for (const s of rows) {
      let host = s.target as string;
      try {
        host = new URL(host.startsWith("http") ? host : `http://${host}`).hostname;
      } catch {
        continue;
      }
      const e = domainCount.get(host) ?? { domain: host, hits: 0, worst: 0 };
      e.hits += 1;
      e.worst = Math.max(e.worst, s.risk_score as number);
      domainCount.set(host, e);
    }
    const typeCount = new Map<string, number>();
    const sevCount = new Map<string, number>();
    for (const i of indicators ?? []) {
      typeCount.set(i.indicator_type, (typeCount.get(i.indicator_type) ?? 0) + 1);
      sevCount.set(i.severity, (sevCount.get(i.severity) ?? 0) + 1);
    }
    const trendMap = new Map<string, number>();
    for (const s of rows) {
      const d = (s.created_at as string).slice(0, 10);
      trendMap.set(d, (trendMap.get(d) ?? 0) + 1);
    }
    return {
      confirmedPhishing: rows.filter((r) => r.result === "phishing").length,
      suspicious: rows.filter((r) => r.result === "suspicious").length,
      maliciousUrls: rows.filter((r) => r.scan_type === "url" && r.result === "phishing").slice(0, 25),
      topDomains: [...domainCount.values()].sort((a, b) => b.hits - a.hits).slice(0, 12),
      topIndicators: [...typeCount.entries()].map(([type, count]) => ({ type, count })).sort((a, b) => b.count - a.count).slice(0, 12),
      severity: [...sevCount.entries()].map(([severity, count]) => ({ severity, count })),
      distribution: (["url", "email", "sms", "file"] as const).map((t) => ({
        type: t,
        count: rows.filter((r) => r.scan_type === t).length,
      })),
      trend: [...trendMap.entries()].map(([day, count]) => ({ day, count })).sort((a, b) => a.day.localeCompare(b.day)),
    };
  });

export const getAuditLogs = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) =>
    z.object({ action: z.string().max(60).default("all"), page: z.number().int().min(1).default(1) }).parse(d),
  )
  .handler(async ({ data, context }) => {
    const db = await assertAdmin(context);
    const pageSize = 25;
    const from = (data.page - 1) * pageSize;
    let q = db.from("audit_logs").select("*", { count: "exact" });
    if (data.action !== "all") q = q.eq("action", data.action);
    const { data: rows, count } = await q.order("created_at", { ascending: false }).range(from, from + pageSize - 1);
    return { rows: rows ?? [], total: count ?? 0, pageSize };
  });

export const getSystemHealth = createServerFn({ method: "GET" })
  .middleware([requireSupabaseAuth])
  .handler(async ({ context }) => {
    const db = await assertAdmin(context);
    const services: Array<{ name: string; status: "operational" | "degraded" | "unavailable"; detail: string }> = [];
    const t0 = Date.now();
    const { error: dbErr } = await db.from("scans").select("id", { head: true, count: "exact" }).limit(1);
    services.push({
      name: "Database",
      status: dbErr ? "unavailable" : Date.now() - t0 > 1500 ? "degraded" : "operational",
      detail: dbErr ? "Query failed" : `Responded in ${Date.now() - t0} ms`,
    });
    const { error: stErr } = await db.storage.from("phishing-scans").list("", { limit: 1 });
    services.push({
      name: "Storage",
      status: stErr ? "unavailable" : "operational",
      detail: stErr ? "Bucket unreachable" : "Private bucket reachable",
    });
    services.push({ name: "Authentication", status: "operational", detail: "Session verified server-side" });
    const { providerHealth } = await import("@/lib/detection/intel.server");
    const intel = await providerHealth();
    for (const p of intel) {
      services.push({
        name: `Threat intel · ${p.provider}`,
        status: p.status === "unavailable" ? "degraded" : "operational",
        detail: p.status === "unavailable" ? "Provider did not respond to the probe" : "Provider responding",
      });
    }
    const { aiConfigured } = await import("@/lib/detection/ai.server");
    services.push({
      name: "AI provider",
      status: aiConfigured() ? "operational" : "unavailable",
      detail: aiConfigured() ? "Model gateway configured" : "No AI credentials configured",
    });
    return { services, checkedAt: new Date().toISOString() };
  });