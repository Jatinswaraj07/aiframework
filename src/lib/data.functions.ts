import { createServerFn } from "@tanstack/react-start";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { z } from "zod";

const historyInput = z.object({
  page: z.number().int().min(1).max(1000).default(1),
  pageSize: z.number().int().min(5).max(50).default(10),
  search: z.string().max(200).default(""),
  scanType: z.enum(["all", "url", "email", "sms", "file"]).default("all"),
  result: z.enum(["all", "safe", "suspicious", "phishing"]).default("all"),
  minRisk: z.number().int().min(0).max(100).default(0),
  days: z.number().int().min(0).max(3650).default(0),
  sort: z.enum(["newest", "oldest", "risk_desc", "risk_asc"]).default("newest"),
});

export const getScanHistory = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) => historyInput.parse(d))
  .handler(async ({ data, context }) => {
    const from = (data.page - 1) * data.pageSize;
    let q = context.supabase
      .from("scans")
      .select("id, scan_type, target, result, risk_score, confidence, created_at, ai_available", { count: "exact" })
      .eq("user_id", context.userId);
    if (data.scanType !== "all") q = q.eq("scan_type", data.scanType);
    if (data.result !== "all") q = q.eq("result", data.result);
    if (data.minRisk > 0) q = q.gte("risk_score", data.minRisk);
    if (data.days > 0) q = q.gte("created_at", new Date(Date.now() - data.days * 86400000).toISOString());
    if (data.search.trim()) q = q.ilike("target", `%${data.search.trim().replace(/[%_]/g, "")}%`);
    const order =
      data.sort === "oldest"
        ? { col: "created_at", asc: true }
        : data.sort === "risk_desc"
          ? { col: "risk_score", asc: false }
          : data.sort === "risk_asc"
            ? { col: "risk_score", asc: true }
            : { col: "created_at", asc: false };
    const { data: rows, count, error } = await q.order(order.col, { ascending: order.asc }).range(from, from + data.pageSize - 1);
    if (error) throw new Error("Could not load scan history.");
    return { rows: rows ?? [], total: count ?? 0 };
  });

export const getScanReport = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) => z.object({ id: z.string().uuid() }).parse(d))
  .handler(async ({ data, context }) => {
    const { data: scan, error } = await context.supabase.from("scans").select("*").eq("id", data.id).maybeSingle();
    if (error) throw new Error("Could not load the report.");
    if (!scan) throw new Error("Report not found or you do not have access to it.");
    const { data: indicators } = await context.supabase
      .from("threat_indicators")
      .select("*")
      .eq("scan_id", data.id)
      .order("severity", { ascending: false });
    return { scan, indicators: indicators ?? [] };
  });

export const getDashboard = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) => z.object({ days: z.number().int().min(1).max(365).default(30) }).parse(d))
  .handler(async ({ data, context }) => {
    const since = new Date(Date.now() - data.days * 86400000).toISOString();
    const { data: rows, error } = await context.supabase
      .from("scans")
      .select("id, scan_type, target, result, risk_score, confidence, created_at")
      .eq("user_id", context.userId)
      .gte("created_at", since)
      .order("created_at", { ascending: false })
      .limit(1000);
    if (error) throw new Error("Could not load dashboard data.");
    const scans = rows ?? [];
    const total = scans.length;
    const safe = scans.filter((s) => s.result === "safe").length;
    const suspicious = scans.filter((s) => s.result === "suspicious").length;
    const phishing = scans.filter((s) => s.result === "phishing").length;
    const avgRisk = total ? Math.round(scans.reduce((a, s) => a + s.risk_score, 0) / total) : 0;
    const byDay = new Map<string, { day: string; safe: number; suspicious: number; phishing: number; avg: number; n: number }>();
    for (const s of scans) {
      const day = s.created_at.slice(0, 10);
      const e = byDay.get(day) ?? { day, safe: 0, suspicious: 0, phishing: 0, avg: 0, n: 0 };
      e[s.result as "safe" | "suspicious" | "phishing"] += 1;
      e.n += 1;
      e.avg += s.risk_score;
      byDay.set(day, e);
    }
    const activity = [...byDay.values()]
      .sort((a, b) => a.day.localeCompare(b.day))
      .map((e) => ({ ...e, total: e.n, avg: Math.round(e.avg / Math.max(e.n, 1)) }));
    const byType = (["url", "email", "sms", "file"] as const).map((t) => ({
      type: t,
      count: scans.filter((s) => s.scan_type === t).length,
    }));
    return {
      total,
      safe,
      suspicious,
      phishing,
      avgRisk,
      detectionRate: total ? Math.round(((suspicious + phishing) / total) * 100) : 0,
      lastScanAt: scans[0]?.created_at ?? null,
      recent: scans.slice(0, 6),
      threats: scans.filter((s) => s.result !== "safe").slice(0, 6),
      activity,
      byType,
    };
  });

export const getMyProfile = createServerFn({ method: "GET" })
  .middleware([requireSupabaseAuth])
  .handler(async ({ context }) => {
    const { data: profile } = await context.supabase
      .from("profiles")
      .select("id, full_name, email, avatar_url, created_at")
      .eq("id", context.userId)
      .maybeSingle();
    const { data: roles } = await context.supabase.from("user_roles").select("role").eq("user_id", context.userId);
    const { count } = await context.supabase
      .from("scans")
      .select("id", { count: "exact", head: true })
      .eq("user_id", context.userId);
    return {
      profile: profile ?? null,
      roles: (roles ?? []).map((r) => r.role as string),
      isAdmin: (roles ?? []).some((r) => r.role === "admin"),
      scanCount: count ?? 0,
    };
  });

export const updateMyProfile = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) => z.object({ full_name: z.string().trim().max(100) }).parse(d))
  .handler(async ({ data, context }) => {
    const { error } = await context.supabase
      .from("profiles")
      .update({ full_name: data.full_name })
      .eq("id", context.userId);
    if (error) throw new Error("Could not update your profile.");
    const { logAudit } = await import("@/lib/detection/orchestrator.server");
    await logAudit(context.userId, "profile_updated", "profile", context.userId);
    return { ok: true };
  });

export const recordAuthEvent = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) => z.object({ action: z.enum(["login", "logout"]) }).parse(d))
  .handler(async ({ data, context }) => {
    const { logAudit } = await import("@/lib/detection/orchestrator.server");
    await logAudit(context.userId, data.action, "auth", context.userId);
    return { ok: true };
  });