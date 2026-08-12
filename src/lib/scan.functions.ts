import { createServerFn } from "@tanstack/react-start";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { z } from "zod";
import type { ScanResult } from "@/lib/detection/types";

const urlInput = z.object({ url: z.string().min(1).max(2048) });
const emailInput = z.object({
  subject: z.string().max(500).optional().default(""),
  sender: z.string().max(320).optional().default(""),
  body: z.string().min(1).max(20000),
});
const smsInput = z.object({ sender: z.string().max(64).optional().default(""), body: z.string().min(1).max(2000) });
const fileInput = z.object({
  path: z.string().min(3).max(400),
  filename: z.string().min(1).max(200),
  mime: z.string().max(200),
  size: z.number().int().nonnegative(),
});

function safeError(e: unknown): never {
  const status = (e as { status?: number })?.status;
  const message = e instanceof Error ? e.message : "Scan failed.";
  if (status === 429 || status === 400 || status === 500) throw new Error(message);
  console.error("scan error", message);
  throw new Error("The scan could not be completed. Please try again.");
}

export const scanUrl = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) => urlInput.parse(d))
  .handler(async ({ data, context }): Promise<ScanResult> => {
    const { runUrlScan } = await import("@/lib/detection/scanners.server");
    try {
      return await runUrlScan(context.userId, data.url);
    } catch (e) {
      return safeError(e);
    }
  });

export const scanEmail = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) => emailInput.parse(d))
  .handler(async ({ data, context }): Promise<ScanResult> => {
    const { runMessageScan } = await import("@/lib/detection/scanners.server");
    try {
      return await runMessageScan(context.userId, "email", data);
    } catch (e) {
      return safeError(e);
    }
  });

export const scanSms = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) => smsInput.parse(d))
  .handler(async ({ data, context }): Promise<ScanResult> => {
    const { runMessageScan } = await import("@/lib/detection/scanners.server");
    try {
      return await runMessageScan(context.userId, "sms", { body: data.body, sender: data.sender, subject: "" });
    } catch (e) {
      return safeError(e);
    }
  });

export const scanFile = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((d: unknown) => fileInput.parse(d))
  .handler(async ({ data, context }): Promise<ScanResult> => {
    const { runFileScan } = await import("@/lib/detection/scanners.server");
    try {
      return await runFileScan(context.userId, data);
    } catch (e) {
      return safeError(e);
    }
  });