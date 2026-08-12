import { Link } from "@tanstack/react-router";
import { Copy, Info, Printer, Sparkles } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RiskGauge, VerdictBadge, severityClass, type Verdict } from "./verdict";
import { DISCLAIMER, type ScanResult } from "@/lib/detection/types";
import { cn } from "@/lib/utils";

export function Disclaimer({ className }: { className?: string }) {
  return (
    <p className={cn("flex items-start gap-2 text-xs text-muted-foreground", className)}>
      <Info className="mt-0.5 size-3.5 shrink-0" aria-hidden />
      {DISCLAIMER}
    </p>
  );
}

interface Props {
  result: ScanResult;
  showReportLink?: boolean;
  printable?: boolean;
}

export function ScanResultView({ result, showReportLink = true, printable = false }: Props) {
  const verdict = result.classification as Verdict;

  function copyReport() {
    const text = [
      `Aegis scan report`,
      `Type: ${result.scan_type}`,
      `Target: ${result.target}`,
      `Classification: ${result.classification}`,
      `Risk score: ${result.risk_score}/100`,
      `Confidence: ${result.confidence}%`,
      `Time: ${new Date(result.created_at).toLocaleString()}`,
      ``,
      `Explanation: ${result.explanation}`,
      ``,
      `Threat indicators:`,
      ...result.indicators.map((i) => `- [${i.severity}] ${i.indicator_type}: ${i.description}`),
      ``,
      `Threat intelligence:`,
      ...result.intel.map((i) => `- ${i.provider}: ${i.status} — ${i.detail}`),
      ``,
      `Recommendations:`,
      ...result.recommendations.map((r) => `- ${r}`),
      ``,
      DISCLAIMER,
    ].join("\n");
    navigator.clipboard.writeText(text).then(
      () => toast.success("Report copied to clipboard"),
      () => toast.error("Could not copy the report"),
    );
  }

  return (
    <div className="space-y-5">
      <Card className="glass overflow-hidden">
        <CardContent className="flex flex-col gap-6 p-6 md:flex-row md:items-center">
          <RiskGauge score={result.risk_score} verdict={verdict} />
          <div className="min-w-0 flex-1 space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <VerdictBadge verdict={verdict} />
              <span className="rounded-full border border-border bg-muted/40 px-2.5 py-1 font-mono text-xs">
                confidence {result.confidence}%
              </span>
              <span className="rounded-full border border-border bg-muted/40 px-2.5 py-1 font-mono text-xs uppercase">
                {result.scan_type}
              </span>
              <span
                className={cn(
                  "rounded-full border px-2.5 py-1 font-mono text-xs",
                  result.ai_available ? "border-primary/35 bg-primary/10 text-primary" : "border-border bg-muted/40 text-muted-foreground",
                )}
              >
                {result.ai_available ? "AI analysis on" : "AI unavailable — deterministic only"}
              </span>
            </div>
            <p className="break-all font-mono text-sm text-foreground/90">{result.target}</p>
            <p className="text-xs text-muted-foreground">{new Date(result.created_at).toLocaleString()}</p>
            <div className="flex flex-wrap gap-2 no-print">
              <Button size="sm" variant="secondary" onClick={copyReport}>
                <Copy className="size-4" /> Copy report
              </Button>
              {printable && (
                <Button size="sm" variant="secondary" onClick={() => window.print()}>
                  <Printer className="size-4" /> Print
                </Button>
              )}
              {showReportLink && result.id && (
                <Button size="sm" asChild>
                  <Link to="/report/$id" params={{ id: result.id }}>
                    View full report
                  </Link>
                </Button>
              )}
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-5 lg:grid-cols-2">
        <Card className="glass">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Sparkles className="size-4 text-primary" /> Analysis
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <p className="leading-relaxed text-foreground/90">{result.explanation}</p>
            {result.reasons.length > 0 && (
              <ul className="space-y-1.5 text-muted-foreground">
                {result.reasons.map((r, i) => (
                  <li key={i} className="flex gap-2">
                    <span className="text-primary">▸</span>
                    <span>{r}</span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card className="glass">
          <CardHeader>
            <CardTitle className="text-base">Recommendations</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="space-y-2 text-sm text-muted-foreground">
              {result.recommendations.map((r, i) => (
                <li key={i} className="flex gap-2">
                  <span className="text-safe">✓</span>
                  <span>{r}</span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>

        <Card className="glass">
          <CardHeader>
            <CardTitle className="text-base">Threat indicators ({result.indicators.length})</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {result.indicators.length === 0 && (
              <p className="text-sm text-muted-foreground">No heuristic indicators were triggered.</p>
            )}
            {result.indicators.map((ind, i) => (
              <div key={i} className="rounded-lg border border-border/60 bg-card/40 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={cn("rounded-md border px-2 py-0.5 font-mono text-[10px] uppercase", severityClass(ind.severity))}>
                    {ind.severity}
                  </span>
                  <span className="font-mono text-xs text-foreground/80">{ind.indicator_type}</span>
                </div>
                <p className="mt-1.5 break-all font-mono text-xs text-muted-foreground">{ind.indicator}</p>
                <p className="mt-1 text-sm text-foreground/85">{ind.description}</p>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card className="glass">
          <CardHeader>
            <CardTitle className="text-base">Threat intelligence</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {result.intel.length === 0 && (
              <p className="text-sm text-muted-foreground">No external lookups were performed for this scan.</p>
            )}
            {result.intel.map((p, i) => (
              <div key={i} className="flex items-start justify-between gap-3 rounded-lg border border-border/60 bg-card/40 p-3">
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium">{p.provider}</p>
                  <p className="text-xs text-muted-foreground">{p.detail}</p>
                </div>
                <span
                  className={cn(
                    "shrink-0 rounded-md border px-2 py-0.5 font-mono text-[10px] uppercase",
                    p.status === "malicious"
                      ? "border-danger/40 bg-danger/15 text-danger"
                      : p.status === "clean"
                        ? "border-safe/35 bg-safe/15 text-safe"
                        : "border-border bg-muted/40 text-muted-foreground",
                  )}
                >
                  {p.status}
                </span>
              </div>
            ))}
            {result.extracted_urls.length > 0 && (
              <div className="pt-2">
                <p className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">Extracted URLs</p>
                <ul className="mt-1 space-y-1">
                  {result.extracted_urls.map((u) => (
                    <li key={u} className="break-all font-mono text-xs text-foreground/80">
                      {u}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <Disclaimer />
    </div>
  );
}

export function ScanningAnimation({ label }: { label: string }) {
  return (
    <Card className="glass relative overflow-hidden">
      <div className="absolute inset-x-0 top-0 h-16 bg-linear-to-b from-primary/20 to-transparent animate-scanline" aria-hidden />
      <CardContent className="flex flex-col items-center gap-3 py-14 text-center">
        <div className="size-14 rounded-full border-2 border-primary/40 border-t-primary animate-spin" aria-hidden />
        <p className="font-display text-sm font-medium">{label}</p>
        <p className="text-xs text-muted-foreground">Running heuristics, threat-intel lookups and AI reasoning…</p>
      </CardContent>
    </Card>
  );
}