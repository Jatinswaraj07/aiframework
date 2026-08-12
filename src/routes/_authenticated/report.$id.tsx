import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { AppShell } from "@/components/app/shell";
import { ScanResultView } from "@/components/app/scan-result";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { getScanReport } from "@/lib/data.functions";
import type { Indicator, IntelResult, ScanResult } from "@/lib/detection/types";

export const Route = createFileRoute("/_authenticated/report/$id")({
  head: () => ({
    meta: [
      { title: "Scan report — Aegis" },
      { name: "description", content: "Full phishing analysis report with risk score, indicators and recommendations." },
      { property: "og:title", content: "Scan report — Aegis" },
      { property: "og:description", content: "Full phishing analysis report." },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: ReportPage,
});

function toArray<T>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

function ReportPage() {
  const { id } = Route.useParams();
  const { data, isLoading, error } = useQuery({
    queryKey: ["report", id],
    queryFn: () => getScanReport({ data: { id } }),
    retry: false,
  });

  const scan = data?.scan as Record<string, unknown> | undefined;

  const result: ScanResult | null = scan
    ? {
        id: scan['id'] as string,
        scan_type: scan['scan_type'] as ScanResult["scan_type"],
        target: (scan['target'] as string) ?? "—",
        classification: scan['result'] as ScanResult["classification"],
        risk_score: scan['risk_score'] as number,
        confidence: scan['confidence'] as number,
        explanation: (scan['explanation'] as string) ?? "",
        reasons: toArray<string>(scan['reasons']),
        recommendations: toArray<string>(scan['recommendations']),
        indicators: toArray<Indicator>(data?.indicators),
        intel: toArray<IntelResult>(scan['intel']),
        extracted_urls: toArray<string>(scan['extracted_urls']),
        ai_available: Boolean(scan['ai_available']),
        created_at: scan['created_at'] as string,
      }
    : null;

  return (
    <AppShell title="Scan report" subtitle="Full analysis detail">
      <div className="mx-auto max-w-5xl space-y-5">
        <div className="no-print">
          <Button asChild variant="ghost" size="sm">
            <Link to="/history">← Back to history</Link>
          </Button>
        </div>
        {isLoading && <Skeleton className="h-80 w-full" />}
        {error && (
          <Card className="glass">
            <CardContent className="p-8 text-center text-sm text-muted-foreground">
              {error instanceof Error ? error.message : "This report could not be loaded."}
            </CardContent>
          </Card>
        )}
        {result && <ScanResultView result={result} showReportLink={false} printable />}
      </div>
    </AppShell>
  );
}