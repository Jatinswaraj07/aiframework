import { createFileRoute } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { AppShell } from "@/components/app/shell";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { getThreatIntelligence } from "@/lib/admin.functions";

export const Route = createFileRoute("/_authenticated/admin/threat-intelligence")({
  head: () => ({
    meta: [
      { title: "Threat intelligence — Aegis admin" },
      { name: "description", content: "Aggregated malicious domains, indicator types and detection trends." },
      { property: "og:title", content: "Threat intelligence — Aegis admin" },
      { property: "og:description", content: "Aggregated threat trends across the platform." },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: ThreatIntel,
});

function ThreatIntel() {
  const { data, isLoading } = useQuery({ queryKey: ["admin", "intel"], queryFn: () => getThreatIntelligence(), retry: false });

  return (
    <AppShell title="Threat intelligence" subtitle="Aggregated indicators across all scans">
      {isLoading ? (
        <Skeleton className="h-96 w-full" />
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card className="glass">
            <CardHeader>
              <CardTitle className="text-base">Most reported domains</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {(data?.topDomains ?? []).map((d) => (
                <div key={d.domain} className="flex items-center justify-between gap-3 rounded-lg border border-border/60 bg-card/40 p-2.5">
                  <span className="truncate font-mono text-xs">{d.domain}</span>
                  <span className="shrink-0 font-mono text-xs text-muted-foreground">
                    {d.hits} hits · worst {d.worst}
                  </span>
                </div>
              ))}
              {(data?.topDomains.length ?? 0) === 0 && <p className="text-sm text-muted-foreground">No threat data yet.</p>}
            </CardContent>
          </Card>

          <Card className="glass">
            <CardHeader>
              <CardTitle className="text-base">Top indicator types</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {(data?.topIndicators ?? []).map((i) => (
                <div key={i.type} className="flex items-center justify-between gap-3 rounded-lg border border-border/60 bg-card/40 p-2.5">
                  <span className="truncate font-mono text-xs">{i.type}</span>
                  <span className="font-mono text-xs text-muted-foreground">{i.count}</span>
                </div>
              ))}
              {(data?.topIndicators.length ?? 0) === 0 && <p className="text-sm text-muted-foreground">No indicators recorded yet.</p>}
            </CardContent>
          </Card>

          <Card className="glass lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-base">Scan-type distribution</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3 sm:grid-cols-4">
              {(data?.distribution ?? []).map((d) => (
                <div key={d.type} className="rounded-lg border border-border/60 bg-card/40 p-3">
                  <p className="font-mono text-[11px] uppercase tracking-widest text-muted-foreground">{d.type}</p>
                  <p className="font-display text-2xl font-bold">{d.count}</p>
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
      )}
    </AppShell>
  );
}