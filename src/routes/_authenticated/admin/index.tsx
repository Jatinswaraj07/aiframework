import { createFileRoute } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { AppShell } from "@/components/app/shell";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { getAdminOverview } from "@/lib/admin.functions";

export const Route = createFileRoute("/_authenticated/admin/")({
  head: () => ({
    meta: [
      { title: "Admin overview — Aegis" },
      { name: "description", content: "Platform-wide scanning volume, detections and rate-limit activity." },
      { property: "og:title", content: "Admin overview — Aegis" },
      { property: "og:description", content: "Platform-wide detection metrics." },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: AdminOverview,
});

function AdminOverview() {
  const { data, isLoading, error } = useQuery({ queryKey: ["admin", "overview"], queryFn: () => getAdminOverview(), retry: false });

  const cards: Array<[string, number | undefined]> = [
    ["Users", data?.users],
    ["Active (7d)", data?.activeUsers],
    ["Total scans", data?.totalScans],
    ["Scans today", data?.scansToday],
    ["Phishing", data?.phishing],
    ["Suspicious", data?.suspicious],
    ["Safe", data?.safe],
    ["File scans", data?.files],
    ["AI-assisted", data?.ai],
    ["Rate-limit hits", data?.rateViolations],
  ];

  return (
    <AppShell title="Admin overview" subtitle="Platform-wide security operations">
      {error && (
        <Card className="glass">
          <CardContent className="p-8 text-center text-sm text-muted-foreground">
            {error instanceof Error ? error.message : "Unable to load admin data."}
          </CardContent>
        </Card>
      )}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        {cards.map(([label, value]) => (
          <Card key={label} className="glass">
            <CardContent className="p-5">
              <p className="font-mono text-[11px] uppercase tracking-widest text-muted-foreground">{label}</p>
              {isLoading ? <Skeleton className="mt-2 h-8 w-14" /> : <p className="font-display text-3xl font-bold">{value ?? 0}</p>}
            </CardContent>
          </Card>
        ))}
      </div>
    </AppShell>
  );
}