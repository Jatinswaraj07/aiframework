import { createFileRoute } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { AppShell } from "@/components/app/shell";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { getSystemHealth } from "@/lib/admin.functions";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/_authenticated/admin/system-health")({
  head: () => ({
    meta: [
      { title: "System health — Aegis admin" },
      { name: "description", content: "Live status of the database, storage and detection providers." },
      { property: "og:title", content: "System health — Aegis admin" },
      { property: "og:description", content: "Live status of platform services." },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: SystemHealth,
});

function SystemHealth() {
  const { data, isLoading } = useQuery({
    queryKey: ["admin", "health"],
    queryFn: () => getSystemHealth(),
    refetchInterval: 60_000,
    retry: false,
  });

  const services = (data as { services?: Array<{ name: string; status: string; detail: string }> } | undefined)?.services ?? [];

  return (
    <AppShell title="System health" subtitle="Service availability checks">
      {isLoading ? (
        <Skeleton className="h-56 w-full" />
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {services.map((s) => (
            <Card key={s.name} className="glass">
              <CardContent className="space-y-2 p-5">
                <div className="flex items-center justify-between">
                  <p className="font-display text-sm font-semibold">{s.name}</p>
                  <span
                    className={cn(
                      "rounded-full border px-2.5 py-0.5 font-mono text-[10px] uppercase",
                      s.status === "operational"
                        ? "border-safe/35 bg-safe/15 text-safe"
                        : s.status === "degraded"
                          ? "border-warn/35 bg-warn/15 text-warn"
                          : "border-danger/40 bg-danger/15 text-danger",
                    )}
                  >
                    {s.status}
                  </span>
                </div>
                <p className="text-xs text-muted-foreground">{s.detail}</p>
              </CardContent>
            </Card>
          ))}
          {services.length === 0 && <p className="text-sm text-muted-foreground">No health data available.</p>}
        </div>
      )}
    </AppShell>
  );
}