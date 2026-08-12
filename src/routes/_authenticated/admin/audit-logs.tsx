import { createFileRoute } from "@tanstack/react-router";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { AppShell } from "@/components/app/shell";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { getAuditLogs } from "@/lib/admin.functions";

export const Route = createFileRoute("/_authenticated/admin/audit-logs")({
  head: () => ({
    meta: [
      { title: "Audit logs — Aegis admin" },
      { name: "description", content: "Security event trail for logins, scans, role changes and rate limits." },
      { property: "og:title", content: "Audit logs — Aegis admin" },
      { property: "og:description", content: "Security event trail for the platform." },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: AuditLogs,
});

function AuditLogs() {
  const [page, setPage] = useState(1);
  const { data, isLoading } = useQuery({
    queryKey: ["admin", "audit", page],
    queryFn: () => getAuditLogs({ data: { action: "all", page } }),
    placeholderData: keepPreviousData,
    retry: false,
  });
  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / (data?.pageSize ?? 25)));

  return (
    <AppShell title="Audit logs" subtitle={`${data?.total ?? 0} recorded security events`}>
      <div className="space-y-4">
        <Card className="glass">
          <CardContent className="space-y-2 p-4">
            {isLoading && <Skeleton className="h-64 w-full" />}
            {(data?.rows ?? []).map((r: Record<string, any>) => (
              <div key={r['id']} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border/60 bg-card/40 p-3">
                <div className="min-w-0">
                  <p className="font-mono text-xs">{r['action']}</p>
                  <p className="text-[11px] text-muted-foreground">
                    {r['resource_type'] ?? "—"} · {new Date(r['created_at']).toLocaleString()}
                  </p>
                </div>
                <span className="truncate font-mono text-[11px] text-muted-foreground">{r['user_id'] ?? "system"}</span>
              </div>
            ))}
            {!isLoading && (data?.rows.length ?? 0) === 0 && (
              <p className="py-10 text-center text-sm text-muted-foreground">No audit events recorded yet.</p>
            )}
          </CardContent>
        </Card>
        <div className="flex justify-end gap-2">
          <Button size="sm" variant="secondary" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
            Previous
          </Button>
          <Button size="sm" variant="secondary" disabled={page >= pages} onClick={() => setPage((p) => p + 1)}>
            Next
          </Button>
        </div>
      </div>
    </AppShell>
  );
}