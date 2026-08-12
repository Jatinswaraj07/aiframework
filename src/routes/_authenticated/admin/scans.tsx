import { createFileRoute } from "@tanstack/react-router";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { AppShell } from "@/components/app/shell";
import { VerdictBadge, type Verdict } from "@/components/app/verdict";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { getAdminScans } from "@/lib/admin.functions";

export const Route = createFileRoute("/_authenticated/admin/scans")({
  head: () => ({
    meta: [
      { title: "All scans — Aegis admin" },
      { name: "description", content: "Audit every scan performed across the platform." },
      { property: "og:title", content: "All scans — Aegis admin" },
      { property: "og:description", content: "Audit every scan across the platform." },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: AdminScans,
});

function AdminScans() {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const { data, isLoading } = useQuery({
    queryKey: ["admin", "scans", search, page],
    queryFn: () => getAdminScans({ data: { search, result: "all", scanType: "all", sort: "newest", page } }),
    placeholderData: keepPreviousData,
    retry: false,
  });
  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / (data?.pageSize ?? 20)));

  return (
    <AppShell title="All scans" subtitle={`${data?.total ?? 0} scans recorded platform-wide`}>
      <div className="space-y-4">
        <Input
          value={search}
          onChange={(e) => {
            setPage(1);
            setSearch(e.target.value);
          }}
          placeholder="Search target…"
          maxLength={200}
          className="max-w-sm"
          aria-label="Search scans"
        />
        <Card className="glass">
          <CardContent className="space-y-2 p-4">
            {isLoading && <Skeleton className="h-56 w-full" />}
            {data?.rows.map((r: Record<string, any>) => (
              <div key={r['id']} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border/60 bg-card/40 p-3">
                <div className="min-w-0 flex-1">
                  <p className="truncate font-mono text-xs">{r['target'] ?? "—"}</p>
                  <p className="text-[11px] text-muted-foreground">
                    {String(r['scan_type']).toUpperCase()} · {new Date(r['created_at']).toLocaleString()}
                  </p>
                </div>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-xs text-muted-foreground">risk {r['risk_score']}</span>
                  <VerdictBadge verdict={r['result'] as Verdict} />
                </div>
              </div>
            ))}
            {!isLoading && (data?.rows.length ?? 0) === 0 && (
              <p className="py-10 text-center text-sm text-muted-foreground">No scans match that search.</p>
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