import { createFileRoute, Link } from "@tanstack/react-router";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { AppShell } from "@/components/app/shell";
import { VerdictBadge, type Verdict } from "@/components/app/verdict";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { getScanHistory } from "@/lib/data.functions";

export const Route = createFileRoute("/_authenticated/history")({
  head: () => ({
    meta: [
      { title: "Scan history — Aegis" },
      { name: "description", content: "Search, filter and review every phishing scan you have run." },
      { property: "og:title", content: "Scan history — Aegis" },
      { property: "og:description", content: "Search and filter your past phishing scans." },
    ],
  }),
  component: History,
});

type ScanType = "all" | "url" | "email" | "sms" | "file";
type ResultFilter = "all" | "safe" | "suspicious" | "phishing";
type Sort = "newest" | "oldest" | "risk_desc" | "risk_asc";

function History() {
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [scanType, setScanType] = useState<ScanType>("all");
  const [result, setResult] = useState<ResultFilter>("all");
  const [sort, setSort] = useState<Sort>("newest");
  const pageSize = 10;

  const { data, isLoading, isFetching } = useQuery({
    queryKey: ["history", page, search, scanType, result, sort],
    queryFn: () =>
      getScanHistory({
        data: { page, pageSize, search, scanType, result, minRisk: 0, days: 0, sort },
      }),
    placeholderData: keepPreviousData,
  });

  const total = data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / pageSize));

  function reset<T>(setter: (v: T) => void) {
    return (v: T) => {
      setPage(1);
      setter(v);
    };
  }

  return (
    <AppShell title="Scan history" subtitle={`${total} scan${total === 1 ? "" : "s"} recorded`}>
      <div className="space-y-5">
        <Card className="glass">
          <CardContent className="grid gap-3 p-4 md:grid-cols-4">
            <Input
              value={search}
              onChange={(e) => reset(setSearch)(e.target.value)}
              placeholder="Search target…"
              maxLength={200}
              className="md:col-span-2"
              aria-label="Search scans"
            />
            <Select value={scanType} onValueChange={(v) => reset(setScanType)(v as ScanType)}>
              <SelectTrigger aria-label="Filter by type">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All types</SelectItem>
                <SelectItem value="url">URL</SelectItem>
                <SelectItem value="email">Email</SelectItem>
                <SelectItem value="sms">SMS</SelectItem>
                <SelectItem value="file">File</SelectItem>
              </SelectContent>
            </Select>
            <Select value={result} onValueChange={(v) => reset(setResult)(v as ResultFilter)}>
              <SelectTrigger aria-label="Filter by verdict">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All verdicts</SelectItem>
                <SelectItem value="safe">Safe</SelectItem>
                <SelectItem value="suspicious">Suspicious</SelectItem>
                <SelectItem value="phishing">Phishing</SelectItem>
              </SelectContent>
            </Select>
            <Select value={sort} onValueChange={(v) => reset(setSort)(v as Sort)}>
              <SelectTrigger aria-label="Sort">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="newest">Newest first</SelectItem>
                <SelectItem value="oldest">Oldest first</SelectItem>
                <SelectItem value="risk_desc">Highest risk</SelectItem>
                <SelectItem value="risk_asc">Lowest risk</SelectItem>
              </SelectContent>
            </Select>
          </CardContent>
        </Card>

        <Card className="glass">
          <CardContent className="space-y-2 p-4">
            {isLoading && <Skeleton className="h-64 w-full" />}
            {!isLoading && (data?.rows.length ?? 0) === 0 && (
              <p className="py-12 text-center text-sm text-muted-foreground">No scans match these filters.</p>
            )}
            {data?.rows.map((r) => (
              <Link
                key={r.id}
                to="/report/$id"
                params={{ id: r.id }}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border/60 bg-card/40 p-3 transition-colors hover:border-primary/40"
              >
                <div className="min-w-0 flex-1">
                  <p className="truncate font-mono text-xs text-foreground/90">{r.target ?? "—"}</p>
                  <p className="text-[11px] text-muted-foreground">
                    {r.scan_type.toUpperCase()} · {new Date(r.created_at).toLocaleString()} · confidence {r.confidence}%
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-3">
                  <span className="font-mono text-xs text-muted-foreground">risk {r.risk_score}</span>
                  <VerdictBadge verdict={r.result as Verdict} />
                </div>
              </Link>
            ))}
          </CardContent>
        </Card>

        <div className="flex items-center justify-between">
          <p className="text-xs text-muted-foreground">
            Page {page} of {pages}
            {isFetching ? " · updating…" : ""}
          </p>
          <div className="flex gap-2">
            <Button variant="secondary" size="sm" disabled={page <= 1} onClick={() => setPage((p) => p - 1)}>
              Previous
            </Button>
            <Button variant="secondary" size="sm" disabled={page >= pages} onClick={() => setPage((p) => p + 1)}>
              Next
            </Button>
          </div>
        </div>
      </div>
    </AppShell>
  );
}