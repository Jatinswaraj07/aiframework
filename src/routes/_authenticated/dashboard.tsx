import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Activity, AlertTriangle, FileSearch, LinkIcon, Mail, MessageSquare, ShieldAlert, ShieldCheck } from "lucide-react";
import { AppShell } from "@/components/app/shell";
import { VerdictBadge, type Verdict } from "@/components/app/verdict";
import { Disclaimer } from "@/components/app/scan-result";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { getDashboard } from "@/lib/data.functions";

export const Route = createFileRoute("/_authenticated/dashboard")({
  head: () => ({
    meta: [
      { title: "Security dashboard — Aegis" },
      { name: "description", content: "Your phishing scan activity, detection rate and latest threats at a glance." },
      { property: "og:title", content: "Security dashboard — Aegis" },
      { property: "og:description", content: "Scan activity, detection rate and latest threats." },
    ],
  }),
  component: Dashboard,
});

const PIE = [
  { key: "safe", color: "var(--safe)" },
  { key: "suspicious", color: "var(--warn)" },
  { key: "phishing", color: "var(--danger)" },
];

const QUICK = [
  { to: "/scan/url", label: "Scan a URL", icon: LinkIcon },
  { to: "/scan/email", label: "Scan an email", icon: Mail },
  { to: "/scan/sms", label: "Scan an SMS", icon: MessageSquare },
  { to: "/scan/file", label: "Scan a file", icon: FileSearch },
] as const;

function Dashboard() {
  const { data, isLoading } = useQuery({
    queryKey: ["dashboard", 30],
    queryFn: () => getDashboard({ data: { days: 30 } }),
  });

  const pieData = data ? PIE.map((p) => ({ name: p.key, value: data[p.key as "safe"], color: p.color })) : [];

  return (
    <AppShell title="Security dashboard" subtitle="Activity across the last 30 days">
      <div className="space-y-6">
        <div className="flex flex-wrap gap-2">
          {QUICK.map((q) => (
            <Button key={q.to} asChild variant="secondary" size="sm">
              <Link to={q.to}>
                <q.icon className="size-4" /> {q.label}
              </Link>
            </Button>
          ))}
        </div>

        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Stat label="Total scans" value={data?.total} icon={Activity} tone="text-primary" loading={isLoading} />
          <Stat label="Safe" value={data?.safe} icon={ShieldCheck} tone="text-safe" loading={isLoading} />
          <Stat label="Suspicious" value={data?.suspicious} icon={AlertTriangle} tone="text-warn" loading={isLoading} />
          <Stat label="Phishing" value={data?.phishing} icon={ShieldAlert} tone="text-danger" loading={isLoading} />
        </div>

        <div className="grid gap-4 lg:grid-cols-3">
          <Card className="glass lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-base">Scan activity</CardTitle>
            </CardHeader>
            <CardContent className="h-72">
              {isLoading ? (
                <Skeleton className="h-full w-full" />
              ) : data && data.activity.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.activity}>
                    <defs>
                      <linearGradient id="g1" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="var(--primary)" stopOpacity={0.5} />
                        <stop offset="100%" stopColor="var(--primary)" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                    <XAxis dataKey="day" tick={{ fontSize: 11 }} stroke="var(--muted-foreground)" />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} stroke="var(--muted-foreground)" />
                    <Tooltip
                      contentStyle={{
                        background: "var(--popover)",
                        border: "1px solid var(--border)",
                        borderRadius: 12,
                        fontSize: 12,
                      }}
                    />
                    <Area type="monotone" dataKey="total" stroke="var(--primary)" fill="url(#g1)" strokeWidth={2} name="Scans" />
                    <Area type="monotone" dataKey="phishing" stroke="var(--danger)" fill="transparent" strokeWidth={2} name="Phishing" />
                  </AreaChart>
                </ResponsiveContainer>
              ) : (
                <Empty message="No scans yet — run your first scan to populate this chart." />
              )}
            </CardContent>
          </Card>

          <Card className="glass">
            <CardHeader>
              <CardTitle className="text-base">Verdict split</CardTitle>
            </CardHeader>
            <CardContent className="h-72">
              {isLoading ? (
                <Skeleton className="h-full w-full" />
              ) : data && data.total > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={pieData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} paddingAngle={3}>
                      {pieData.map((d) => (
                        <Cell key={d.name} fill={d.color} stroke="var(--background)" />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        background: "var(--popover)",
                        border: "1px solid var(--border)",
                        borderRadius: 12,
                        fontSize: 12,
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              ) : (
                <Empty message="No verdicts recorded yet." />
              )}
            </CardContent>
          </Card>
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          <ScanList title="Recent scans" rows={data?.recent ?? []} loading={isLoading} empty="Nothing scanned yet." />
          <ScanList
            title="Latest threats"
            rows={data?.threats ?? []}
            loading={isLoading}
            empty="No suspicious or phishing verdicts in this period."
          />
        </div>

        <Disclaimer />
      </div>
    </AppShell>
  );
}

function Stat({
  label,
  value,
  icon: Icon,
  tone,
  loading,
}: {
  label: string;
  value: number | undefined;
  icon: typeof Activity;
  tone: string;
  loading: boolean;
}) {
  return (
    <Card className="glass">
      <CardContent className="flex items-center justify-between p-5">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-widest text-muted-foreground">{label}</p>
          {loading ? (
            <Skeleton className="mt-2 h-8 w-16" />
          ) : (
            <p className={`font-display text-3xl font-bold ${tone}`}>{value ?? 0}</p>
          )}
        </div>
        <Icon className={`size-6 ${tone}`} />
      </CardContent>
    </Card>
  );
}

function Empty({ message }: { message: string }) {
  return <div className="grid h-full place-items-center text-center text-sm text-muted-foreground">{message}</div>;
}

interface Row {
  id: string;
  scan_type: string;
  target: string | null;
  result: string;
  risk_score: number;
  created_at: string;
}

function ScanList({ title, rows, loading, empty }: { title: string; rows: Row[]; loading: boolean; empty: string }) {
  return (
    <Card className="glass">
      <CardHeader className="flex flex-row items-center justify-between">
        <CardTitle className="text-base">{title}</CardTitle>
        <Button asChild variant="ghost" size="sm">
          <Link to="/history">View all</Link>
        </Button>
      </CardHeader>
      <CardContent className="space-y-2">
        {loading && <Skeleton className="h-24 w-full" />}
        {!loading && rows.length === 0 && <p className="py-6 text-center text-sm text-muted-foreground">{empty}</p>}
        {rows.map((r) => (
          <Link
            key={r.id}
            to="/report/$id"
            params={{ id: r.id }}
            className="flex items-center justify-between gap-3 rounded-lg border border-border/60 bg-card/40 p-3 transition-colors hover:border-primary/40"
          >
            <div className="min-w-0">
              <p className="truncate font-mono text-xs text-foreground/90">{r.target ?? "—"}</p>
              <p className="text-[11px] text-muted-foreground">
                {r.scan_type.toUpperCase()} · {new Date(r.created_at).toLocaleString()}
              </p>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <span className="font-mono text-xs text-muted-foreground">{r.risk_score}</span>
              <VerdictBadge verdict={r.result as Verdict} />
            </div>
          </Link>
        ))}
      </CardContent>
    </Card>
  );
}