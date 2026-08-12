import { AlertTriangle, ShieldAlert, ShieldCheck } from "lucide-react";
import { cn } from "@/lib/utils";

export type Verdict = "safe" | "suspicious" | "phishing";

const MAP: Record<Verdict, { label: string; cls: string; ring: string; icon: typeof ShieldCheck }> = {
  safe: {
    label: "Safe",
    cls: "bg-safe/15 text-safe border-safe/35",
    ring: "text-safe",
    icon: ShieldCheck,
  },
  suspicious: {
    label: "Suspicious",
    cls: "bg-warn/15 text-warn border-warn/35",
    ring: "text-warn",
    icon: AlertTriangle,
  },
  phishing: {
    label: "Phishing",
    cls: "bg-danger/15 text-danger border-danger/40",
    ring: "text-danger",
    icon: ShieldAlert,
  },
};

export function VerdictBadge({ verdict, className }: { verdict: Verdict; className?: string }) {
  const m = MAP[verdict] ?? MAP.safe;
  const Icon = m.icon;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold uppercase tracking-wide",
        m.cls,
        className,
      )}
    >
      <Icon className="size-3.5" aria-hidden />
      {m.label}
    </span>
  );
}

export function severityClass(sev: string) {
  switch (sev) {
    case "critical":
      return "bg-danger/15 text-danger border-danger/40";
    case "high":
      return "bg-danger/10 text-danger border-danger/25";
    case "medium":
      return "bg-warn/15 text-warn border-warn/35";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}

export function RiskGauge({ score, verdict, size = 148 }: { score: number; verdict: Verdict; size?: number }) {
  const m = MAP[verdict] ?? MAP.safe;
  const r = size / 2 - 10;
  const c = 2 * Math.PI * r;
  const offset = c - (Math.min(100, Math.max(0, score)) / 100) * c;
  return (
    <div className="relative" style={{ width: size, height: size }} role="img" aria-label={`Risk score ${score} of 100`}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" strokeWidth="10" className="stroke-muted" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={offset}
          className={cn("transition-all duration-700", m.ring)}
          stroke="currentColor"
        />
      </svg>
      <div className="absolute inset-0 grid place-items-center text-center">
        <div>
          <div className={cn("font-display text-3xl font-bold", m.ring)}>{score}</div>
          <div className="text-[10px] font-mono uppercase tracking-widest text-muted-foreground">risk / 100</div>
        </div>
      </div>
    </div>
  );
}