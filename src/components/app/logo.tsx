import { ShieldCheck } from "lucide-react";
import { cn } from "@/lib/utils";

export function Logo({ className, compact = false }: { className?: string; compact?: boolean }) {
  return (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <span className="relative grid size-9 place-items-center rounded-xl bg-primary/15 ring-1 ring-primary/30">
        <ShieldCheck className="size-5 text-primary" />
      </span>
      {!compact && (
        <span className="font-display text-lg font-bold tracking-tight">
          Aegis<span className="text-primary">.</span>
          <span className="ml-1 text-[10px] font-mono uppercase tracking-[0.2em] text-muted-foreground">
            phish-intel
          </span>
        </span>
      )}
    </span>
  );
}