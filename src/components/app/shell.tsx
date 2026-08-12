import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import {
  Activity,
  FileSearch,
  Gauge,
  History,
  LinkIcon,
  LogOut,
  Mail,
  Menu,
  MessageSquare,
  ScrollText,
  ServerCog,
  Radar,
  User as UserIcon,
  Users,
  X,
} from "lucide-react";
import { Logo } from "./logo";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { supabase } from "@/integrations/supabase/client";
import { getMyProfile, recordAuthEvent } from "@/lib/data.functions";

const NAV = [
  { to: "/dashboard", label: "Dashboard", icon: Gauge },
  { to: "/scan/url", label: "URL scanner", icon: LinkIcon },
  { to: "/scan/email", label: "Email scanner", icon: Mail },
  { to: "/scan/sms", label: "SMS scanner", icon: MessageSquare },
  { to: "/scan/file", label: "File scanner", icon: FileSearch },
  { to: "/history", label: "Scan history", icon: History },
  { to: "/profile", label: "Profile", icon: UserIcon },
] as const;

const ADMIN_NAV = [
  { to: "/admin", label: "Admin overview", icon: Activity },
  { to: "/admin/users", label: "Users", icon: Users },
  { to: "/admin/scans", label: "All scans", icon: History },
  { to: "/admin/threat-intelligence", label: "Threat intel", icon: Radar },
  { to: "/admin/audit-logs", label: "Audit logs", icon: ScrollText },
  { to: "/admin/system-health", label: "System health", icon: ServerCog },
] as const;

export function useProfile() {
  return useQuery({ queryKey: ["me"], queryFn: () => getMyProfile(), staleTime: 60_000 });
}

export function AppShell({ children, title, subtitle }: { children: ReactNode; title: string; subtitle?: string }) {
  const [open, setOpen] = useState(false);
  const { data: me } = useProfile();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const navigate = useNavigate();
  const qc = useQueryClient();

  async function signOut() {
    try {
      await recordAuthEvent({ data: { action: "logout" } });
    } catch {
      /* auditing must never block sign-out */
    }
    await qc.cancelQueries();
    qc.clear();
    await supabase.auth.signOut();
    navigate({ to: "/auth", replace: true });
  }

  const sidebar = (
    <div className="flex h-full flex-col gap-6 p-4">
      <Link to="/" className="px-2 pt-1" onClick={() => setOpen(false)}>
        <Logo />
      </Link>
      <nav className="flex-1 space-y-1 overflow-y-auto">
        {NAV.map((item) => (
          <NavItem key={item.to} {...item} active={pathname === item.to} onClick={() => setOpen(false)} />
        ))}
        {me?.isAdmin && (
          <>
            <p className="px-3 pt-5 pb-2 font-mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
              Administration
            </p>
            {ADMIN_NAV.map((item) => (
              <NavItem key={item.to} {...item} active={pathname === item.to} onClick={() => setOpen(false)} />
            ))}
          </>
        )}
      </nav>
      <div className="rounded-xl border border-border/60 bg-card/60 p-3">
        <p className="truncate text-sm font-medium">{me?.profile?.full_name || "Analyst"}</p>
        <p className="truncate text-xs text-muted-foreground">{me?.profile?.email}</p>
        <Button variant="ghost" size="sm" className="mt-2 w-full justify-start gap-2" onClick={signOut}>
          <LogOut className="size-4" /> Sign out
        </Button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-background">
      <div className="pointer-events-none fixed inset-0 grid-bg opacity-40" aria-hidden />
      <aside className="fixed inset-y-0 left-0 z-40 hidden w-64 border-r border-border/60 bg-sidebar/80 backdrop-blur lg:block">
        {sidebar}
      </aside>

      {open && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div className="absolute inset-0 bg-background/80 backdrop-blur-sm" onClick={() => setOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-72 border-r border-border/60 bg-sidebar">
            <button
              className="absolute right-3 top-4 rounded-md p-1 text-muted-foreground hover:text-foreground"
              onClick={() => setOpen(false)}
              aria-label="Close navigation"
            >
              <X className="size-5" />
            </button>
            {sidebar}
          </aside>
        </div>
      )}

      <div className="relative lg:pl-64">
        <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-border/60 bg-background/80 px-4 py-4 backdrop-blur md:px-8">
          <Button variant="ghost" size="icon" className="lg:hidden" onClick={() => setOpen(true)} aria-label="Open navigation">
            <Menu className="size-5" />
          </Button>
          <div className="min-w-0">
            <h1 className="truncate font-display text-lg font-semibold md:text-xl">{title}</h1>
            {subtitle && <p className="truncate text-xs text-muted-foreground md:text-sm">{subtitle}</p>}
          </div>
        </header>
        <main className="px-4 py-6 md:px-8 md:py-8">{children}</main>
      </div>
    </div>
  );
}

function NavItem({
  to,
  label,
  icon: Icon,
  active,
  onClick,
}: {
  to: string;
  label: string;
  icon: typeof Gauge;
  active: boolean;
  onClick: () => void;
}) {
  return (
    <Link
      to={to}
      onClick={onClick}
      className={cn(
        "flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors",
        active
          ? "bg-primary/12 text-primary ring-1 ring-primary/25"
          : "text-muted-foreground hover:bg-sidebar-accent hover:text-foreground",
      )}
    >
      <Icon className="size-4 shrink-0" />
      <span className="truncate">{label}</span>
    </Link>
  );
}