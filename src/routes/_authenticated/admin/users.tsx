import { createFileRoute } from "@tanstack/react-router";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import { AppShell } from "@/components/app/shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { getAdminUsers, setUserRole } from "@/lib/admin.functions";

export const Route = createFileRoute("/_authenticated/admin/users")({
  head: () => ({
    meta: [
      { title: "User management — Aegis admin" },
      { name: "description", content: "Review platform users, their activity and role assignments." },
      { property: "og:title", content: "User management — Aegis admin" },
      { property: "og:description", content: "Review users and role assignments." },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: AdminUsers,
});

function AdminUsers() {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const qc = useQueryClient();
  const { data, isLoading } = useQuery({
    queryKey: ["admin", "users", search, page],
    queryFn: () => getAdminUsers({ data: { search, page } }),
    placeholderData: keepPreviousData,
    retry: false,
  });

  async function toggleAdmin(userId: string, isAdmin: boolean) {
    try {
      await setUserRole({ data: { userId, role: "admin", grant: !isAdmin } });
      await qc.invalidateQueries({ queryKey: ["admin", "users"] });
      toast.success(isAdmin ? "Admin role revoked" : "Admin role granted");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Role update failed");
    }
  }

  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / (data?.pageSize ?? 20)));

  return (
    <AppShell title="User management" subtitle={`${data?.total ?? 0} registered users`}>
      <div className="space-y-4">
        <Input
          value={search}
          onChange={(e) => {
            setPage(1);
            setSearch(e.target.value);
          }}
          placeholder="Search by name or email…"
          maxLength={200}
          className="max-w-sm"
          aria-label="Search users"
        />
        <Card className="glass">
          <CardContent className="space-y-2 p-4">
            {isLoading && <Skeleton className="h-56 w-full" />}
            {data?.users.map((u) => {
              const isAdmin = (u.roles as string[]).includes("admin");
              return (
                <div key={u.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border/60 bg-card/40 p-3">
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium">{u.full_name || "Unnamed analyst"}</p>
                    <p className="truncate font-mono text-xs text-muted-foreground">{u.email}</p>
                    <p className="text-[11px] text-muted-foreground">
                      {u.scanCount} scans · last activity {u.lastActivity ? new Date(u.lastActivity).toLocaleDateString() : "never"}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="rounded-full border border-border bg-muted/40 px-2.5 py-1 font-mono text-[10px] uppercase">
                      {isAdmin ? "admin" : "user"}
                    </span>
                    <Button size="sm" variant={isAdmin ? "secondary" : "default"} onClick={() => toggleAdmin(u.id, isAdmin)}>
                      {isAdmin ? "Revoke admin" : "Make admin"}
                    </Button>
                  </div>
                </div>
              );
            })}
            {!isLoading && (data?.users.length ?? 0) === 0 && (
              <p className="py-10 text-center text-sm text-muted-foreground">No users match that search.</p>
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