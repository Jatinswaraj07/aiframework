import { createFileRoute } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { AppShell, useProfile } from "@/components/app/shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { updateMyProfile } from "@/lib/data.functions";
import { supabase } from "@/integrations/supabase/client";

export const Route = createFileRoute("/_authenticated/profile")({
  head: () => ({
    meta: [
      { title: "Your profile — Aegis" },
      { name: "description", content: "Manage your Aegis account details and review your scanning activity." },
      { property: "og:title", content: "Your profile — Aegis" },
      { property: "og:description", content: "Manage your Aegis account details." },
    ],
  }),
  component: ProfilePage,
});

function ProfilePage() {
  const { data } = useProfile();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (data?.profile?.full_name) setName(data.profile.full_name);
  }, [data?.profile?.full_name]);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await updateMyProfile({ data: { full_name: name.trim().slice(0, 100) } });
      await qc.invalidateQueries({ queryKey: ["me"] });
      toast.success("Profile updated");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not update your profile");
    } finally {
      setBusy(false);
    }
  }

  async function resetPassword() {
    const email = data?.profile?.email;
    if (!email) return;
    const { error } = await supabase.auth.resetPasswordForEmail(email, {
      redirectTo: `${window.location.origin}/reset-password`,
    });
    if (error) {
      toast.error(error.message);
      return;
    }
    toast.success("Password reset link sent to your inbox");
  }

  return (
    <AppShell title="Profile" subtitle="Account details and security">
      <div className="mx-auto max-w-2xl space-y-6">
        <Card className="glass">
          <CardHeader>
            <CardTitle className="text-base">Account</CardTitle>
            <CardDescription>Your email address is managed by the authentication provider.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={save} className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="email">Email</Label>
                <Input id="email" value={data?.profile?.email ?? ""} readOnly className="font-mono" />
              </div>
              <div className="space-y-2">
                <Label htmlFor="name">Full name</Label>
                <Input id="name" value={name} onChange={(e) => setName(e.target.value)} maxLength={100} />
              </div>
              <Button type="submit" disabled={busy}>
                {busy ? "Saving…" : "Save changes"}
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card className="glass">
          <CardHeader>
            <CardTitle className="text-base">Security</CardTitle>
            <CardDescription>Roles: {data?.roles?.join(", ") || "user"}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-sm text-muted-foreground">Total scans run: {data?.scanCount ?? 0}</p>
            <Button variant="secondary" onClick={resetPassword}>
              Send password reset link
            </Button>
          </CardContent>
        </Card>
      </div>
    </AppShell>
  );
}