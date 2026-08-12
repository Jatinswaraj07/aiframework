import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { z } from "zod";
import { supabase } from "@/integrations/supabase/client";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Logo } from "@/components/app/logo";
import { recordAuthEvent } from "@/lib/data.functions";

export const Route = createFileRoute("/auth")({
  head: () => ({
    meta: [
      { title: "Sign in — Aegis Phishing Detection" },
      { name: "description", content: "Sign in or create an Aegis account to scan URLs, emails, SMS and files for phishing." },
      { property: "og:title", content: "Sign in — Aegis Phishing Detection" },
      { property: "og:description", content: "Secure access to the Aegis phishing analysis console." },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: AuthPage,
});

const emailSchema = z.string().trim().email("Enter a valid email address").max(255);
const passwordSchema = z.string().min(8, "Password must be at least 8 characters").max(128);

function AuthPage() {
  const navigate = useNavigate();
  const [mode, setMode] = useState<"signin" | "signup">("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    supabase.auth.getSession().then(({ data }) => {
      if (data.session) navigate({ to: "/dashboard", replace: true });
    });
  }, [navigate]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    const emailCheck = emailSchema.safeParse(email);
    if (!emailCheck.success) { toast.error(emailCheck.error.issues[0]!.message); return; }
    const passCheck = passwordSchema.safeParse(password);
    if (!passCheck.success) { toast.error(passCheck.error.issues[0]!.message); return; }
    setBusy(true);
    try {
      if (mode === "signup") {
        const { data, error } = await supabase.auth.signUp({
          email: emailCheck.data,
          password,
          options: {
            emailRedirectTo: `${window.location.origin}/dashboard`,
            data: { full_name: fullName.trim().slice(0, 100) },
          },
        });
        if (error) throw error;
        if (!data.session) {
          setNotice("Account created. Check your inbox and confirm your email address to activate the account.");
          toast.success("Confirmation email sent");
          return;
        }
        toast.success("Account created");
        navigate({ to: "/dashboard" });
      } else {
        const { error } = await supabase.auth.signInWithPassword({ email: emailCheck.data, password });
        if (error) throw error;
        try {
          await recordAuthEvent({ data: { action: "login" } });
        } catch {
          /* ignore audit failures */
        }
        toast.success("Signed in");
        navigate({ to: "/dashboard" });
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : "Authentication failed";
      toast.error(message);
      setNotice(message);
    } finally {
      setBusy(false);
    }
  }

  async function forgotPassword() {
    const check = emailSchema.safeParse(email);
    if (!check.success) { toast.error("Enter your email address first"); return; }
    setBusy(true);
    const { error } = await supabase.auth.resetPasswordForEmail(check.data, {
      redirectTo: `${window.location.origin}/reset-password`,
    });
    setBusy(false);
    if (error) { toast.error(error.message); return; }
    toast.success("Password reset link sent");
    setNotice("If that address has an account, a password reset link is on its way.");
  }

  return (
    <div className="hero-glow min-h-screen">
      <div className="grid-bg flex min-h-screen items-center justify-center px-4 py-12">
        <div className="w-full max-w-md space-y-6">
          <Link to="/" className="flex justify-center">
            <Logo />
          </Link>
          <Card className="glass">
            <CardHeader>
              <CardTitle className="font-display">Security console access</CardTitle>
              <CardDescription>Authentication is handled by encrypted, managed identity services.</CardDescription>
            </CardHeader>
            <CardContent>
              <Tabs value={mode} onValueChange={(v) => setMode(v as "signin" | "signup")}>
                <TabsList className="grid w-full grid-cols-2">
                  <TabsTrigger value="signin">Sign in</TabsTrigger>
                  <TabsTrigger value="signup">Create account</TabsTrigger>
                </TabsList>
                <TabsContent value={mode} className="pt-4">
                  <form onSubmit={submit} className="space-y-4">
                    {mode === "signup" && (
                      <div className="space-y-2">
                        <Label htmlFor="fullName">Full name</Label>
                        <Input
                          id="fullName"
                          value={fullName}
                          onChange={(e) => setFullName(e.target.value)}
                          maxLength={100}
                          autoComplete="name"
                          placeholder="Alex Mercer"
                        />
                      </div>
                    )}
                    <div className="space-y-2">
                      <Label htmlFor="email">Email</Label>
                      <Input
                        id="email"
                        type="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        required
                        maxLength={255}
                        autoComplete="email"
                        placeholder="analyst@company.com"
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="password">Password</Label>
                      <Input
                        id="password"
                        type="password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        required
                        minLength={8}
                        maxLength={128}
                        autoComplete={mode === "signup" ? "new-password" : "current-password"}
                      />
                    </div>
                    <Button type="submit" className="w-full" disabled={busy}>
                      {busy ? "Working…" : mode === "signup" ? "Create account" : "Sign in"}
                    </Button>
                    {mode === "signin" && (
                      <button
                        type="button"
                        onClick={forgotPassword}
                        className="w-full text-center text-xs text-muted-foreground underline-offset-4 hover:text-primary hover:underline"
                      >
                        Forgot your password?
                      </button>
                    )}
                  </form>
                </TabsContent>
              </Tabs>
              {notice && (
                <p className="mt-4 rounded-lg border border-border/60 bg-muted/40 p-3 text-xs text-muted-foreground">
                  {notice}
                </p>
              )}
            </CardContent>
          </Card>
          <p className="text-center text-xs text-muted-foreground">
            Passwords are never stored by this application. Sessions expire automatically.
          </p>
        </div>
      </div>
    </div>
  );
}