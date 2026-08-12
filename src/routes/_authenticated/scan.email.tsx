import { createFileRoute } from "@tanstack/react-router";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import { AppShell } from "@/components/app/shell";
import { ScanResultView, ScanningAnimation, Disclaimer } from "@/components/app/scan-result";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { scanEmail } from "@/lib/scan.functions";
import type { ScanResult } from "@/lib/detection/types";

export const Route = createFileRoute("/_authenticated/scan/email")({
  head: () => ({
    meta: [
      { title: "Email scanner — Aegis" },
      { name: "description", content: "Paste a suspicious email to detect spoofed senders, urgency lures and malicious links." },
      { property: "og:title", content: "Email scanner — Aegis" },
      { property: "og:description", content: "Detect spoofed senders and malicious links in emails." },
    ],
  }),
  component: EmailScanner,
});

function EmailScanner() {
  const [sender, setSender] = useState("");
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);

  const mutation = useMutation({
    mutationFn: () => scanEmail({ data: { sender: sender.trim(), subject: subject.trim(), body: body.trim() } }),
    onSuccess: (r) => {
      setResult(r);
      toast.success(`Scan complete — ${r.classification}`);
    },
    onError: (e: Error) => toast.error(e.message || "Scan failed"),
  });

  function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!body.trim()) {
      toast.error("Paste the email body to scan");
      return;
    }
    setResult(null);
    mutation.mutate();
  }

  return (
    <AppShell title="Email scanner" subtitle="Header, language and embedded-link analysis">
      <div className="mx-auto max-w-4xl space-y-6">
        <Card className="glass">
          <CardHeader>
            <CardTitle className="text-base">Suspicious email</CardTitle>
            <CardDescription>Paste the raw message. Do not include personal credentials or one-time codes.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={submit} className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="sender">Sender address</Label>
                  <Input
                    id="sender"
                    value={sender}
                    onChange={(e) => setSender(e.target.value)}
                    maxLength={320}
                    className="font-mono"
                    placeholder="security@paypa1-alerts.com"
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="subject">Subject</Label>
                  <Input
                    id="subject"
                    value={subject}
                    onChange={(e) => setSubject(e.target.value)}
                    maxLength={500}
                    placeholder="Urgent: your account will be suspended"
                  />
                </div>
              </div>
              <div className="space-y-2">
                <Label htmlFor="body">Email body</Label>
                <Textarea
                  id="body"
                  value={body}
                  onChange={(e) => setBody(e.target.value)}
                  maxLength={20000}
                  rows={10}
                  className="font-mono text-xs"
                  placeholder="Paste the full email text here…"
                  required
                />
                <p className="text-right text-[11px] text-muted-foreground">{body.length}/20000</p>
              </div>
              <Button type="submit" disabled={mutation.isPending}>
                {mutation.isPending ? "Scanning…" : "Scan email"}
              </Button>
            </form>
            <Disclaimer className="mt-4" />
          </CardContent>
        </Card>

        {mutation.isPending && <ScanningAnimation label="Analysing email" />}
        {result && <ScanResultView result={result} />}
      </div>
    </AppShell>
  );
}