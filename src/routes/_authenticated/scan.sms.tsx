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
import { scanSms } from "@/lib/scan.functions";
import type { ScanResult } from "@/lib/detection/types";

export const Route = createFileRoute("/_authenticated/scan/sms")({
  head: () => ({
    meta: [
      { title: "SMS scanner — Aegis" },
      { name: "description", content: "Analyse text messages for smishing, fake delivery notices and OTP theft attempts." },
      { property: "og:title", content: "SMS scanner — Aegis" },
      { property: "og:description", content: "Analyse text messages for smishing attempts." },
    ],
  }),
  component: SmsScanner,
});

function SmsScanner() {
  const [sender, setSender] = useState("");
  const [body, setBody] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);

  const mutation = useMutation({
    mutationFn: () => scanSms({ data: { sender: sender.trim(), body: body.trim() } }),
    onSuccess: (r) => {
      setResult(r);
      toast.success(`Scan complete — ${r.classification}`);
    },
    onError: (e: Error) => toast.error(e.message || "Scan failed"),
  });

  function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!body.trim()) {
      toast.error("Paste the message text to scan");
      return;
    }
    setResult(null);
    mutation.mutate();
  }

  return (
    <AppShell title="SMS scanner" subtitle="Smishing, delivery scams and OTP lures">
      <div className="mx-auto max-w-4xl space-y-6">
        <Card className="glass">
          <CardHeader>
            <CardTitle className="text-base">Text message</CardTitle>
            <CardDescription>Never forward a real one-time code. Replace it with X's before scanning.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={submit} className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="sender">Sender / shortcode</Label>
                <Input
                  id="sender"
                  value={sender}
                  onChange={(e) => setSender(e.target.value)}
                  maxLength={64}
                  className="font-mono sm:max-w-xs"
                  placeholder="+1 555 018 2244"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="sms">Message</Label>
                <Textarea
                  id="sms"
                  value={body}
                  onChange={(e) => setBody(e.target.value)}
                  maxLength={2000}
                  rows={6}
                  className="font-mono text-xs"
                  placeholder="Your parcel is held at customs. Pay the 1.99 fee at http://…"
                  required
                />
                <p className="text-right text-[11px] text-muted-foreground">{body.length}/2000</p>
              </div>
              <Button type="submit" disabled={mutation.isPending}>
                {mutation.isPending ? "Scanning…" : "Scan message"}
              </Button>
            </form>
            <Disclaimer className="mt-4" />
          </CardContent>
        </Card>

        {mutation.isPending && <ScanningAnimation label="Analysing message" />}
        {result && <ScanResultView result={result} />}
      </div>
    </AppShell>
  );
}