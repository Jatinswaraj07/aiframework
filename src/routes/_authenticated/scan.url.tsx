import { createFileRoute } from "@tanstack/react-router";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import { AppShell } from "@/components/app/shell";
import { ScanResultView, ScanningAnimation, Disclaimer } from "@/components/app/scan-result";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { scanUrl } from "@/lib/scan.functions";
import type { ScanResult } from "@/lib/detection/types";

export const Route = createFileRoute("/_authenticated/scan/url")({
  head: () => ({
    meta: [
      { title: "URL scanner — Aegis" },
      { name: "description", content: "Check any link against threat intelligence feeds and phishing heuristics." },
      { property: "og:title", content: "URL scanner — Aegis" },
      { property: "og:description", content: "Check any link for phishing signals." },
    ],
  }),
  component: UrlScanner,
});

function UrlScanner() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);

  const mutation = useMutation({
    mutationFn: (value: string) => scanUrl({ data: { url: value } }),
    onSuccess: (r) => {
      setResult(r);
      toast.success(`Scan complete — ${r.classification}`);
    },
    onError: (e: Error) => toast.error(e.message || "Scan failed"),
  });

  function submit(e: React.FormEvent) {
    e.preventDefault();
    const value = url.trim();
    if (!value) {
      toast.error("Enter a URL to scan");
      return;
    }
    if (value.length > 2048) {
      toast.error("That URL is too long");
      return;
    }
    setResult(null);
    mutation.mutate(value);
  }

  return (
    <AppShell title="URL scanner" subtitle="Reputation, heuristics and AI reasoning for any link">
      <div className="mx-auto max-w-4xl space-y-6">
        <Card className="glass">
          <CardHeader>
            <CardTitle className="text-base">Link to analyse</CardTitle>
            <CardDescription>
              Aegis never opens the page in your browser. Only reputation and structural analysis are performed.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={submit} className="flex flex-col gap-3 sm:flex-row">
              <Input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://secure-login.example-verify.com/account"
                maxLength={2048}
                inputMode="url"
                className="font-mono"
                aria-label="URL to scan"
              />
              <Button type="submit" disabled={mutation.isPending} className="sm:w-40">
                {mutation.isPending ? "Scanning…" : "Scan URL"}
              </Button>
            </form>
            <Disclaimer className="mt-4" />
          </CardContent>
        </Card>

        {mutation.isPending && <ScanningAnimation label="Analysing link" />}
        {result && <ScanResultView result={result} />}
      </div>
    </AppShell>
  );
}