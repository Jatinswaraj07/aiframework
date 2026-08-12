import { createFileRoute } from "@tanstack/react-router";
import { useMutation } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { toast } from "sonner";
import { FileUp, X } from "lucide-react";
import { AppShell } from "@/components/app/shell";
import { ScanResultView, ScanningAnimation, Disclaimer } from "@/components/app/scan-result";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { supabase } from "@/integrations/supabase/client";
import { scanFile } from "@/lib/scan.functions";
import type { ScanResult } from "@/lib/detection/types";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/_authenticated/scan/file")({
  head: () => ({
    meta: [
      { title: "File scanner — Aegis" },
      { name: "description", content: "Upload a PDF, DOCX or TXT document and extract its links and phishing indicators." },
      { property: "og:title", content: "File scanner — Aegis" },
      { property: "og:description", content: "Analyse PDF, DOCX and TXT documents for phishing content." },
    ],
  }),
  component: FileScanner,
});

const MAX_BYTES = 5 * 1024 * 1024;
const ALLOWED = [".pdf", ".docx", ".txt"];

function FileScanner() {
  const [file, setFile] = useState<File | null>(null);
  const [drag, setDrag] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const mutation = useMutation({
    mutationFn: async (f: File) => {
      const { data: userData } = await supabase.auth.getUser();
      const uid = userData.user?.id;
      if (!uid) throw new Error("Your session expired. Please sign in again.");
      const ext = f.name.slice(f.name.lastIndexOf(".")).toLowerCase();
      const path = `${uid}/${crypto.randomUUID()}${ext}`;
      const { error } = await supabase.storage.from("phishing-scans").upload(path, f, {
        contentType: f.type || "application/octet-stream",
        upsert: false,
      });
      if (error) throw new Error("Upload failed. Please try again.");
      return scanFile({
        data: { path, filename: f.name.slice(0, 200), mime: f.type || "application/octet-stream", size: f.size },
      });
    },
    onSuccess: (r) => {
      setResult(r);
      toast.success(`Scan complete — ${r.classification}`);
    },
    onError: (e: Error) => toast.error(e.message || "Scan failed"),
  });

  function pick(f: File | undefined) {
    if (!f) return;
    const ext = f.name.slice(f.name.lastIndexOf(".")).toLowerCase();
    if (!ALLOWED.includes(ext)) {
      toast.error("Only PDF, DOCX and TXT files are supported");
      return;
    }
    if (f.size > MAX_BYTES) {
      toast.error("Files must be 5 MB or smaller");
      return;
    }
    setResult(null);
    setFile(f);
  }

  return (
    <AppShell title="File scanner" subtitle="PDF, DOCX and TXT content and link analysis">
      <div className="mx-auto max-w-4xl space-y-6">
        <Card className="glass">
          <CardHeader>
            <CardTitle className="text-base">Document upload</CardTitle>
            <CardDescription>
              Files are stored privately and are only readable by your account. Maximum size 5 MB.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDrag(true);
              }}
              onDragLeave={() => setDrag(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDrag(false);
                pick(e.dataTransfer.files?.[0]);
              }}
              className={cn(
                "flex flex-col items-center gap-3 rounded-xl border-2 border-dashed p-10 text-center transition-colors",
                drag ? "border-primary bg-primary/5" : "border-border/70 bg-card/30",
              )}
            >
              <FileUp className="size-8 text-primary" />
              <p className="text-sm font-medium">Drag and drop a document here</p>
              <p className="text-xs text-muted-foreground">PDF, DOCX or TXT · up to 5 MB</p>
              <Button type="button" variant="secondary" size="sm" onClick={() => inputRef.current?.click()}>
                Choose file
              </Button>
              <input
                ref={inputRef}
                type="file"
                accept=".pdf,.docx,.txt"
                className="hidden"
                onChange={(e) => pick(e.target.files?.[0])}
              />
            </div>

            {file && (
              <div className="flex items-center justify-between gap-3 rounded-lg border border-border/60 bg-card/40 p-3">
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium">{file.name}</p>
                  <p className="text-xs text-muted-foreground">{(file.size / 1024).toFixed(0)} KB</p>
                </div>
                <div className="flex shrink-0 gap-2">
                  <Button size="sm" onClick={() => mutation.mutate(file)} disabled={mutation.isPending}>
                    {mutation.isPending ? "Scanning…" : "Scan file"}
                  </Button>
                  <Button size="icon" variant="ghost" onClick={() => setFile(null)} aria-label="Remove file">
                    <X className="size-4" />
                  </Button>
                </div>
              </div>
            )}
            <Disclaimer />
          </CardContent>
        </Card>

        {mutation.isPending && <ScanningAnimation label="Extracting and analysing document" />}
        {result && <ScanResultView result={result} />}
      </div>
    </AppShell>
  );
}