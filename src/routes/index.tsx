import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { FileSearch, LinkIcon, Mail, MessageSquare, Radar, ShieldCheck, Sparkles, Lock } from "lucide-react";
import heroImage from "@/assets/hero-shield.jpg";
import { Logo } from "@/components/app/logo";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { supabase } from "@/integrations/supabase/client";
import { DISCLAIMER } from "@/lib/detection/types";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Aegis — AI Phishing Detection & Cybersecurity Analysis" },
      {
        name: "description",
        content:
          "Aegis combines live threat intelligence, deterministic heuristics and AI reasoning to detect phishing in URLs, emails, SMS messages and documents.",
      },
      { property: "og:title", content: "Aegis — AI Phishing Detection & Cybersecurity Analysis" },
      {
        property: "og:description",
        content: "Scan URLs, emails, SMS and files. Get a 0-100 risk score, threat indicators and clear guidance.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: Landing,
});

const FEATURES = [
  { icon: LinkIcon, title: "URL analysis", body: "Domain age signals, punycode, look-alike brands, redirect and TLD risk, plus URLhaus and PhishTank reputation." },
  { icon: Mail, title: "Email analysis", body: "Header and sender inspection, urgency and credential-harvesting language, embedded link extraction." },
  { icon: MessageSquare, title: "SMS / smishing", body: "Shortened link expansion signals, lure patterns, OTP and payment scam detection." },
  { icon: FileSearch, title: "Document analysis", body: "Safe text extraction from PDF, DOCX and TXT, then full link and content heuristics." },
  { icon: Radar, title: "Live threat intel", body: "Every indicator is cross-checked against public malware and phishing feeds in real time." },
  { icon: Sparkles, title: "AI explanation layer", body: "Plain-language reasoning on top of a deterministic score — the AI explains, it never overrides the evidence." },
];

function Landing() {
  const [signedIn, setSignedIn] = useState(false);
  useEffect(() => {
    supabase.auth.getSession().then(({ data }) => setSignedIn(!!data.session));
  }, []);

  return (
    <div className="min-h-screen bg-background">
      <header className="sticky top-0 z-30 border-b border-border/50 bg-background/70 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3.5 md:px-6">
          <Logo />
          <nav className="flex items-center gap-2">
            {signedIn ? (
              <Button asChild size="sm">
                <Link to="/dashboard">Open console</Link>
              </Button>
            ) : (
              <>
                <Button asChild variant="ghost" size="sm">
                  <Link to="/auth">Sign in</Link>
                </Button>
                <Button asChild size="sm">
                  <Link to="/auth">Get started</Link>
                </Button>
              </>
            )}
          </nav>
        </div>
      </header>

      <section className="hero-glow relative overflow-hidden">
        <div className="grid-bg">
          <div className="mx-auto grid max-w-6xl items-center gap-10 px-4 py-16 md:grid-cols-2 md:px-6 md:py-24">
            <div className="space-y-6">
              <span className="inline-flex items-center gap-2 rounded-full border border-primary/30 bg-primary/10 px-3 py-1 font-mono text-[11px] uppercase tracking-widest text-primary">
                <ShieldCheck className="size-3.5" /> Defensive security tooling
              </span>
              <h1 className="font-display text-4xl font-bold leading-[1.1] tracking-tight md:text-5xl lg:text-6xl">
                Catch phishing before <span className="text-primary">someone clicks</span>.
              </h1>
              <p className="max-w-xl text-base leading-relaxed text-muted-foreground md:text-lg">
                Aegis analyses URLs, emails, SMS messages and documents with live threat intelligence, deterministic
                heuristics and an AI explanation layer — returning a transparent 0-100 risk score you can defend to
                your stakeholders.
              </p>
              <div className="flex flex-wrap gap-3">
                <Button asChild size="lg">
                  <Link to={signedIn ? "/dashboard" : "/auth"}>{signedIn ? "Open console" : "Start scanning free"}</Link>
                </Button>
                <Button asChild size="lg" variant="secondary">
                  <a href="#capabilities">See capabilities</a>
                </Button>
              </div>
              <div className="flex flex-wrap gap-5 pt-2 font-mono text-xs text-muted-foreground">
                <span>URLhaus feed</span>
                <span>PhishTank feed</span>
                <span>Row-level isolated data</span>
              </div>
            </div>
            <div className="relative">
              <div className="absolute -inset-6 rounded-[2rem] bg-primary/10 blur-3xl" aria-hidden />
              <img
                src={heroImage}
                alt="Holographic shield deflecting malicious data packets"
                width={1280}
                height={960}
                className="relative w-full rounded-2xl border border-border/60 shadow-2xl"
              />
            </div>
          </div>
        </div>
      </section>

      <section id="capabilities" className="mx-auto max-w-6xl px-4 py-16 md:px-6 md:py-24">
        <h2 className="font-display text-2xl font-bold md:text-3xl">One detection engine, four attack surfaces</h2>
        <p className="mt-3 max-w-2xl text-muted-foreground">
          Every scan runs through the same scoring pipeline, so a malicious link found inside a PDF is judged exactly
          like one pasted into the URL scanner.
        </p>
        <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map((f) => (
            <Card key={f.title} className="glass transition-colors hover:border-primary/40">
              <CardContent className="space-y-3 p-5">
                <span className="grid size-10 place-items-center rounded-xl bg-primary/12 ring-1 ring-primary/25">
                  <f.icon className="size-5 text-primary" />
                </span>
                <h3 className="font-display text-base font-semibold">{f.title}</h3>
                <p className="text-sm leading-relaxed text-muted-foreground">{f.body}</p>
              </CardContent>
            </Card>
          ))}
        </div>
      </section>

      <section className="border-y border-border/50 bg-card/30">
        <div className="mx-auto grid max-w-6xl gap-6 px-4 py-14 md:grid-cols-3 md:px-6">
          {[
            { k: "0-100", v: "Deterministic risk score computed from weighted evidence, never from vibes." },
            { k: "3 verdicts", v: "Safe, suspicious or phishing — with the exact indicators that produced it." },
            { k: "Full audit trail", v: "Every scan, role change and login is recorded for review by administrators." },
          ].map((s) => (
            <div key={s.k}>
              <p className="font-display text-3xl font-bold text-primary">{s.k}</p>
              <p className="mt-2 text-sm text-muted-foreground">{s.v}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-4 py-16 md:px-6 md:py-20">
        <Card className="glass">
          <CardContent className="flex flex-col items-start gap-5 p-8 md:flex-row md:items-center md:justify-between">
            <div className="space-y-2">
              <h2 className="font-display text-2xl font-bold">Ready to triage your first suspicious message?</h2>
              <p className="text-sm text-muted-foreground">Create an account and run a scan in under a minute.</p>
            </div>
            <Button asChild size="lg">
              <Link to={signedIn ? "/dashboard" : "/auth"}>{signedIn ? "Open console" : "Create free account"}</Link>
            </Button>
          </CardContent>
        </Card>
      </section>

      <footer className="border-t border-border/50">
        <div className="mx-auto max-w-6xl space-y-3 px-4 py-10 md:px-6">
          <Logo />
          <p className="flex items-start gap-2 text-xs text-muted-foreground">
            <Lock className="mt-0.5 size-3.5 shrink-0" />
            {DISCLAIMER}
          </p>
          <p className="text-xs text-muted-foreground">
            Aegis is a defensive security tool. Never use it to test systems you are not authorised to assess.
          </p>
        </div>
      </footer>
    </div>
  );
}