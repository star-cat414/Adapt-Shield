import type { Metadata } from "next";
import { Activity, Database, Network, ShieldCheck } from "lucide-react";

import { BrandMark } from "@/components/brand-mark";
import { LoginForm } from "@/components/login-form";

export const metadata: Metadata = {
  title: "Sign in",
  description: "SOC analyst access to the Adapt Shield SOC.",
};

const foundationItems = [
  { label: "FastAPI control plane", value: "Ready", icon: Activity },
  { label: "JWT access tokens", value: "Enabled", icon: ShieldCheck },
  { label: "PostgreSQL audit trail", value: "Enabled", icon: Database },
  { label: "Wazuh telemetry", value: "Stored alerts", icon: Network },
] as const;

export default function LoginPage() {
  return (
    <main className="relative flex min-h-screen items-center justify-center overflow-hidden px-4 py-10 sm:px-6">
      <div className="pointer-events-none absolute left-1/2 top-0 h-px w-[70%] -translate-x-1/2 bg-gradient-to-r from-transparent via-soc-accent/30 to-transparent" />
      <div className="pointer-events-none absolute -left-32 bottom-[-10rem] size-[24rem] rounded-full bg-soc-accent/[0.04] blur-3xl" />

      <div className="grid w-full max-w-5xl overflow-hidden rounded-2xl border border-soc-line bg-soc-panel shadow-[0_24px_60px_-24px_rgba(15,23,42,0.18)] lg:grid-cols-[1.08fr_0.92fr]">
        <section className="relative hidden flex-col justify-between overflow-hidden border-r border-soc-line bg-gradient-to-br from-soc-accent/[0.08] via-soc-panel to-soc-violet/[0.07] p-10 lg:flex">
          <div
            className="absolute inset-0 bg-[linear-gradient(rgba(37,99,235,0.05)_1px,transparent_1px),linear-gradient(90deg,rgba(37,99,235,0.05)_1px,transparent_1px)]"
            style={{ backgroundSize: "32px 32px" }}
          />
          <div className="absolute -right-24 top-10 size-72 rounded-full bg-soc-accent/[0.07] blur-3xl" />

          <div className="relative">
            <BrandMark />
            <div className="mt-20 max-w-md">
              <span className="inline-flex items-center gap-2 rounded-full border border-soc-accent/20 bg-soc-accent/[0.06] px-3 py-1.5 font-mono text-[9px] uppercase tracking-[0.16em] text-soc-accent">
                <ShieldCheck className="size-3.5" aria-hidden="true" />
                Security operations platform
              </span>
              <h1 className="mt-6 text-4xl font-semibold leading-[1.12] tracking-[-0.035em] text-soc-text">
                Detect. Triage.
                <br />
                <span className="text-soc-accent">Respond with control.</span>
              </h1>
              <p className="mt-5 text-sm leading-7 text-soc-muted">
                A centralized incident response workspace for network and web
                security monitoring, built around a strict control-plane
                boundary.
              </p>
            </div>
          </div>

          <div className="relative mt-16 grid gap-2.5">
            {foundationItems.map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.label}
                  className="flex items-center justify-between rounded-lg border border-soc-line/70 bg-soc-raised px-3.5 py-3"
                >
                  <span className="flex items-center gap-2.5 text-xs text-soc-muted">
                    <Icon
                      className="size-3.5 text-soc-faint"
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                    {item.label}
                  </span>
                  <span className="font-mono text-[9px] uppercase tracking-[0.12em] text-soc-faint">
                    {item.value}
                  </span>
                </div>
              );
            })}
          </div>
        </section>

        <section className="relative flex flex-col justify-center p-6 sm:p-10 lg:p-12">
          <div className="mb-10 flex items-center justify-between lg:hidden">
            <BrandMark />
            <span className="rounded-full border border-soc-accent/20 bg-soc-accent/[0.06] px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.12em] text-soc-accent">
              Secure sign-in
            </span>
          </div>

          <div className="mb-7">
            <p className="soc-kicker">Secure sign-in</p>
            <h2 className="mt-2 text-2xl font-semibold tracking-[-0.02em] text-soc-text">
              Sign in to Adapt Shield
            </h2>
            <p className="mt-2 text-sm leading-6 text-soc-muted">
              Use the account issued by your administrator. Access is limited by
              your assigned role.
            </p>
          </div>

          <LoginForm />

          <p className="mt-8 border-t border-soc-line/70 pt-5 text-center font-mono text-[9px] uppercase tracking-[0.13em] text-soc-faint">
            Authorized use only · local development
          </p>
        </section>
      </div>
    </main>
  );
}
