"use client";

import { useState } from "react";
import { CheckIcon, CopyIcon } from "./icons";

export function Card({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return (
    <div className={`rounded-xl border border-slate-200 bg-white p-5 ${className}`}>
      {children}
    </div>
  );
}

export function Chip({
  text,
  color,
  dotColor,
}: {
  text: string;
  color: string;
  dotColor?: string;
}) {
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs font-medium capitalize ${color}`}
    >
      {dotColor && <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotColor}`} aria-hidden="true" />}
      {text}
    </span>
  );
}

export function ScoreMeter({ score }: { score: number | null | undefined }) {
  if (score === null || score === undefined) {
    return <span className="tabular-nums text-slate-400">—</span>;
  }
  const barColor = score >= 80 ? "bg-emerald-600" : score >= 50 ? "bg-amber-500" : "bg-rose-600";
  const textColor = score >= 80 ? "text-emerald-700" : score >= 50 ? "text-amber-700" : "text-rose-700";
  return (
    <div className="inline-flex items-center gap-2.5">
      <div className="h-1.5 w-14 overflow-hidden rounded-full bg-slate-200/80">
        <div
          className={`h-full rounded-full transition-[width] duration-300 ease-out-quint ${barColor}`}
          style={{ width: `${Math.max(4, Math.min(100, score))}%` }}
        />
      </div>
      <span className={`tabular-nums text-sm font-semibold ${textColor}`}>{score}</span>
    </div>
  );
}

export function StatCard({
  label,
  value,
  hint,
  tone = "text-slate-900",
}: {
  label: string;
  value: string | number;
  hint?: string;
  tone?: string;
}) {
  return (
    <Card className="p-4">
      <div className="text-xs font-medium text-slate-500">{label}</div>
      <div className={`mt-1.5 tabular-nums text-2xl font-semibold tracking-tight ${tone}`}>{value}</div>
      {hint && <div className="mt-1 text-xs text-slate-500">{hint}</div>}
    </Card>
  );
}

export function Spinner({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2.5 py-12 text-sm text-slate-500">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-slate-200 border-t-teal-700" />
      <span>{label}</span>
    </div>
  );
}

export function Skeleton({ className = "" }: { className?: string }) {
  return <div className={`animate-pulse rounded-md bg-slate-200/70 ${className}`} />;
}

export function PageSkeleton() {
  return (
    <div className="space-y-6" aria-busy="true" aria-label="Loading page">
      <div className="space-y-2">
        <Skeleton className="h-7 w-48" />
        <Skeleton className="h-4 w-80 max-w-full" />
      </div>
      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <Card key={i} className="space-y-3 p-4">
            <Skeleton className="h-3.5 w-24" />
            <Skeleton className="h-7 w-16" />
          </Card>
        ))}
      </div>
      <Card className="space-y-3">
        <Skeleton className="h-4 w-36" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-5/6" />
      </Card>
    </div>
  );
}

export function Empty({
  text,
  hint,
  action,
}: {
  text: string;
  hint?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
      <p className="text-sm font-medium text-slate-700">{text}</p>
      {hint && <p className="mt-1 max-w-md text-xs text-slate-500">{hint}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function SectionTitle({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <h2 className={`mb-3 text-sm font-semibold text-slate-900 ${className}`}>
      {children}
    </h2>
  );
}

export function CopyButton({
  text,
  label = "Copy",
  variant = "light",
}: {
  text: string;
  label?: string;
  variant?: "light" | "dark";
}) {
  const [copied, setCopied] = useState(false);

  async function onCopy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      /* clipboard unavailable */
    }
  }

  const cls =
    variant === "dark"
      ? "border-slate-700 bg-slate-800/80 text-slate-200 hover:bg-slate-700"
      : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50 hover:border-slate-300";

  return (
    <button
      type="button"
      onClick={onCopy}
      aria-label={copied ? "Copied to clipboard" : label}
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-[transform,background-color,border-color,color] duration-150 ease-out-quint active:scale-[0.96] ${cls}`}
    >
      {copied ? (
        <>
          <CheckIcon width={13} height={13} className="text-emerald-500" />
          <span className={variant === "dark" ? "text-emerald-300" : "text-emerald-700"}>Copied</span>
        </>
      ) : (
        <>
          <CopyIcon width={13} height={13} />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}
