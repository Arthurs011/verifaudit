"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { FindingsTable } from "@/components/findings-table";
import { AlertIcon, ArrowLeftIcon, DownloadIcon, ExternalIcon } from "@/components/icons";
import {
  Card,
  Chip,
  CopyButton,
  PageSkeleton,
  ScoreMeter,
  SectionTitle,
  StatCard,
} from "@/components/ui";
import {
  api,
  ApiError,
  type Audit,
  type Finding,
  type TimelineEvent,
} from "@/lib/api";
import { fmtDate, statusColor, statusDot, statusLabel } from "@/lib/format";

const TERMINAL = new Set(["completed", "failed"]);

export function AuditDetailClient({ id }: { id: string }) {
  const [audit, setAudit] = useState<Audit | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [report, setReport] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [a, f, t] = await Promise.all([
        api.audit(id),
        api.findings(id),
        api.timeline(id),
      ]);
      setAudit(a);
      setFindings(f);
      setTimeline(t);
      setErr(null);
      try {
        const r = await api.report(id);
        setReport(r.markdown);
      } catch {
        /* report pending */
      }
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : String(e));
    }
  }, [id]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!audit || TERMINAL.has(audit.status)) return;
    const t = setInterval(load, 2500);
    return () => clearInterval(t);
  }, [audit, load]);

  if (err) {
    return (
      <div
        role="alert"
        className="flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-900"
      >
        <AlertIcon width={16} height={16} className="mt-0.5 shrink-0 text-rose-600" />
        <div>{err}</div>
      </div>
    );
  }
  if (!audit) return <PageSkeleton />;

  const counts = (audit.summary?.counts ?? {}) as Record<string, number>;
  const pyFiles = typeof audit.summary?.python_files === "number" ? audit.summary.python_files : null;
  const jsFiles = typeof audit.summary?.js_ts_files === "number" ? audit.summary.js_ts_files : null;
  const unsupportedReason =
    typeof audit.summary?.unsupported_reason === "string"
      ? audit.summary.unsupported_reason
      : null;
  const categoryCount = Object.keys((audit.summary?.by_category ?? {}) as object).length;
  const base = process.env.NEXT_PUBLIC_API_BASE ?? "http://localhost:8000";

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <Link
            href="/audits"
            className="inline-flex items-center gap-1 text-xs font-medium text-teal-800 hover:text-teal-950 hover:underline underline-offset-2"
          >
            <ArrowLeftIcon width={13} height={13} />
            All audits
          </Link>
          <div className="mt-1.5 flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
              {audit.name}
            </h1>
            <Chip
              text={statusLabel(audit.status)}
              color={statusColor(audit.status)}
              dotColor={statusDot(audit.status)}
            />
            {!TERMINAL.has(audit.status) && (
              <span className="inline-flex items-center gap-1.5 text-xs text-slate-500">
                <span className="h-3 w-3 animate-spin rounded-full border-2 border-slate-200 border-t-teal-700" />
                Live updating
              </span>
            )}
          </div>
          <p className="mt-1.5 text-xs text-slate-500">
            <span className="font-mono text-slate-700">{audit.repo_url || "(local)"}</span>
            {" · branch "}
            <span className="font-mono text-slate-700">{audit.repo_branch || "default"}</span>
            {" · created "}
            <span className="tabular-nums">{fmtDate(audit.created_at)}</span>
            {audit.completed_at && (
              <>
                {" · completed "}
                <span className="tabular-nums">{fmtDate(audit.completed_at)}</span>
              </>
            )}
            {(pyFiles !== null || jsFiles !== null) && (
              <>
                {" · scanned "}
                <span className="tabular-nums font-medium text-slate-700">
                  {pyFiles ?? 0} py, {jsFiles ?? 0} js/ts
                </span>
              </>
            )}
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white px-4 py-3 text-right">
          <div className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
            Security score
          </div>
          <div className="mt-1 flex items-center justify-end gap-2">
            <ScoreMeter score={audit.security_score} />
            <span className="text-xs text-slate-400">/100</span>
          </div>
        </div>
      </header>

      {audit.error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-900"
        >
          <AlertIcon width={16} height={16} className="mt-0.5 shrink-0 text-rose-600" />
          <div className="font-mono text-xs">{audit.error}</div>
        </div>
      )}

      {unsupportedReason && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900"
        >
          <AlertIcon width={16} height={16} className="mt-0.5 shrink-0 text-amber-600" />
          <div>
            <span className="font-semibold">No supported source files analyzed.</span>{" "}
            {unsupportedReason}
          </div>
        </div>
      )}

      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-5">
        <StatCard label="Confirmed" value={counts.confirmed ?? 0} tone="text-emerald-700" />
        <StatCard label="Likely" value={counts.likely ?? 0} tone="text-sky-700" />
        <StatCard label="Possible" value={counts.possible ?? 0} tone="text-amber-700" />
        <StatCard
          label="False positives"
          value={counts.false_positive ?? 0}
          tone="text-slate-600"
        />
        <StatCard label="Categories" value={categoryCount} />
      </div>

      <section>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <SectionTitle className="mb-0">Findings ({findings.length})</SectionTitle>
          <div className="flex flex-wrap gap-2">
            <a
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-[background-color,border-color,transform] duration-150 ease-out-quint hover:border-slate-300 hover:bg-slate-50 active:scale-[0.97]"
              href={`${base}/api/audits/${id}/export`}
              target="_blank"
              rel="noreferrer"
            >
              <DownloadIcon width={13} height={13} />
              Export JSON
            </a>
            <a
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-[background-color,border-color,transform] duration-150 ease-out-quint hover:border-slate-300 hover:bg-slate-50 active:scale-[0.97]"
              href={`${base}/api/audits/${id}/report`}
              target="_blank"
              rel="noreferrer"
            >
              <ExternalIcon width={13} height={13} />
              Report JSON
            </a>
          </div>
        </div>
        <Card className="p-0">
          <FindingsTable auditId={id} findings={findings} />
        </Card>
      </section>

      <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div>
          <SectionTitle>Execution timeline</SectionTitle>
          <Card className="max-h-[440px] overflow-auto">
            {timeline.length === 0 ? (
              <div className="py-8 text-center text-sm text-slate-500">No events recorded yet.</div>
            ) : (
              <ol className="relative ml-2 space-y-4 border-l border-slate-200 pl-5">
                {timeline.map((t, i) => (
                  <li key={i} className="relative">
                    <span
                      className="absolute -left-[25px] top-1.5 h-2.5 w-2.5 rounded-full border-2 border-white bg-teal-600"
                      aria-hidden="true"
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold uppercase tracking-wide text-slate-600">
                        {t.stage.replace(/_/g, " ")}
                      </span>
                      <span className="tabular-nums text-[11px] text-slate-400">
                        {fmtDate(t.at)}
                      </span>
                    </div>
                    <div className="mt-0.5 text-sm text-slate-700">{t.message}</div>
                  </li>
                ))}
              </ol>
            )}
          </Card>
        </div>

        <div>
          <div className="mb-3 flex items-center justify-between gap-2">
            <SectionTitle className="mb-0">Markdown report</SectionTitle>
            {report && <CopyButton text={report} label="Copy markdown" />}
          </div>
          <Card className="max-h-[440px] overflow-auto bg-[#0d1117] p-4 border-slate-800">
            {report ? (
              <pre className="whitespace-pre-wrap font-mono text-xs leading-relaxed text-slate-200">
                {report.slice(0, 12000)}
              </pre>
            ) : (
              <div className="py-8 text-center text-sm text-slate-400">Report pending…</div>
            )}
          </Card>
        </div>
      </section>
    </div>
  );
}
