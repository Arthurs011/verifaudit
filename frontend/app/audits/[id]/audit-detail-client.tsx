"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Card, Chip, SectionTitle, Spinner } from "@/components/ui";
import { FindingsTable } from "@/components/findings-table";
import { api, ApiError, type Audit, type Finding, type TimelineEvent } from "@/lib/api";
import { fmtDate, statusColor, statusLabel } from "@/lib/format";

const TERMINAL = new Set(["completed", "failed"]);

export function AuditDetailClient({ id }: { id: string }) {
  const [audit, setAudit] = useState<Audit | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [report, setReport] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function load() {
    try {
      const [a, f, t] = await Promise.all([api.audit(id), api.findings(id), api.timeline(id)]);
      setAudit(a); setFindings(f); setTimeline(t); setErr(null);
      try { const r = await api.report(id); setReport(r.markdown); } catch { /* pending */ }
    } catch (e) { setErr(e instanceof ApiError ? e.message : String(e)); }
  }

  useEffect(() => { load(); }, [id]);
  useEffect(() => {
    if (!audit || TERMINAL.has(audit.status)) return;
    const t = setInterval(load, 2500);
    return () => clearInterval(t);
  }, [audit?.status, id]);

  if (err) return <div className="text-sm text-red-700">{err}</div>;
  if (!audit) return <Spinner label="Loading audit..." />;

  const counts = (audit.summary?.counts ?? {}) as Record<string, number>;
  const base = process.env.NEXT_PUBLIC_API_BASE ?? "http://localhost:8000";

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <Link href="/audits" className="text-sm text-sky-700 hover:underline">← All audits</Link>
          <h1 className="text-2xl font-bold">{audit.name}</h1>
          <p className="mt-1 text-sm text-slate-500">
            repo: <span className="font-mono">{audit.repo_url}</span> · branch: {audit.repo_branch} · created {fmtDate(audit.created_at)}
            {audit.completed_at && <> · completed {fmtDate(audit.completed_at)}</>}
          </p>
        </div>
        <div className="flex items-center gap-3">
          {!TERMINAL.has(audit.status) && <span className="text-xs text-slate-500">auto-refreshing</span>}
          <Chip text={statusLabel(audit.status)} color={statusColor(audit.status)} />
          <div className="text-right">
            <div className="text-3xl font-bold">{audit.security_score ?? "—"}</div>
            <div className="text-xs uppercase text-slate-500">security score</div>
          </div>
        </div>
      </div>

      {audit.error && <div className="rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-800">{audit.error}</div>}

      <div className="grid grid-cols-5 gap-4">
        <Mini label="Confirmed" value={counts.confirmed ?? 0} tone="text-emerald-600" />
        <Mini label="Likely" value={counts.likely ?? 0} tone="text-sky-600" />
        <Mini label="Possible" value={counts.possible ?? 0} tone="text-amber-600" />
        <Mini label="False positives" value={counts.false_positive ?? 0} tone="text-slate-500" />
        <Mini label="Categories" value={Object.keys((audit.summary?.by_category ?? {}) as object).length} tone="text-slate-700" />
      </div>

      <section>
        <div className="mb-3 flex items-center justify-between">
          <SectionTitle>Findings ({findings.length})</SectionTitle>
          <div className="flex gap-2 text-xs">
            <a className="rounded border border-slate-300 px-2 py-1 hover:bg-slate-50" href={`${base}/api/audits/${id}/export`} target="_blank">Export JSON</a>
            <a className="rounded border border-slate-300 px-2 py-1 hover:bg-slate-50" href={`${base}/api/audits/${id}/report`} target="_blank">Report JSON</a>
          </div>
        </div>
        <Card className="p-0"><FindingsTable auditId={id} findings={findings} /></Card>
      </section>

      <section className="flex gap-6">
        <div className="flex-1">
          <SectionTitle>Timeline</SectionTitle>
          <Card className="p-0">
            <ol className="divide-y divide-slate-100">
              {timeline.map((t, i) => (
                <li key={i} className="px-5 py-3">
                  <div className="text-xs font-medium uppercase text-slate-500">{t.stage}</div>
                  <div className="mt-0.5 text-sm text-slate-700">{t.message}</div>
                </li>
              ))}
              {timeline.length === 0 && <li className="px-5 py-6 text-sm text-slate-400">No events yet.</li>}
            </ol>
          </Card>
        </div>
        <div className="flex-1">
          <SectionTitle>Report</SectionTitle>
          <Card className="max-h-[420px] overflow-auto">
            {report ? <pre className="whitespace-pre-wrap font-mono text-xs text-slate-700">{report.slice(0, 12000)}</pre> : <div className="text-sm text-slate-400">Report pending.</div>}
          </Card>
        </div>
      </section>
    </div>
  );
}

function Mini({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <Card>
      <div className={`text-2xl font-bold ${tone}`}>{value}</div>
      <div className="mt-1 text-xs uppercase tracking-wide text-slate-500">{label}</div>
    </Card>
  );
}
