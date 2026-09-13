import Link from "next/link";
import { Card, Chip, SectionTitle, Spinner } from "@/components/ui";
import { FindingsTable } from "@/components/findings-table";
import { api, ApiError, type Audit, type Finding, type TimelineEvent } from "@/lib/api";
import { fmtDate, statusColor, statusLabel } from "@/lib/format";

export const dynamic = "force-dynamic";

export default async function AuditDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  let audit: Audit;
  let findings: Finding[] = [];
  let timeline: TimelineEvent[] = [];
  try {
    [audit, findings, timeline] = await Promise.all([
      api.audit(id),
      api.findings(id),
      api.timeline(id),
    ]);
  } catch (e) {
    const msg = e instanceof ApiError ? e.message : String(e);
    return <div className="text-sm text-red-700">{msg}</div>;
  }

  if (audit.status === "pending" || audit.status === "ingesting") {
    return (
      <div>
        <BackToAudits />
        <h1 className="mb-4 text-2xl font-bold">{audit.name}</h1>
        <Spinner label={`Audit is ${audit.status.replace(/_/g, " ")}… refresh shortly.`} />
      </div>
    );
  }

  const counts = (audit.summary?.counts ?? {}) as Record<string, number>;

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between">
        <div>
          <BackToAudits />
          <h1 className="text-2xl font-bold">{audit.name}</h1>
          <p className="mt-1 text-sm text-slate-500">
            repo: <span className="font-mono">{audit.repo_url}</span> · branch: {audit.repo_branch} ·
            created {fmtDate(audit.created_at)}
            {audit.completed_at && <> · completed {fmtDate(audit.completed_at)}</>}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <Chip text={statusLabel(audit.status)} color={statusColor(audit.status)} />
          <div className="text-right">
            <div className="text-3xl font-bold">{audit.security_score ?? "—"}</div>
            <div className="text-xs uppercase text-slate-500">security score</div>
          </div>
        </div>
      </div>

      {audit.error && (
        <div className="rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-800">
          {audit.error}
        </div>
      )}

      <div className="grid grid-cols-5 gap-4">
        <Mini label="Confirmed" value={counts.confirmed ?? 0} tone="text-emerald-600" />
        <Mini label="Likely" value={counts.likely ?? 0} tone="text-sky-600" />
        <Mini label="Possible" value={counts.possible ?? 0} tone="text-amber-600" />
        <Mini label="False positives" value={counts.false_positive ?? 0} tone="text-slate-500" />
        <Mini label="Categories" value={Object.keys((audit.summary?.by_category ?? {}) as object).length} tone="text-slate-700" />
      </div>

      <section>
        <SectionTitle>Findings ({findings.length})</SectionTitle>
        <Card className="p-0">
          <FindingsTable auditId={id} findings={findings} />
        </Card>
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
          <ReportCard auditId={id} />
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

function BackToAudits() {
  return (
    <Link href="/audits" className="text-sm text-sky-700 hover:underline">
      ← All audits
    </Link>
  );
}

async function ReportCard({ auditId }: { auditId: string }) {
  let markdown: string | null = null;
  try {
    const res = await api.report(auditId);
    markdown = res.markdown;
  } catch {
    markdown = null;
  }
  return (
    <Card className="max-h-[420px] overflow-auto">
      {markdown ? (
        <pre className="whitespace-pre-wrap font-mono text-xs text-slate-700">{markdown.slice(0, 6000)}</pre>
      ) : (
        <div className="text-sm text-slate-400">Report pending.</div>
      )}
    </Card>
  );
}