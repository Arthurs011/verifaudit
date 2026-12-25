import Link from "next/link";
import { AlertIcon, ArrowRightIcon, PlusIcon } from "@/components/icons";
import { Card, Chip, Empty, ScoreMeter, SectionTitle, StatCard } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { fmtDate, pct, statusColor, statusDot, statusLabel } from "@/lib/format";

export const dynamic = "force-dynamic";

function summaryCounts(audit: { summary?: Record<string, unknown> }) {
  const counts = (audit.summary?.counts ?? {}) as Record<string, number>;
  return {
    verified: counts.verified ?? 0,
    confirmed: counts.confirmed ?? 0,
    likely: counts.likely ?? 0,
    possible: counts.possible ?? 0,
    false_positive: counts.false_positive ?? 0,
  };
}

export default async function DashboardPage() {
  let audits: Awaited<ReturnType<typeof api.audits>> = [];
  let evalPayload: Awaited<ReturnType<typeof api.latestEvaluation>> | null = null;
  let err: string | null = null;

  try {
    [audits, evalPayload] = await Promise.all([
      api.audits(),
      api.latestEvaluation().catch(() => null),
    ]);
  } catch (e) {
    err =
      e instanceof ApiError
        ? `${e.message} — confirm the FastAPI backend is running on port 8000.`
        : String(e);
    audits = [];
    evalPayload = null;
  }

  const completed = audits.filter((a) => a.status === "completed");
  const scored = completed.filter((a) => a.security_score !== null);
  const totalConfirmed = completed.reduce((acc, a) => acc + summaryCounts(a).confirmed, 0);
  const avgScore = scored.length
    ? Math.round(scored.reduce((a, x) => a + (x.security_score ?? 0), 0) / scored.length)
    : null;

  return (
    <div className="space-y-8">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Dashboard</h1>
          <p className="mt-1 text-sm text-slate-500">
            Track security audits, verified exploits, and sandbox-tested patches.
          </p>
        </div>
        <Link
          href="/audits/new"
          className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-sm font-medium text-white transition-[transform,background-color] duration-150 ease-out-quint hover:bg-slate-800 active:scale-[0.97]"
        >
          <PlusIcon width={15} height={15} />
          New audit
        </Link>
      </header>

      {err && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900"
        >
          <AlertIcon width={16} height={16} className="mt-0.5 shrink-0 text-amber-600" />
          <div>{err}</div>
        </div>
      )}

      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        <StatCard label="Total audits" value={audits.length} />
        <StatCard label="Completed" value={completed.length} tone="text-emerald-700" />
        <StatCard
          label="Confirmed vulnerabilities"
          value={totalConfirmed}
          hint="Reproduced in sandbox"
        />
        <StatCard
          label="Average security score"
          value={avgScore === null ? "—" : `${avgScore}/100`}
        />
      </div>

      <section>
        <div className="mb-3 flex items-center justify-between gap-3">
          <SectionTitle className="mb-0">Latest audits</SectionTitle>
          {audits.length > 0 && (
            <Link
              href="/audits"
              className="inline-flex items-center gap-1 text-xs font-medium text-teal-800 hover:text-teal-950 hover:underline underline-offset-2"
            >
              View all
              <ArrowRightIcon width={13} height={13} />
            </Link>
          )}
        </div>
        <Card className="p-0">
          {audits.length === 0 ? (
            <Empty
              text={err ? "Backend unreachable." : "No audits yet."}
              hint={
                err
                  ? "Start the FastAPI server on port 8000, then refresh this page."
                  : "Upload a Python ZIP archive or paste a Git URL to run your first verified audit."
              }
              action={
                !err ? (
                  <Link
                    href="/audits/new"
                    className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
                  >
                    <PlusIcon width={13} height={13} />
                    Start first audit
                  </Link>
                ) : undefined
              }
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <tr>
                    <th className="px-5 py-2.5">Audit</th>
                    <th className="px-5 py-2.5">Repository</th>
                    <th className="px-5 py-2.5">Score</th>
                    <th className="px-5 py-2.5">Confirmed</th>
                    <th className="px-5 py-2.5">Status</th>
                    <th className="px-5 py-2.5">Created</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {audits.slice(0, 8).map((a) => {
                    const c = summaryCounts(a);
                    return (
                      <tr key={a.id} className="transition-colors duration-100 hover:bg-slate-50/90">
                        <td className="px-5 py-3">
                          <Link
                            href={`/audits/${a.id}`}
                            className="font-semibold text-teal-800 hover:text-teal-950 hover:underline underline-offset-2"
                          >
                            {a.name}
                          </Link>
                        </td>
                        <td className="max-w-[240px] truncate px-5 py-3 font-mono text-xs text-slate-600">
                          {a.repo_url || "(local)"}
                        </td>
                        <td className="px-5 py-3">
                          <ScoreMeter score={a.security_score} />
                        </td>
                        <td className="px-5 py-3 tabular-nums font-medium text-slate-800">
                          {c.confirmed}
                        </td>
                        <td className="px-5 py-3">
                          <Chip
                            text={statusLabel(a.status)}
                            color={statusColor(a.status)}
                            dotColor={statusDot(a.status)}
                          />
                        </td>
                        <td className="px-5 py-3 tabular-nums text-xs text-slate-500">
                          {fmtDate(a.created_at)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </section>

      <section>
        <div className="mb-3 flex items-center justify-between gap-3">
          <SectionTitle className="mb-0">Benchmark baselines</SectionTitle>
          {evalPayload && evalPayload.summaries.length > 0 && (
            <Link
              href="/evaluation"
              className="inline-flex items-center gap-1 text-xs font-medium text-teal-800 hover:text-teal-950 hover:underline underline-offset-2"
            >
              Open evaluation
              <ArrowRightIcon width={13} height={13} />
            </Link>
          )}
        </div>
        {evalPayload && evalPayload.summaries.length > 0 ? (
          <BaselinesCard summary={evalPayload.summaries[0]} />
        ) : (
          <Card className="p-0">
            <Empty
              text="No evaluation report yet."
              hint="Run `python evaluate.py --bench vulnapp --mode all` inside the backend folder to generate baseline comparisons."
            />
          </Card>
        )}
      </section>
    </div>
  );
}

function BaselinesCard({
  summary,
}: {
  summary: { benchmark: string; modes: Record<string, { precision: number; recall: number; f1: number; fpr: number }> };
}) {
  const rows = Object.entries(summary.modes);
  const staticMode = summary.modes.static;
  const proposedMode = summary.modes.proposed;
  const precDelta =
    staticMode && proposedMode ? (proposedMode.precision - staticMode.precision) * 100 : null;
  const fprDelta =
    staticMode && proposedMode ? (proposedMode.fpr - staticMode.fpr) * 100 : null;

  return (
    <Card className="p-0">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3">
        <div className="text-xs text-slate-600">
          Benchmark <span className="font-semibold text-slate-900">{summary.benchmark}</span>
        </div>
        {precDelta !== null && fprDelta !== null && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 font-medium tabular-nums text-emerald-800">
              {precDelta >= 0 ? "+" : ""}
              {precDelta.toFixed(1)} pts precision
            </span>
            <span className="rounded-full border border-teal-200 bg-teal-50 px-2.5 py-0.5 font-medium tabular-nums text-teal-800">
              {fprDelta.toFixed(1)} pts FPR
            </span>
          </div>
        )}
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[520px] text-left text-sm">
          <thead className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
            <tr>
              <th className="px-5 py-2.5">Mode</th>
              <th className="px-5 py-2.5">Precision</th>
              <th className="px-5 py-2.5">Recall</th>
              <th className="px-5 py-2.5">F1</th>
              <th className="px-5 py-2.5">FPR</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {rows.map(([mode, m]) => {
              const isProposed = mode === "proposed";
              return (
                <tr
                  key={mode}
                  className={isProposed ? "bg-emerald-50/50" : "hover:bg-slate-50/90"}
                >
                  <td className="px-5 py-3 font-medium text-slate-900">
                    {mode}
                  </td>
                  <td className={`px-5 py-3 tabular-nums ${isProposed ? "font-semibold text-emerald-800" : "text-slate-700"}`}>
                    {pct(m.precision)}
                  </td>
                  <td className="px-5 py-3 tabular-nums text-slate-700">{pct(m.recall)}</td>
                  <td className={`px-5 py-3 tabular-nums ${isProposed ? "font-semibold text-emerald-800" : "text-slate-700"}`}>
                    {pct(m.f1)}
                  </td>
                  <td className={`px-5 py-3 tabular-nums ${isProposed ? "font-semibold text-emerald-800" : "text-slate-700"}`}>
                    {pct(m.fpr)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
