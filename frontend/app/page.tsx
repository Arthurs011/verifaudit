import Link from "next/link";
import { Card, Chip, SectionTitle } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { fmtDate, pct, statusColor, statusLabel } from "@/lib/format";

export const dynamic = "force-dynamic";

function summaryCounts(audit: { summary?: Record<string, unknown> }): {
  verified: number;
  confirmed: number;
  likely: number;
  possible: number;
  false_positive: number;
} {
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
      api.latestEvaluation(),
    ]);
  } catch (e) {
    err = e instanceof ApiError ? `${e.message} — is the backend running on :8000?` : String(e);
    audits = [];
    evalPayload = null;
  }

  const completed = audits.filter((a) => a.status === "completed");
  const totalFindings = completed.reduce(
    (acc, a) => acc + (summaryCounts(a).confirmed + summaryCounts(a).likely + summaryCounts(a).false_positive),
    0,
  );
  const avgScore = completed.length
    ? Math.round(completed.reduce((a, x) => a + (x.security_score ?? 0), 0) / completed.length)
    : null;

  return (
    <div className="space-y-8">
      <header>
        <h1 className="text-2xl font-bold">Dashboard</h1>
        <p className="mt-1 text-sm text-slate-500">
          Security audits with deterministic verification of every finding.
        </p>
      </header>

      {err && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-800">
          {err}
        </div>
      )}

      <div className="grid grid-cols-4 gap-4">
        <Stat label="Audits" value={String(audits.length)} />
        <Stat label="Completed" value={String(completed.length)} />
        <Stat label="Findings (all audits)" value={String(totalFindings)} />
        <Stat label="Avg score (completed)" value={avgScore === null ? "—" : String(avgScore)} />
      </div>

      <section>
        <SectionTitle>Latest audits</SectionTitle>
        <Card className="p-0">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 text-xs text-slate-500">
              <tr>
                <th className="px-5 py-3">Name</th>
                <th className="px-5 py-3">Repo</th>
                <th className="px-5 py-3">Score</th>
                <th className="px-5 py-3">Confirmed</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3">Created</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {audits.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-slate-400">
                    {err ? "Nothing to show while the backend is unreachable." : "No audits yet."}
                  </td>
                </tr>
              )}
              {audits.slice(0, 8).map((a) => {
                const c = summaryCounts(a);
                return (
                  <tr key={a.id} className="hover:bg-slate-50">
                    <td className="px-5 py-3">
                      <Link href={`/audits/${a.id}`} className="font-medium text-sky-700 hover:underline">
                        {a.name}
                      </Link>
                    </td>
                    <td className="max-w-[220px] truncate px-5 py-3 text-slate-600">{a.repo_url}</td>
                    <td className="px-5 py-3">{a.security_score ?? "—"}</td>
                    <td className="px-5 py-3">{c.confirmed}</td>
                    <td className="px-5 py-3">
                      <Chip text={statusLabel(a.status)} color={statusColor(a.status)} />
                    </td>
                    <td className="px-5 py-3 text-slate-500">{fmtDate(a.created_at)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Card>
      </section>

      <section>
        <SectionTitle>Latest evaluation (benchmark baselines)</SectionTitle>
        {evalPayload && evalPayload.summaries.length > 0 ? (
          <BaselinesCard summary={evalPayload.summaries[0]} />
        ) : (
          <Card>No evaluation report available. Run `python evaluate.py --mode all` in backend.</Card>
        )}
      </section>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <Card>
      <div className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</div>
      <div className="mt-2 text-3xl font-bold">{value}</div>
    </Card>
  );
}

function BaselinesCard({ summary }: { summary: { benchmark: string; modes: Record<string, any> } }) {
  const rows = Object.entries(summary.modes);
  return (
    <Card>
      <div className="mb-3 text-xs text-slate-500">
        Benchmark <span className="font-semibold text-slate-700">{summary.benchmark}</span>
      </div>
      <table className="w-full text-left text-sm">
        <thead className="border-b border-slate-200 text-xs text-slate-500">
          <tr>
            <th className="py-2 pr-4">Mode</th>
            <th className="py-2 pr-4">Precision</th>
            <th className="py-2 pr-4">Recall</th>
            <th className="py-2 pr-4">F1</th>
            <th className="py-2 pr-4">FPR</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(([mode, m]) => (
            <tr key={mode} className="border-b border-slate-100">
              <td className="py-2 pr-4 font-medium">{mode}</td>
              <td className="py-2 pr-4">{pct(m.precision)}</td>
              <td className="py-2 pr-4">{pct(m.recall)}</td>
              <td className="py-2 pr-4">{pct(m.f1)}</td>
              <td className="py-2 pr-4">{pct(m.fpr)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <Link href="/evaluation" className="mt-3 inline-block text-sm text-sky-700 hover:underline">
        Open evaluation page →
      </Link>
    </Card>
  );
}