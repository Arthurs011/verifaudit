import Link from "next/link";
import { AlertIcon, PlusIcon } from "@/components/icons";
import { Card, Chip, Empty, ScoreMeter } from "@/components/ui";
import { api, ApiError, type Audit } from "@/lib/api";
import { fmtDate, statusColor, statusDot, statusLabel } from "@/lib/format";

export const dynamic = "force-dynamic";

function counts(a: Audit) {
  const c = (a.summary?.counts ?? {}) as Record<string, number>;
  return {
    confirmed: c.confirmed ?? 0,
    likely: c.likely ?? 0,
    possible: c.possible ?? 0,
    false_positive: c.false_positive ?? 0,
  };
}

export default async function AuditsPage() {
  let audits: Audit[] = [];
  let err: string | null = null;
  try {
    audits = await api.audits();
  } catch (e) {
    err =
      e instanceof ApiError
        ? `${e.message} — confirm the backend is running on port 8000.`
        : String(e);
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Audits</h1>
          <p className="mt-1 text-sm text-slate-500">
            History of repository scans and verification outcomes.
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

      {err ? (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-900"
        >
          <AlertIcon width={16} height={16} className="mt-0.5 shrink-0 text-rose-600" />
          <div>{err}</div>
        </div>
      ) : (
        <Card className="p-0">
          {audits.length === 0 ? (
            <Empty
              text="No audits yet."
              hint="Upload a ZIP archive or paste a Git URL to start your first security audit."
              action={
                <Link
                  href="/audits/new"
                  className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800"
                >
                  <PlusIcon width={13} height={13} />
                  Create audit
                </Link>
              }
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[820px] text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <tr>
                    <th className="px-5 py-2.5">Name / repository</th>
                    <th className="px-5 py-2.5">Score</th>
                    <th className="px-5 py-2.5">Confirmed</th>
                    <th className="px-5 py-2.5">Likely</th>
                    <th className="px-5 py-2.5">Possible</th>
                    <th className="px-5 py-2.5">False pos.</th>
                    <th className="px-5 py-2.5">Status</th>
                    <th className="px-5 py-2.5">Created</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {audits.map((a) => {
                    const c = counts(a);
                    return (
                      <tr
                        key={a.id}
                        className="transition-colors duration-100 hover:bg-slate-50/90"
                      >
                        <td className="px-5 py-3">
                          <Link
                            href={`/audits/${a.id}`}
                            className="font-semibold text-teal-800 hover:text-teal-950 hover:underline underline-offset-2"
                          >
                            {a.name}
                          </Link>
                          <div className="max-w-[260px] truncate font-mono text-xs text-slate-500">
                            {a.repo_url || "(local)"}
                          </div>
                          {a.error && (
                            <div className="mt-0.5 max-w-[280px] truncate text-xs text-rose-700">
                              {a.error}
                            </div>
                          )}
                        </td>
                        <td className="px-5 py-3">
                          <ScoreMeter score={a.security_score} />
                        </td>
                        <td className="px-5 py-3 tabular-nums font-medium text-emerald-800">
                          {c.confirmed}
                        </td>
                        <td className="px-5 py-3 tabular-nums text-slate-700">{c.likely}</td>
                        <td className="px-5 py-3 tabular-nums text-slate-700">{c.possible}</td>
                        <td className="px-5 py-3 tabular-nums text-slate-500">
                          {c.false_positive}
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
      )}

      <p className="text-xs text-slate-500">
        Local server paths are disabled by default on the REST API. Use ZIP upload, a Git URL, or set{" "}
        <code className="rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-[11px] text-slate-700">
          ALLOW_LOCAL_REPO_PATHS=true
        </code>{" "}
        only in a trusted local environment.
      </p>
    </div>
  );
}
