import Link from "next/link";
import { Card, SectionTitle } from "@/components/ui";
import { api, ApiError, type Audit } from "@/lib/api";
import { fmtDate, statusColor, statusLabel } from "@/lib/format";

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
    err = e instanceof ApiError ? e.message : String(e);
  }
  if (err) {
    return <div className="text-sm text-red-700">{err}</div>;
  }
  return (
    <div className="space-y-6">
      <header className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">Audits</h1>
        <Link href="/audits/new" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white">New audit</Link>
      </header>
      <Card className="p-0">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 text-xs text-slate-500">
            <tr>
              <th className="px-5 py-3">Name / repo</th>
              <th className="px-5 py-3">Score</th>
              <th className="px-5 py-3">Confirmed</th>
              <th className="px-5 py-3">Likely</th>
              <th className="px-5 py-3">Possible</th>
              <th className="px-5 py-3">False positives</th>
              <th className="px-5 py-3">Status</th>
              <th className="px-5 py-3">Created</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {audits.length === 0 && (
              <tr>
                <td colSpan={8} className="px-5 py-10 text-center text-slate-400">
                  No audits yet. <Link href="/audits/new" className="text-sky-700 underline">Create one</Link> (upload ZIP or GitHub URL).
                </td>
              </tr>
            )}
            {audits.map((a) => {
              const c = counts(a);
              return (
                <tr key={a.id} className="hover:bg-slate-50">
                  <td className="px-5 py-3">
                    <Link href={`/audits/${a.id}`} className="font-medium text-sky-700 hover:underline">
                      {a.name}
                    </Link>
                    {a.error && <div className="text-xs text-red-600">{a.error}</div>}
                    <div className="max-w-[260px] truncate text-xs text-slate-500">{a.repo_url}</div>
                  </td>
                  <td className="px-5 py-3">{a.security_score ?? "—"}</td>
                  <td className="px-5 py-3">{c.confirmed}</td>
                  <td className="px-5 py-3">{c.likely}</td>
                  <td className="px-5 py-3">{c.possible}</td>
                  <td className="px-5 py-3">{c.false_positive}</td>
                  <td className="px-5 py-3">
                    <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${statusColor(a.status)}`}>
                      {statusLabel(a.status)}
                    </span>
                  </td>
                  <td className="px-5 py-3 text-slate-500">{fmtDate(a.created_at)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </Card>
      <p className="text-xs text-slate-400">
        Tip: local repo paths are disabled by default in the API for safety; use upload/GitHub URL or set <code className="rounded bg-slate-100 px-1 py-0.5">ALLOW_LOCAL_REPO_PATHS=true</code> for trusted local evaluation.
      </p>
    </div>
  );
}