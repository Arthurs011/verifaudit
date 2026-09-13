import Link from "next/link";
import { Card, Chip, Empty, SectionTitle, Spinner } from "@/components/ui";
import { SourceSinkView } from "@/components/source-sink-graph";
import { api, ApiError, type FindingDetail } from "@/lib/api";
import { severityColor, statusColor, statusLabel } from "@/lib/format";

export const dynamic = "force-dynamic";

export default async function FindingDetailPage({
  params,
}: {
  params: Promise<{ id: string; fid: string }>;
}) {
  const { id, fid } = await params;
  let f: FindingDetail;
  try {
    f = await api.finding(id, fid);
  } catch (e) {
    const msg = e instanceof ApiError ? e.message : String(e);
    return <div className="text-sm text-red-700">{msg}</div>;
  }

  return (
    <div className="space-y-6">
      <div>
        <Link href={`/audits/${id}`} className="text-sm text-sky-700 hover:underline">
          ← Back to audit
        </Link>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <h1 className="text-2xl font-bold">{f.title}</h1>
          <Chip text={f.cwe} color="bg-slate-800 text-white" />
          <Chip text={f.severity} color={severityColor(f.severity)} />
          <Chip text={statusLabel(f.verification_status)} color={statusColor(f.verification_status)} />
          <Chip text={`confidence: ${f.confidence}`} color="bg-slate-200 text-slate-700" />
        </div>
        <p className="mt-2 text-sm text-slate-600">{f.description}</p>
        <p className="mt-1 font-mono text-xs text-slate-500">
          {f.affected_file}
          {f.affected_function && <>::{f.affected_function}</>}
        </p>
      </div>

      <SourceSinkView paths={f.source_sink_paths} />

      <div className="grid grid-cols-2 gap-6">
        {f.source_snippet != null && (
          <Card>
            <SectionTitle>Source</SectionTitle>
            <pre className="overflow-auto whitespace-pre-wrap rounded-md bg-slate-900 p-3 font-mono text-xs text-emerald-300">
              {f.source_snippet}
            </pre>
          </Card>
        )}
        {f.sink_snippet != null && (
          <Card>
            <SectionTitle>Sink</SectionTitle>
            <pre className="overflow-auto whitespace-pre-wrap rounded-md bg-slate-900 p-3 font-mono text-xs text-red-300">
              {f.sink_snippet}
            </pre>
          </Card>
        )}
      </div>

      <section>
        <SectionTitle>Evidence verification</SectionTitle>
        {f.verifications.length === 0 ? (
          <Empty text="No evidence verification recorded." />
        ) : (
          f.verifications.map((v) => (
            <Card key={v.id} className="mb-4">
              <div className="mb-3 flex items-center gap-2">
                <Chip text={statusLabel(v.classification)} color={statusColor(v.classification)} />
                <span className="text-xs text-slate-500">rationale</span>
              </div>
              <p className="text-sm text-slate-700">{v.rationale}</p>
              {Object.keys(v.checks).length > 0 && (
                <table className="mt-3 w-full text-left text-sm">
                  <thead className="border-b border-slate-200 text-xs text-slate-500">
                    <tr>
                      <th className="py-1.5 pr-4">Check</th>
                      <th className="py-1.5 pr-4">Result</th>
                      <th className="py-1.5">Note</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {Object.entries(v.checks).map(([name, c]) => (
                      <tr key={name}>
                        <td className="py-1.5 pr-4 font-mono text-xs">{name}</td>
                        <td className="py-1.5 pr-4">
                          <span className={`text-xs font-medium ${c.pass ? "text-emerald-600" : "text-red-600"}`}>
                            {c.pass ? "pass" : "fail"}
                          </span>
                        </td>
                        <td className="py-1.5 text-xs text-slate-600">{c.note}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Card>
          ))
        )}
      </section>

      <section>
        <SectionTitle>Patch ({f.patches.length})</SectionTitle>
        {f.patches.length === 0 ? (
          <Empty text="No patch generated." />
        ) : (
          f.patches.map((p) => (
            <Card key={p.id} className="mb-4">
              <div className="mb-2 flex items-center gap-2">
                <span className={`text-xs font-medium ${p.verified ? "text-emerald-600" : "text-amber-600"}`}>
                  {p.verified ? "verified" : "generated"}
                </span>
                {p.description && <span className="text-xs text-slate-500">{p.description}</span>}
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <div className="mb-1 text-xs uppercase text-slate-500">before</div>
                  <pre className="overflow-auto whitespace-pre-wrap rounded-md bg-slate-900 p-3 font-mono text-xs text-slate-200">
                    {p.before}
                  </pre>
                </div>
                <div>
                  <div className="mb-1 text-xs uppercase text-emerald-500">after</div>
                  <pre className="overflow-auto whitespace-pre-wrap rounded-md bg-slate-900 p-3 font-mono text-xs text-emerald-200">
                    {p.after}
                  </pre>
                </div>
              </div>
              {p.diff && (
                <>
                  <div className="mb-1 mt-3 text-xs uppercase text-slate-500">diff</div>
                  <pre className="overflow-auto whitespace-pre-wrap rounded-md bg-black p-3 font-mono text-xs text-green-400">
                    {p.diff}
                  </pre>
                </>
              )}
            </Card>
          ))
        )}
      </section>

      <section>
        <SectionTitle>Security regression test ({f.test_cases.length})</SectionTitle>
        {f.test_cases.length === 0 ? (
          <Empty text="No regression test." />
        ) : (
          f.test_cases.map((t) => (
            <Card key={t.id} className="mb-4">
              <div className="mb-2 flex flex-wrap items-center gap-2 text-xs">
                <span className="font-mono">{t.file_name}</span>
                <Chip
                  text={t.result_on_original == null ? "not attempted" : `original: ${t.result_on_original}`}
                  color={t.result_on_original === "passed" ? "bg-emerald-600 text-white" : "bg-slate-400 text-white"}
                />
                {t.result_on_patched && (
                  <Chip
                    text={`patched: ${t.result_on_patched}`}
                    color={t.result_on_patched === "failed" ? "bg-emerald-600 text-white" : "bg-red-600 text-white"}
                  />
                )}
              </div>
              <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded-md bg-slate-900 p-3 font-mono text-xs text-slate-200">
                {t.content}
              </pre>
            </Card>
          ))
        )}
      </section>
    </div>
  );
}