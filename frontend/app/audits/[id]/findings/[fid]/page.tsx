import Link from "next/link";
import { AlertIcon, ArrowLeftIcon, CheckIcon, XIcon } from "@/components/icons";
import { SourceSinkView } from "@/components/source-sink-graph";
import { Card, Chip, CopyButton, Empty, SectionTitle } from "@/components/ui";
import { api, ApiError, type FindingDetail } from "@/lib/api";
import {
  severityColor,
  severityDot,
  statusColor,
  statusDot,
  statusLabel,
} from "@/lib/format";

export const dynamic = "force-dynamic";

function DiffView({ diff }: { diff: string }) {
  const lines = diff.split("\n");
  return (
    <pre className="overflow-auto rounded-lg bg-[#0d1117] py-3 font-mono text-xs leading-relaxed">
      {lines.map((line, i) => {
        let cls = "text-slate-300";
        if (line.startsWith("+") && !line.startsWith("+++")) {
          cls = "bg-emerald-500/15 text-emerald-300";
        } else if (line.startsWith("-") && !line.startsWith("---")) {
          cls = "bg-rose-500/15 text-rose-300";
        } else if (line.startsWith("@@")) {
          cls = "bg-sky-500/10 text-sky-300";
        } else if (line.startsWith("---") || line.startsWith("+++")) {
          cls = "text-slate-400 font-semibold";
        }
        return (
          <div key={i} className={`px-4 ${cls}`}>
            {line || " "}
          </div>
        );
      })}
    </pre>
  );
}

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
    return (
      <div
        role="alert"
        className="flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-900"
      >
        <AlertIcon width={16} height={16} className="mt-0.5 shrink-0 text-rose-600" />
        <div>{msg}</div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <header>
        <Link
          href={`/audits/${id}`}
          className="inline-flex items-center gap-1 text-xs font-medium text-teal-800 hover:text-teal-950 hover:underline underline-offset-2"
        >
          <ArrowLeftIcon width={13} height={13} />
          Back to audit
        </Link>

        <div className="mt-2 flex flex-wrap items-center gap-2">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            {f.title}
          </h1>
        </div>

        <div className="mt-2.5 flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center rounded-md bg-slate-900 px-2 py-0.5 font-mono text-xs font-semibold text-white">
            {f.cwe}
          </span>
          <Chip
            text={f.severity}
            color={severityColor(f.severity)}
            dotColor={severityDot(f.severity)}
          />
          <Chip
            text={statusLabel(f.verification_status)}
            color={statusColor(f.verification_status)}
            dotColor={statusDot(f.verification_status)}
          />
          <span className="rounded-full border border-slate-200 bg-white px-2.5 py-0.5 text-xs font-medium capitalize text-slate-600">
            Confidence: {f.confidence}
          </span>
        </div>

        <p className="mt-3 max-w-3xl text-sm leading-relaxed text-slate-600">
          {f.description}
        </p>
        <p className="mt-1.5 font-mono text-xs text-slate-500">
          {f.affected_file}
          {f.affected_function && <>::{f.affected_function}</>}
        </p>
      </header>

      <SourceSinkView paths={f.source_sink_paths} />

      {(f.source_snippet != null || f.sink_snippet != null) && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          {f.source_snippet != null && (
            <Card className="space-y-3">
              <div className="flex items-center justify-between">
                <SectionTitle className="mb-0">Source snippet</SectionTitle>
                <CopyButton text={f.source_snippet} label="Copy" />
              </div>
              <pre className="overflow-auto whitespace-pre-wrap rounded-lg bg-[#0d1117] p-3.5 font-mono text-xs leading-relaxed text-emerald-300">
                {f.source_snippet}
              </pre>
            </Card>
          )}
          {f.sink_snippet != null && (
            <Card className="space-y-3">
              <div className="flex items-center justify-between">
                <SectionTitle className="mb-0">Sink snippet</SectionTitle>
                <CopyButton text={f.sink_snippet} label="Copy" />
              </div>
              <pre className="overflow-auto whitespace-pre-wrap rounded-lg bg-[#0d1117] p-3.5 font-mono text-xs leading-relaxed text-rose-300">
                {f.sink_snippet}
              </pre>
            </Card>
          )}
        </div>
      )}

      <section>
        <SectionTitle>Evidence verification</SectionTitle>
        {f.verifications.length === 0 ? (
          <Card className="p-0">
            <Empty text="No evidence verification recorded." />
          </Card>
        ) : (
          <div className="space-y-4">
            {f.verifications.map((v) => (
              <Card key={v.id}>
                <div className="mb-2.5 flex flex-wrap items-center gap-2">
                  <Chip
                    text={statusLabel(v.classification)}
                    color={statusColor(v.classification)}
                    dotColor={statusDot(v.classification)}
                  />
                  <span className="text-xs font-medium text-slate-500">
                    Deterministic rationale
                  </span>
                </div>
                <p className="text-sm text-slate-700">{v.rationale}</p>
                {Object.keys(v.checks).length > 0 && (
                  <div className="mt-4 overflow-x-auto rounded-lg border border-slate-200">
                    <table className="w-full min-w-[520px] text-left text-sm">
                      <thead className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                        <tr>
                          <th className="px-4 py-2">Check</th>
                          <th className="px-4 py-2">Result</th>
                          <th className="px-4 py-2">Note</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {Object.entries(v.checks).map(([name, c]) => (
                          <tr key={name}>
                            <td className="px-4 py-2.5 font-mono text-xs text-slate-800">
                              {name}
                            </td>
                            <td className="px-4 py-2.5">
                              {c.pass ? (
                                <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700">
                                  <CheckIcon width={13} height={13} />
                                  Pass
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1 text-xs font-semibold text-rose-700">
                                  <XIcon width={13} height={13} />
                                  Fail
                                </span>
                              )}
                            </td>
                            <td className="px-4 py-2.5 text-xs text-slate-600">{c.note}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>
            ))}
          </div>
        )}
      </section>

      <section>
        <SectionTitle>Patch ({f.patches.length})</SectionTitle>
        {f.patches.length === 0 ? (
          <Card className="p-0">
            <Empty
              text="No patch generated."
              hint="Deterministic patch templates apply to supported vulnerability shapes; configure LLM_API_KEY for fallback patching."
            />
          </Card>
        ) : (
          <div className="space-y-4">
            {f.patches.map((p) => (
              <Card key={p.id} className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    {p.verified ? (
                      <Chip
                        text="Verified in sandbox"
                        color="bg-emerald-50 text-emerald-800 border-emerald-200"
                        dotColor="bg-emerald-600"
                      />
                    ) : (
                      <Chip
                        text="Generated"
                        color="bg-amber-50 text-amber-900 border-amber-200"
                        dotColor="bg-amber-500"
                      />
                    )}
                    {p.description && (
                      <span className="text-xs text-slate-600">{p.description}</span>
                    )}
                  </div>
                  {p.diff && <CopyButton text={p.diff} label="Copy diff" />}
                </div>

                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  <div>
                    <div className="mb-1.5 flex items-center justify-between">
                      <span className="text-xs font-medium text-slate-500">Before</span>
                    </div>
                    <pre className="overflow-auto whitespace-pre-wrap rounded-lg bg-[#0d1117] p-3.5 font-mono text-xs leading-relaxed text-slate-200">
                      {p.before}
                    </pre>
                  </div>
                  <div>
                    <div className="mb-1.5 flex items-center justify-between">
                      <span className="text-xs font-medium text-emerald-700">After</span>
                    </div>
                    <pre className="overflow-auto whitespace-pre-wrap rounded-lg bg-[#0d1117] p-3.5 font-mono text-xs leading-relaxed text-emerald-200">
                      {p.after}
                    </pre>
                  </div>
                </div>

                {p.diff && (
                  <div>
                    <div className="mb-1.5 text-xs font-medium text-slate-500">
                      Unified diff
                    </div>
                    <DiffView diff={p.diff} />
                  </div>
                )}
              </Card>
            ))}
          </div>
        )}
      </section>

      <section>
        <SectionTitle>Security regression test ({f.test_cases.length})</SectionTitle>
        {f.test_cases.length === 0 ? (
          <Card className="p-0">
            <Empty text="No regression test recorded." />
          </Card>
        ) : (
          <div className="space-y-4">
            {f.test_cases.map((t) => (
              <Card key={t.id} className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-slate-800">
                      {t.file_name}
                    </span>
                    <Chip
                      text={
                        t.result_on_original == null
                          ? "Original: not run"
                          : `Original: ${t.result_on_original}`
                      }
                      color={
                        t.result_on_original === "passed"
                          ? "bg-emerald-50 text-emerald-800 border-emerald-200"
                          : "bg-slate-100 text-slate-600 border-slate-200"
                      }
                      dotColor={
                        t.result_on_original === "passed" ? "bg-emerald-600" : "bg-slate-400"
                      }
                    />
                    {t.result_on_patched && (
                      <Chip
                        text={`Patched: ${t.result_on_patched}`}
                        color={
                          t.result_on_patched === "failed"
                            ? "bg-emerald-50 text-emerald-800 border-emerald-200"
                            : "bg-rose-50 text-rose-800 border-rose-200"
                        }
                        dotColor={
                          t.result_on_patched === "failed" ? "bg-emerald-600" : "bg-rose-600"
                        }
                      />
                    )}
                  </div>
                  <CopyButton text={t.content} label="Copy test" />
                </div>
                <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded-lg bg-[#0d1117] p-4 font-mono text-xs leading-relaxed text-slate-200">
                  {t.content}
                </pre>
              </Card>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
