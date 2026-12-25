"use client";

import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { AlertIcon } from "@/components/icons";
import { Card, Empty, PageSkeleton, SectionTitle, StatCard } from "@/components/ui";
import { api, ApiError, type BenchmarkTuple, type EvalPayload } from "@/lib/api";
import { pct } from "@/lib/format";

export default function EvaluationPage() {
  const [data, setData] = useState<EvalPayload | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    api
      .latestEvaluation()
      .then(setData)
      .catch((e) => setErr(e instanceof ApiError ? e.message : String(e)));
  }, []);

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
  if (!data) return <PageSkeleton />;

  const summary = data.summaries?.[0];
  if (!summary) {
    return (
      <Card className="p-0">
        <Empty
          text="No evaluation summary available."
          hint="Run `python evaluate.py --bench vulnapp --mode all` inside the backend folder."
        />
      </Card>
    );
  }

  const detailReport =
    data.reports?.find((r) => r.benchmark === summary.benchmark) ?? data.reports?.[0];
  const groundTruth = summary.ground_truth ?? detailReport?.ground_truth ?? [];
  const candidates = summary.candidates ?? detailReport?.candidates ?? [];
  const modeValues = Object.values(summary.modes);
  const gtCount =
    groundTruth.length ||
    (modeValues[0] as { ground_truth?: number } | undefined)?.ground_truth ||
    0;
  const candCount =
    candidates.length ||
    (modeValues[0] as { candidates?: number } | undefined)?.candidates ||
    0;

  const staticM = summary.modes.static;
  const proposedM = summary.modes.proposed;
  const precGain = staticM && proposedM ? (proposedM.precision - staticM.precision) * 100 : null;
  const f1Gain = staticM && proposedM ? (proposedM.f1 - staticM.f1) * 100 : null;
  const fprDrop = staticM && proposedM ? (staticM.fpr - proposedM.fpr) * 100 : null;

  const rows = Object.entries(summary.modes).map(([mode, m]) => ({
    mode,
    precision: +(m.precision * 100).toFixed(1),
    recall: +(m.recall * 100).toFixed(1),
    f1: +(m.f1 * 100).toFixed(1),
    fpr: +(m.fpr * 100).toFixed(1),
  }));

  const charts = [
    { key: "precision", title: "Precision (%)", color: "#059669", muted: "#94a3b8" },
    { key: "recall", title: "Recall (%)", color: "#0284c7", muted: "#7dd3fc" },
    { key: "f1", title: "F1 score (%)", color: "#0f766e", muted: "#94a3b8" },
    { key: "fpr", title: "False-positive rate (%)", color: "#10b981", muted: "#f43f5e" },
  ] as const;

  const formatEntry = (g: BenchmarkTuple) =>
    Array.isArray(g)
      ? { loc: `${g[0]}::${g[1]}`, cat: g[2] }
      : { loc: g, cat: null };

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Evaluation</h1>
        <p className="mt-1 text-sm text-slate-500">
          Benchmark <span className="font-semibold text-slate-800">{summary.benchmark}</span>
          {" · "}
          <span className="tabular-nums">{gtCount}</span> ground-truth vulnerabilities
          {" · "}
          <span className="tabular-nums">{candCount}</span> static candidates
        </p>
      </header>

      {proposedM && (
        <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
          <StatCard
            label="Proposed precision"
            value={pct(proposedM.precision)}
            hint={precGain !== null ? `${precGain >= 0 ? "+" : ""}${precGain.toFixed(1)} pts vs static` : undefined}
            tone="text-emerald-700"
          />
          <StatCard
            label="Proposed recall"
            value={pct(proposedM.recall)}
            hint={`${proposedM.tp} of ${gtCount} caught`}
            tone="text-sky-700"
          />
          <StatCard
            label="Proposed F1 score"
            value={pct(proposedM.f1)}
            hint={f1Gain !== null ? `${f1Gain >= 0 ? "+" : ""}${f1Gain.toFixed(1)} pts vs static` : undefined}
            tone="text-teal-700"
          />
          <StatCard
            label="False-positive rate"
            value={pct(proposedM.fpr)}
            hint={fprDrop !== null ? `-${fprDrop.toFixed(1)} pts vs static` : undefined}
            tone={proposedM.fpr === 0 ? "text-emerald-700" : "text-rose-700"}
          />
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {charts.map(({ key, title, color, muted }) => (
          <Card key={key}>
            <SectionTitle>{title}</SectionTitle>
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={rows} margin={{ top: 6, right: 8, left: -8, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                <XAxis dataKey="mode" fontSize={12} tickLine={false} axisLine={{ stroke: "#cbd5e1" }} />
                <YAxis
                  domain={[0, 100]}
                  fontSize={12}
                  width={36}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip
                  cursor={{ fill: "rgba(15, 23, 42, 0.04)" }}
                  contentStyle={{
                    borderRadius: "10px",
                    border: "1px solid #e2e8f0",
                    fontSize: "12px",
                    boxShadow: "0 6px 20px rgba(15, 23, 42, 0.08)",
                  }}
                  formatter={(v) => [`${v}%`, title.replace(" (%)", "")]}
                />
                <Bar dataKey={key} radius={[6, 6, 0, 0]} maxBarSize={68}>
                  {rows.map((entry) => (
                    <Cell
                      key={entry.mode}
                      fill={entry.mode === "proposed" ? color : muted}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </Card>
        ))}
      </div>

      <section>
        <SectionTitle>Confusion matrix by mode</SectionTitle>
        <Card className="p-0">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px] text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <tr>
                  <th className="px-5 py-2.5">Mode</th>
                  <th className="px-5 py-2.5">TP</th>
                  <th className="px-5 py-2.5">FP</th>
                  <th className="px-5 py-2.5">FN</th>
                  <th className="px-5 py-2.5">TN</th>
                  <th className="px-5 py-2.5">FPR</th>
                  <th className="px-5 py-2.5">LLM calls</th>
                  {proposedM && <th className="px-5 py-2.5">Patches (gen / verified)</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {Object.entries(summary.modes).map(([mode, m]) => {
                  const isProposed = mode === "proposed";
                  return (
                    <tr
                      key={mode}
                      className={isProposed ? "bg-emerald-50/50" : "hover:bg-slate-50/90"}
                    >
                      <td className="px-5 py-3 font-semibold text-slate-900">{mode}</td>
                      <td className="px-5 py-3 tabular-nums text-slate-800">{m.tp}</td>
                      <td
                        className={`px-5 py-3 tabular-nums ${
                          m.fp > 0 ? "font-medium text-rose-700" : "font-semibold text-emerald-700"
                        }`}
                      >
                        {m.fp}
                      </td>
                      <td className="px-5 py-3 tabular-nums text-slate-700">{m.fn}</td>
                      <td className="px-5 py-3 tabular-nums text-slate-700">{m.tn}</td>
                      <td
                        className={`px-5 py-3 tabular-nums ${
                          isProposed ? "font-semibold text-emerald-800" : "text-slate-700"
                        }`}
                      >
                        {pct(m.fpr)}
                      </td>
                      <td className="px-5 py-3 tabular-nums text-slate-700">
                        {m.llm_calls ?? 0}
                      </td>
                      {proposedM && (
                        <td className="px-5 py-3 tabular-nums text-slate-700">
                          {isProposed
                            ? `${m.patch_claims ?? 0} / ${m.verified_patches ?? 0}`
                            : "—"}
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      </section>

      <section>
        <SectionTitle>Ground truth ({groundTruth.length})</SectionTitle>
        <Card>
          {groundTruth.length === 0 ? (
            <Empty text="No ground-truth entries." />
          ) : (
            <div className="flex flex-wrap gap-2">
              {groundTruth.map((g, i) => {
                const { loc, cat } = formatEntry(g);
                return (
                  <div
                    key={i}
                    className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5"
                  >
                    <span className="font-mono text-xs text-slate-800">{loc}</span>
                    {cat && (
                      <span className="rounded bg-white px-1.5 py-0.5 text-[11px] font-medium text-teal-800 ring-1 ring-slate-200">
                        {cat}
                      </span>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </section>
    </div>
  );
}
