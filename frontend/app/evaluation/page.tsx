"use client";

import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Card, Empty, SectionTitle, Spinner } from "@/components/ui";
import { api, ApiError, type EvalPayload } from "@/lib/api";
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
    return <div className="text-sm text-red-700">{err}</div>;
  }
  if (!data) {
    return <Spinner label="Loading latest evaluation…" />;
  }

  const summary = data.summaries?.[0];
  if (!summary) {
    return <Empty text="No evaluation summary available." />;
  }
  const detailReport = data.reports?.find((r) => r.benchmark === summary.benchmark) ?? data.reports?.[0];
  const groundTruth = summary.ground_truth ?? detailReport?.ground_truth ?? [];
  const candidates = summary.candidates ?? detailReport?.candidates ?? [];
  const modeValues = Object.values(summary.modes);
  const gtCount = groundTruth.length || (modeValues[0] as { ground_truth?: number } | undefined)?.ground_truth || 0;
  const candCount = candidates.length || (modeValues[0] as { candidates?: number } | undefined)?.candidates || 0;

  const formatEntry = (g: string | [string, string, string]) =>
    Array.isArray(g) ? `${g[0]}::${g[1]} (${g[2]})` : g;

  const rows = Object.entries(summary.modes).map(([mode, m]) => ({
    mode,
    precision: +(m.precision * 100).toFixed(1),
    recall: +(m.recall * 100).toFixed(1),
    f1: +(m.f1 * 100).toFixed(1),
    fpr: +(m.fpr * 100).toFixed(1),
  }));

  const charts = [
    { key: "precision", color: "#10b981" },
    { key: "recall", color: "#0ea5e9" },
    { key: "f1", color: "#8b5cf6" },
    { key: "fpr", color: "#f43f5e" },
  ] as const;

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-bold">Evaluation</h1>
        <p className="mt-1 text-sm text-slate-500">
          Benchmark <span className="font-semibold">{summary.benchmark}</span> · ground truth{" "}
          {gtCount} vulns · candidates {candCount}
        </p>
      </header>

      <div className="grid gap-4">
        {charts.map(({ key, color }) => (
          <Card key={key}>
            <SectionTitle>{key} (%)</SectionTitle>
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={rows}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="mode" fontSize={12} />
                <YAxis domain={[0, 100]} fontSize={12} width={36} />
                <Tooltip />
                <Bar dataKey={key} fill={color} radius={[6, 6, 0, 0]} maxBarSize={90} />
              </BarChart>
            </ResponsiveContainer>
          </Card>
        ))}
      </div>

      <section>
        <SectionTitle>Confusion by mode</SectionTitle>
        <Card className="p-0">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 text-xs text-slate-500">
              <tr>
                <th className="px-5 py-3">Mode</th>
                <th className="px-5 py-3">TP</th>
                <th className="px-5 py-3">FP</th>
                <th className="px-5 py-3">FN</th>
                <th className="px-5 py-3">TN</th>
                <th className="px-5 py-3">FPR</th>
                <th className="px-5 py-3">LLM calls</th>
                {summary.modes.proposed && <th className="px-5 py-3">Patches (gen/verified)</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {Object.entries(summary.modes).map(([mode, m]) => (
                <tr key={mode} className="hover:bg-slate-50">
                  <td className="px-5 py-3 font-medium">{mode}</td>
                  <td className="px-5 py-3">{m.tp}</td>
                  <td className="px-5 py-3">{m.fp}</td>
                  <td className="px-5 py-3">{m.fn}</td>
                  <td className="px-5 py-3">{m.tn}</td>
                  <td className="px-5 py-3">{pct(m.fpr)}</td>
                  <td className="px-5 py-3">{m.llm_calls ?? 0}</td>
                  {summary.modes.proposed && (
                    <td className="px-5 py-3">{mode === "proposed" ? `${m.patch_claims ?? 0}/${m.verified_patches ?? 0}` : "—"}</td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        {summary.modes.proposed && (
          <p className="mt-2 text-xs text-slate-500">
            Patches: generated/verified-in-sandbox for the proposed pipeline.
          </p>
        )}
      </section>

      <section>
        <SectionTitle>Ground truth</SectionTitle>
        <Card>
          {groundTruth.length === 0 ? (
            <Empty text="No ground truth entries." />
          ) : (
            <ul className="list-inside list-disc space-y-1 text-sm text-slate-700 font-mono">
              {groundTruth.map((g, i) => (
                <li key={i}>{formatEntry(g)}</li>
              ))}
            </ul>
          )}
        </Card>
      </section>
    </div>
  );
}