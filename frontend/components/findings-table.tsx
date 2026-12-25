"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import type { Finding } from "@/lib/api";
import {
  severityColor,
  severityDot,
  statusColor,
  statusDot,
  statusLabel,
} from "@/lib/format";
import { CheckIcon, RotateCcwIcon, SearchIcon } from "./icons";
import { Chip, Empty } from "./ui";

export function FindingsTable({
  auditId,
  findings,
}: {
  auditId: string;
  findings: Finding[];
}) {
  const [q, setQ] = useState("");
  const [sev, setSev] = useState("all");
  const [status, setStatus] = useState("all");

  const hasFilters = q.trim() !== "" || sev !== "all" || status !== "all";

  const rows = useMemo(
    () =>
      findings.filter((f) => {
        if (sev !== "all" && f.severity !== sev) return false;
        if (status !== "all" && f.verification_status !== status) return false;
        if (q.trim()) {
          const hay =
            `${f.cwe} ${f.cwe_name} ${f.title} ${f.affected_file} ${f.affected_function ?? ""} ${f.sink ?? ""} ${f.category}`.toLowerCase();
          if (!hay.includes(q.trim().toLowerCase())) return false;
        }
        return true;
      }),
    [findings, q, sev, status],
  );

  function resetFilters() {
    setQ("");
    setSev("all");
    setStatus("all");
  }

  return (
    <div>
      <div className="flex flex-wrap items-center gap-2.5 border-b border-slate-200 px-4 py-3 sm:px-5">
        <div className="relative min-w-[200px] flex-1 sm:max-w-xs">
          <SearchIcon
            width={14}
            height={14}
            className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400"
          />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            aria-label="Filter findings"
            placeholder="Filter file, CWE, or sink..."
            className="w-full rounded-lg border border-slate-200 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 transition-[border-color,box-shadow] duration-150 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/15"
          />
        </div>

        <select
          value={sev}
          onChange={(e) => setSev(e.target.value)}
          aria-label="Filter by severity"
          className="rounded-lg border border-slate-200 bg-white py-1.5 pl-2.5 pr-7 text-xs font-medium text-slate-700 transition-colors hover:border-slate-300 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/15"
        >
          <option value="all">All severities</option>
          {["critical", "high", "medium", "low", "info"].map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>

        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          aria-label="Filter by verification status"
          className="rounded-lg border border-slate-200 bg-white py-1.5 pl-2.5 pr-7 text-xs font-medium text-slate-700 transition-colors hover:border-slate-300 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/15"
        >
          <option value="all">All statuses</option>
          {["confirmed", "likely", "possible", "false_positive"].map((s) => (
            <option key={s} value={s}>
              {statusLabel(s)}
            </option>
          ))}
        </select>

        {hasFilters && (
          <button
            type="button"
            onClick={resetFilters}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-[background-color,transform] duration-150 hover:bg-slate-100 active:scale-[0.97]"
          >
            <RotateCcwIcon width={12} height={12} />
            Reset
          </button>
        )}

        <span className="ml-auto tabular-nums text-xs text-slate-500">
          Showing <strong className="font-semibold text-slate-700">{rows.length}</strong> of{" "}
          {findings.length}
        </span>
      </div>

      {rows.length === 0 ? (
        <Empty
          text={findings.length === 0 ? "No findings recorded." : "No findings match your filters."}
          hint={
            findings.length === 0
              ? "The static and verification stages did not emit any candidates for this audit."
              : "Try clearing the search query or widening the severity and status filters."
          }
          action={
            hasFilters ? (
              <button
                type="button"
                onClick={resetFilters}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <RotateCcwIcon width={13} height={13} />
                Reset filters
              </button>
            ) : undefined
          }
        />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
              <tr>
                <th className="px-5 py-2.5">CWE</th>
                <th className="px-5 py-2.5">Location</th>
                <th className="px-5 py-2.5">Sink</th>
                <th className="px-5 py-2.5">Severity</th>
                <th className="px-5 py-2.5">Status</th>
                <th className="px-5 py-2.5">Patch</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {rows.map((f) => (
                <tr
                  key={f.id}
                  className="transition-colors duration-100 hover:bg-slate-50/90"
                >
                  <td className="px-5 py-3 align-middle">
                    <Link
                      href={`/audits/${auditId}/findings/${f.id}`}
                      className="font-semibold text-teal-800 hover:text-teal-950 hover:underline underline-offset-2"
                    >
                      {f.cwe}
                    </Link>
                    <div className="text-xs text-slate-500">{f.cwe_name}</div>
                  </td>
                  <td className="px-5 py-3 align-middle font-mono text-xs text-slate-800">
                    <span>{f.affected_file}</span>
                    {f.affected_function && (
                      <span className="text-slate-500">::{f.affected_function}</span>
                    )}
                  </td>
                  <td className="max-w-[260px] truncate px-5 py-3 align-middle font-mono text-xs text-slate-600">
                    {f.sink || "—"}
                  </td>
                  <td className="px-5 py-3 align-middle">
                    <Chip
                      text={f.severity}
                      color={severityColor(f.severity)}
                      dotColor={severityDot(f.severity)}
                    />
                  </td>
                  <td className="px-5 py-3 align-middle">
                    <Chip
                      text={statusLabel(f.verification_status)}
                      color={statusColor(f.verification_status)}
                      dotColor={statusDot(f.verification_status)}
                    />
                  </td>
                  <td className="px-5 py-3 align-middle">
                    {f.has_patch ? (
                      f.patch_verified ? (
                        <span className="inline-flex items-center gap-1 whitespace-nowrap text-xs font-medium text-emerald-700">
                          <CheckIcon width={13} height={13} />
                          Verified
                        </span>
                      ) : (
                        <span className="whitespace-nowrap text-xs font-medium text-amber-700">
                          Generated
                        </span>
                      )
                    ) : (
                      <span className="text-xs text-slate-400">—</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
