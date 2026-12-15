"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import type { Finding } from "@/lib/api";
import { severityColor, statusColor, statusLabel } from "@/lib/format";
import { Chip } from "@/components/ui";

export function FindingsTable({ auditId, findings }: { auditId: string; findings: Finding[] }) {
  const [q, setQ] = useState("");
  const [sev, setSev] = useState("all");
  const [status, setStatus] = useState("all");
  const rows = useMemo(() => findings.filter((f) => {
    if (sev !== "all" && f.severity !== sev) return false;
    if (status !== "all" && f.verification_status !== status) return false;
    if (q) {
      const hay = `${f.cwe} ${f.cwe_name} ${f.title} ${f.affected_file} ${f.sink ?? ""} ${f.category}`.toLowerCase();
      if (!hay.includes(q.toLowerCase())) return false;
    }
    return true;
  }), [findings, q, sev, status]);

  return (
    <div>
      <div className="flex flex-wrap gap-2 border-b border-slate-200 px-5 py-3">
        <input value={q} onChange={(e)=>setQ(e.target.value)} placeholder="Filter path/CWE/title..." className="rounded-md border border-slate-300 px-2 py-1.5 text-xs w-64" />
        <select value={sev} onChange={(e)=>setSev(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1.5 text-xs">
          <option value="all">All severities</option>
          {['critical','high','medium','low','info'].map(s=><option key={s} value={s}>{s}</option>)}
        </select>
        <select value={status} onChange={(e)=>setStatus(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1.5 text-xs">
          <option value="all">All statuses</option>
          {['confirmed','likely','possible','false_positive'].map(s=><option key={s} value={s}>{statusLabel(s)}</option>)}
        </select>
        <span className="ml-auto text-xs text-slate-500 self-center">{rows.length}/{findings.length}</span>
      </div>
      <table className="w-full text-left text-sm">
        <thead className="border-b border-slate-200 text-xs text-slate-500">
          <tr>
            <th className="px-5 py-3">CWE</th>
            <th className="px-5 py-3">Location</th>
            <th className="px-5 py-3">Sink</th>
            <th className="px-5 py-3">Severity</th>
            <th className="px-5 py-3">Status</th>
            <th className="px-5 py-3">Patch</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {rows.length === 0 && (
            <tr><td colSpan={6} className="px-5 py-8 text-center text-slate-400">No matching findings.</td></tr>
          )}
          {rows.map((f) => (
            <tr key={f.id} className="hover:bg-slate-50">
              <td className="px-5 py-3">
                <Link href={`/audits/${auditId}/findings/${f.id}`} className="font-medium text-sky-700 hover:underline">{f.cwe}</Link>
                <div className="text-xs text-slate-500">{f.cwe_name}</div>
              </td>
              <td className="px-5 py-3">
                <span className="font-mono text-xs">{f.affected_file}</span>
                {f.affected_function && <span className="font-mono text-xs text-slate-500">::{f.affected_function}</span>}
              </td>
              <td className="max-w-xs truncate px-5 py-3 font-mono text-xs text-slate-600">{f.sink}</td>
              <td className="px-5 py-3"><Chip text={f.severity} color={severityColor(f.severity)} /></td>
              <td className="px-5 py-3"><Chip text={statusLabel(f.verification_status)} color={statusColor(f.verification_status)} /></td>
              <td className="px-5 py-3">
                {f.has_patch ? <span className={`text-xs font-medium ${f.patch_verified ? "text-emerald-600" : "text-amber-600"}`}>{f.patch_verified ? "verified" : "generated"}</span> : <span className="text-xs text-slate-400">—</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
