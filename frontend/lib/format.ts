export function fmtDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return String(iso);
  }
}

const SEVERITY_COLOR: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-orange-500 text-white",
  medium: "bg-amber-400 text-black",
  low: "bg-sky-500 text-white",
  info: "bg-slate-500 text-white",
};

const STATUS_COLOR: Record<string, string> = {
  confirmed: "bg-emerald-600 text-white",
  likely: "bg-sky-600 text-white",
  possible: "bg-amber-500 text-black",
  false_positive: "bg-slate-500 text-white",
  pending: "bg-slate-500 text-white",
  completed: "bg-emerald-600 text-white",
  failed: "bg-red-600 text-white",
};

export function severityColor(severity: string): string {
  return SEVERITY_COLOR[severity] ?? "bg-slate-500 text-white";
}

export function statusColor(status: string): string {
  return STATUS_COLOR[status] ?? "bg-slate-500 text-white";
}

export function statusLabel(status: string): string {
  return status.replace(/_/g, " ");
}

export function pct(v: number | undefined | null): string {
  if (v === undefined || v === null || Number.isNaN(v)) return "—";
  return (v * 100).toFixed(1) + "%";
}