export function fmtDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return String(iso);
  }
}

export function fmtBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

const SEVERITY_COLOR: Record<string, string> = {
  critical: "bg-rose-50 text-rose-800 border-rose-200",
  high: "bg-orange-50 text-orange-800 border-orange-200",
  medium: "bg-amber-50 text-amber-900 border-amber-200",
  low: "bg-sky-50 text-sky-800 border-sky-200",
  info: "bg-slate-100 text-slate-700 border-slate-200",
};

const SEVERITY_DOT: Record<string, string> = {
  critical: "bg-rose-600",
  high: "bg-orange-500",
  medium: "bg-amber-500",
  low: "bg-sky-600",
  info: "bg-slate-500",
};

const STATUS_COLOR: Record<string, string> = {
  confirmed: "bg-emerald-50 text-emerald-800 border-emerald-200",
  likely: "bg-sky-50 text-sky-800 border-sky-200",
  possible: "bg-amber-50 text-amber-900 border-amber-200",
  false_positive: "bg-slate-100 text-slate-600 border-slate-200",
  pending: "bg-slate-100 text-slate-600 border-slate-200",
  ingesting: "bg-sky-50 text-sky-800 border-sky-200",
  analyzing: "bg-sky-50 text-sky-800 border-sky-200",
  static_analysis: "bg-sky-50 text-sky-800 border-sky-200",
  graphing: "bg-sky-50 text-sky-800 border-sky-200",
  reasoning: "bg-sky-50 text-sky-800 border-sky-200",
  patching: "bg-amber-50 text-amber-900 border-amber-200",
  testing: "bg-teal-50 text-teal-800 border-teal-200",
  reporting: "bg-teal-50 text-teal-800 border-teal-200",
  completed: "bg-emerald-50 text-emerald-800 border-emerald-200",
  failed: "bg-rose-50 text-rose-800 border-rose-200",
};

const STATUS_DOT: Record<string, string> = {
  confirmed: "bg-emerald-600",
  likely: "bg-sky-600",
  possible: "bg-amber-500",
  false_positive: "bg-slate-400",
  pending: "bg-slate-400",
  completed: "bg-emerald-600",
  failed: "bg-rose-600",
};

export function severityColor(severity: string): string {
  return SEVERITY_COLOR[severity] ?? "bg-slate-100 text-slate-700 border-slate-200";
}

export function severityDot(severity: string): string {
  return SEVERITY_DOT[severity] ?? "bg-slate-500";
}

export function statusColor(status: string): string {
  return STATUS_COLOR[status] ?? "bg-slate-100 text-slate-700 border-slate-200";
}

export function statusDot(status: string): string {
  return STATUS_DOT[status] ?? "bg-sky-500";
}

export function statusLabel(status: string): string {
  return status.replace(/_/g, " ");
}

export function scoreTone(score: number | null | undefined): string {
  if (score === null || score === undefined) return "bg-slate-300";
  if (score >= 80) return "bg-emerald-600";
  if (score >= 50) return "bg-amber-500";
  return "bg-rose-600";
}

export function scoreTextTone(score: number | null | undefined): string {
  if (score === null || score === undefined) return "text-slate-400";
  if (score >= 80) return "text-emerald-700";
  if (score >= 50) return "text-amber-700";
  return "text-rose-700";
}

export function pct(v: number | undefined | null): string {
  if (v === undefined || v === null || Number.isNaN(v)) return "—";
  return (v * 100).toFixed(1) + "%";
}
