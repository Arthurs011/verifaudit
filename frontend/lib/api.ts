// API client + types mirroring backend/app/schemas.py and api/routes.py.

export type AuditStatus =
  | "pending"
  | "ingesting"
  | "analyzing"
  | "static_analysis"
  | "graphing"
  | "reasoning"
  | "patching"
  | "testing"
  | "reporting"
  | "completed"
  | "failed";

export interface Audit {
  id: string;
  name: string;
  repo_url: string | null;
  repo_branch: string;
  status: AuditStatus;
  security_score: number | null;
  summary: Record<string, unknown>;
  error: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface Finding {
  id: string;
  category: string;
  cwe: string;
  cwe_name: string;
  severity: string;
  title: string;
  description: string;
  confidence: string;
  verification_status: string;
  affected_file: string;
  affected_function: string | null;
  source: string | null;
  sink: string | null;
  source_snippet: string | null;
  sink_snippet: string | null;
  has_patch: boolean;
  patch_verified: boolean;
}

export interface SourceSinkPath {
  id: string;
  path_repr: string;
  nodes: unknown[];
  edges: unknown[];
}

export interface TestCase {
  id: string;
  file_name: string;
  content: string;
  result_on_original: string | null;
  result_on_patched: string | null;
  attempted: boolean;
}

export interface FindingDetail extends Finding {
  source_sink_paths: SourceSinkPath[];
  evidence: Record<string, unknown>;
  verifications: {
    id: string;
    classification: string;
    rationale: string;
    checks: Record<string, { pass: boolean; note: string }>;
  }[];
  patches: {
    id: string;
    diff: string;
    before: string;
    after: string;
    verified: boolean;
    description: string;
  }[];
  test_cases: TestCase[];
}

export interface TimelineEvent {
  stage: string;
  message: string;
  detail: Record<string, unknown>;
  at: string;
}

export interface EvalMode {
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  llm_calls?: number;
  security_score?: number;
  patch_claims?: number;
  verified_patches?: number;
}

export type BenchmarkTuple = string | [string, string, string];

export interface EvalReport {
  benchmark: string;
  ground_truth?: BenchmarkTuple[];
  candidates?: BenchmarkTuple[];
  modes: Record<string, EvalMode>;
}

export interface EvalDetailReport {
  benchmark: string;
  repo?: string;
  ground_truth?: BenchmarkTuple[];
  candidates?: BenchmarkTuple[];
  modes: Record<string, unknown>;
}

export interface EvalPayload {
  summaries: EvalReport[];
  reports: EvalDetailReport[];
}

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE ?? "http://localhost:8000";

export class ApiError extends Error {}

function authHeaders(): HeadersInit {
  if (typeof window === "undefined") return {};
  const k = window.localStorage.getItem("auditor_api_key")?.trim();
  return k ? { "X-API-Key": k } : {};
}

async function get<T>(path: string): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, { cache: "no-store", headers: authHeaders() });
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new ApiError(`${res.status} ${res.statusText} (GET ${path})${body ? `: ${body}` : ""}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  audits: () => get<Audit[]>("/api/audits"),
  audit: (id: string) => get<Audit>(`/api/audits/${id}`),
  timeline: (id: string) => get<TimelineEvent[]>(`/api/audits/${id}/timeline`),
  findings: (id: string) => get<Finding[]>(`/api/audits/${id}/findings`),
  finding: (auditId: string, findingId: string) =>
    get<FindingDetail>(`/api/audits/${auditId}/findings/${findingId}`),
  report: (id: string) => get<{ markdown: string }>(`/api/audits/${id}/report`),
  latestEvaluation: () => get<EvalPayload>("/api/evaluations/latest"),
};

export async function createAudit(repoUrl: string, branch = "main") {
  const res = await fetch(`${API_BASE}/api/audits`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: JSON.stringify({ repo_url: repoUrl, branch }),
  });
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new ApiError(`${res.status} ${res.statusText}${body ? `: ${body}` : ""}`);
  }
  return res.json() as Promise<{ id: string; status: string }>;
}

export async function uploadAudit(file: File, branch = "main") {
  const fd = new FormData();
  fd.append("file", file);
  const res = await fetch(`${API_BASE}/api/audits/upload?branch=${encodeURIComponent(branch)}`, {
    method: "POST",
    headers: { ...authHeaders() },
    body: fd,
  });
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new ApiError(`${res.status} ${res.statusText}${body ? `: ${body}` : ""}`);
  }
  return res.json() as Promise<{ id: string; status: string }>;
}

export function setApiKey(key: string) {
  if (typeof window === "undefined") return;
  const v = key.trim();
  if (v) window.localStorage.setItem("auditor_api_key", v);
  else window.localStorage.removeItem("auditor_api_key");
}
export function getApiKey(): string {
  if (typeof window === "undefined") return "";
  return window.localStorage.getItem("auditor_api_key") ?? "";
}