"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Card, SectionTitle } from "@/components/ui";
import { ApiError, createAudit, uploadAudit } from "@/lib/api";

export default function NewAuditPage() {
  const router = useRouter();
  const [repoUrl, setRepoUrl] = useState("");
  const [branch, setBranch] = useState("main");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function submitUrl(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setErr(null); setMsg("Starting audit...");
    try {
      const r = await createAudit(repoUrl.trim(), branch.trim() || "main");
      setMsg(`Audit started (${r.id.slice(0, 8)}). Redirecting...`);
      router.push(`/audits/${r.id}`);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : String(e)); setMsg(null);
    } finally { setBusy(false); }
  }

  async function submitUpload(e: React.FormEvent) {
    e.preventDefault();
    if (!file) return setErr("Choose a .zip file first.");
    setBusy(true); setErr(null); setMsg(`Uploading ${file.name}...`);
    try {
      const r = await uploadAudit(file, branch.trim() || "main");
      setMsg(`Upload accepted (${r.id.slice(0, 8)}). Redirecting...`);
      router.push(`/audits/${r.id}`);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : String(e)); setMsg(null);
    } finally { setBusy(false); }
  }

  return (
    <div className="space-y-6 max-w-3xl">
      <header>
        <h1 className="text-2xl font-bold">New audit</h1>
        <p className="mt-1 text-sm text-slate-500">Upload a ZIP or provide a GitHub repo URL. Local server paths are disabled by default for security.</p>
      </header>

      {err && <div className="rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-800">{err}</div>}
      {msg && <div className="rounded-lg border border-sky-200 bg-sky-50 px-4 py-3 text-sm text-sky-800">{msg}</div>}

      <Card>
        <SectionTitle>Upload ZIP</SectionTitle>
        <form onSubmit={submitUpload} className="space-y-3">
          <input type="file" accept=".zip" onChange={(e) => setFile(e.target.files?.[0] ?? null)} className="block w-full text-sm" />
          <div className="flex gap-3">
            <input value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="branch (metadata)" className="rounded-md border border-slate-300 px-3 py-2 text-sm w-48" />
            <button disabled={busy} className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white disabled:opacity-50">{busy ? "Working..." : "Upload & run audit"}</button>
          </div>
          <p className="text-xs text-slate-500">Max size controlled by backend (`MAX_UPLOAD_MB` / `MAX_REPO_SIZE_MB`). Archive is checked for zip-slip/bomb before extraction.</p>
        </form>
      </Card>

      <Card>
        <SectionTitle>GitHub / Git URL</SectionTitle>
        <form onSubmit={submitUrl} className="space-y-3">
          <input value={repoUrl} onChange={(e) => setRepoUrl(e.target.value)} placeholder="https://github.com/org/repo.git" className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-mono" />
          <div className="flex gap-3">
            <input value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="branch" className="rounded-md border border-slate-300 px-3 py-2 text-sm w-48" />
            <button disabled={busy || !repoUrl.trim()} className="rounded-md bg-sky-700 px-4 py-2 text-sm font-medium text-white disabled:opacity-50">{busy ? "Working..." : "Start audit"}</button>
          </div>
        </form>
      </Card>
    </div>
  );
}
