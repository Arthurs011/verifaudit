"use client";

import { useRef, useState } from "react";
import { useRouter } from "next/navigation";
import {
  AlertIcon,
  FileArchiveIcon,
  GitBranchIcon,
  UploadIcon,
  XIcon,
} from "@/components/icons";
import { Card, SectionTitle } from "@/components/ui";
import { ApiError, createAudit, uploadAudit } from "@/lib/api";
import { fmtBytes } from "@/lib/format";

export default function NewAuditPage() {
  const router = useRouter();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [repoUrl, setRepoUrl] = useState("");
  const [gitBranch, setGitBranch] = useState("");
  const [uploadBranch, setUploadBranch] = useState("main");
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);

  const [busyMode, setBusyMode] = useState<"upload" | "git" | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const busy = busyMode !== null;

  function pickFile(candidate: File | null) {
    setErr(null);
    if (!candidate) {
      setFile(null);
      return;
    }
    if (!candidate.name.toLowerCase().endsWith(".zip")) {
      setErr("Choose a .zip archive. Other archive formats are not accepted.");
      return;
    }
    setFile(candidate);
  }

  async function submitUpload(e: React.FormEvent) {
    e.preventDefault();
    if (!file) {
      setErr("Choose a .zip archive before starting the audit.");
      return;
    }
    setBusyMode("upload");
    setErr(null);
    setMsg(`Uploading ${file.name}…`);
    try {
      const r = await uploadAudit(file, uploadBranch.trim() || "main");
      setMsg(`Upload accepted (${r.id.slice(0, 8)}). Opening audit…`);
      router.push(`/audits/${r.id}`);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : String(e));
      setMsg(null);
    } finally {
      setBusyMode(null);
    }
  }

  async function submitUrl(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = repoUrl.trim();
    if (!trimmed) {
      setErr("Enter a Git repository URL before starting.");
      return;
    }
    setBusyMode("git");
    setErr(null);
    setMsg("Starting clone and audit pipeline…");
    try {
      const r = await createAudit(trimmed, gitBranch.trim());
      setMsg(`Audit started (${r.id.slice(0, 8)}). Opening audit…`);
      router.push(`/audits/${r.id}`);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : String(e));
      setMsg(null);
    } finally {
      setBusyMode(null);
    }
  }

  return (
    <div className="max-w-3xl space-y-6">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">New audit</h1>
        <p className="mt-1 text-sm text-slate-500">
          Upload a Python repository as a ZIP archive or clone a Git URL. Runs static taint analysis, evidence checks, and sandbox verification.
        </p>
      </header>

      {err && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-900"
        >
          <AlertIcon width={16} height={16} className="mt-0.5 shrink-0 text-rose-600" />
          <div>{err}</div>
        </div>
      )}

      {msg && (
        <div
          role="status"
          className="flex items-center gap-2.5 rounded-xl border border-teal-200 bg-teal-50 px-4 py-3 text-sm text-teal-900"
        >
          <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-teal-200 border-t-teal-700" />
          <span>{msg}</span>
        </div>
      )}

      <Card>
        <div className="mb-3 flex items-center gap-2">
          <UploadIcon width={16} height={16} className="text-teal-700" />
          <SectionTitle className="mb-0">Upload ZIP archive</SectionTitle>
        </div>

        <form onSubmit={submitUpload} className="space-y-4">
          <input
            ref={fileInputRef}
            type="file"
            accept=".zip,application/zip"
            className="sr-only"
            onChange={(e) => pickFile(e.target.files?.[0] ?? null)}
          />

          {!file ? (
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                pickFile(e.dataTransfer.files?.[0] ?? null);
              }}
              className={`flex w-full flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-9 text-center transition-[border-color,background-color] duration-150 ${
                dragging
                  ? "border-teal-600 bg-teal-50/70"
                  : "border-slate-300 bg-slate-50/60 hover:border-slate-400 hover:bg-slate-50"
              }`}
            >
              <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-600">
                <FileArchiveIcon width={18} height={18} />
              </div>
              <span className="mt-3 text-sm font-medium text-slate-800">
                Drop a .zip file here, or click to browse
              </span>
              <span className="mt-1 text-xs text-slate-500">
                Validated for zip-slip and zip-bomb safety before extraction.
              </span>
            </button>
          ) : (
            <div className="flex items-center justify-between gap-3 rounded-xl border border-teal-200 bg-teal-50/60 px-4 py-3">
              <div className="flex min-w-0 items-center gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-white text-teal-700 ring-1 ring-teal-200">
                  <FileArchiveIcon width={17} height={17} />
                </div>
                <div className="min-w-0">
                  <div className="truncate font-mono text-xs font-semibold text-slate-900">
                    {file.name}
                  </div>
                  <div className="tabular-nums text-xs text-slate-600">
                    {fmtBytes(file.size)}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setFile(null);
                  if (fileInputRef.current) fileInputRef.current.value = "";
                }}
                aria-label="Remove selected file"
                className="rounded-lg p-1.5 text-slate-500 transition-colors hover:bg-white hover:text-slate-900"
              >
                <XIcon width={16} height={16} />
              </button>
            </div>
          )}

          <div className="flex flex-wrap items-end gap-3">
            <div>
              <label
                htmlFor="upload-branch"
                className="mb-1 block text-xs font-medium text-slate-600"
              >
                Branch label
              </label>
              <input
                id="upload-branch"
                value={uploadBranch}
                onChange={(e) => setUploadBranch(e.target.value)}
                placeholder="main"
                className="w-44 rounded-lg border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 transition-[border-color,box-shadow] duration-150 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/15"
              />
            </div>
            <button
              type="submit"
              disabled={busy || !file}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white transition-[transform,background-color] duration-150 ease-out-quint hover:bg-slate-800 active:scale-[0.97] disabled:cursor-not-allowed disabled:opacity-45"
            >
              <UploadIcon width={15} height={15} />
              {busyMode === "upload" ? "Uploading…" : "Upload & audit"}
            </button>
          </div>
          <p className="text-xs text-slate-500">
            Maximum archive size is controlled by backend settings MAX_UPLOAD_MB and MAX_REPO_SIZE_MB.
          </p>
        </form>
      </Card>

      <Card>
        <div className="mb-3 flex items-center gap-2">
          <GitBranchIcon width={16} height={16} className="text-teal-700" />
          <SectionTitle className="mb-0">GitHub or Git URL</SectionTitle>
        </div>

        <form onSubmit={submitUrl} className="space-y-4">
          <div>
            <label
              htmlFor="git-url"
              className="mb-1 block text-xs font-medium text-slate-600"
            >
              Repository URL
            </label>
            <input
              id="git-url"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/org/repo.git"
              className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 font-mono text-sm text-slate-900 placeholder:text-slate-400 transition-[border-color,box-shadow] duration-150 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/15"
            />
          </div>

          <div className="flex flex-wrap items-end gap-3">
            <div>
              <label
                htmlFor="git-branch"
                className="mb-1 block text-xs font-medium text-slate-600"
              >
                Branch (optional)
              </label>
              <input
                id="git-branch"
                value={gitBranch}
                onChange={(e) => setGitBranch(e.target.value)}
                placeholder="auto (default branch)"
                className="w-48 rounded-lg border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 transition-[border-color,box-shadow] duration-150 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/15"
              />
            </div>
            <button
              type="submit"
              disabled={busy || !repoUrl.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-teal-700 px-4 py-2 text-sm font-medium text-white transition-[transform,background-color] duration-150 ease-out-quint hover:bg-teal-800 active:scale-[0.97] disabled:cursor-not-allowed disabled:opacity-45"
            >
              <GitBranchIcon width={15} height={15} />
              {busyMode === "git" ? "Starting…" : "Clone & audit"}
            </button>
          </div>
        </form>
      </Card>
    </div>
  );
}
