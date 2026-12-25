"use client";

import { useEffect, useState } from "react";
import { getApiKey, setApiKey } from "@/lib/api";
import { CheckIcon, EyeIcon, EyeOffIcon, KeyIcon } from "./icons";

export function ApiKeyBox() {
  const [key, setKey] = useState("");
  const [savedKey, setSavedKey] = useState("");
  const [visible, setVisible] = useState(false);
  const [feedback, setFeedback] = useState<"saved" | "cleared" | null>(null);

  useEffect(() => {
    const existing = getApiKey();
    setKey(existing);
    setSavedKey(existing);
  }, []);

  function handleSave() {
    const trimmed = key.trim();
    setApiKey(trimmed);
    setSavedKey(trimmed);
    setKey(trimmed);
    setFeedback(trimmed ? "saved" : "cleared");
    setTimeout(() => setFeedback(null), 1800);
  }

  function handleClear() {
    setApiKey("");
    setSavedKey("");
    setKey("");
    setFeedback("cleared");
    setTimeout(() => setFeedback(null), 1800);
  }

  const configured = savedKey.length > 0;

  return (
    <div className="mt-auto border-t border-slate-200/90 pt-4">
      <div className="flex items-center justify-between gap-2 px-1">
        <label
          htmlFor="auditor-api-key"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700"
        >
          <KeyIcon width={13} height={13} className="text-slate-500" />
          API key
        </label>
        <span
          className={`inline-flex items-center gap-1 text-[11px] font-medium ${
            configured ? "text-emerald-700" : "text-slate-500"
          }`}
        >
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              configured ? "bg-emerald-600" : "bg-slate-300"
            }`}
          />
          {configured ? "Active" : "Optional"}
        </span>
      </div>

      <div className="relative mt-2">
        <input
          id="auditor-api-key"
          type={visible ? "text" : "password"}
          value={key}
          onChange={(e) => {
            setKey(e.target.value);
            setFeedback(null);
          }}
          placeholder="x-api-key"
          autoComplete="off"
          className="w-full rounded-lg border border-slate-200 bg-white py-1.5 pl-2.5 pr-8 font-mono text-xs text-slate-900 placeholder:text-slate-400 transition-[border-color,box-shadow] duration-150 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/15"
        />
        <button
          type="button"
          onClick={() => setVisible((v) => !v)}
          aria-label={visible ? "Hide API key" : "Show API key"}
          className="absolute right-1.5 top-1/2 -translate-y-1/2 rounded p-1 text-slate-400 transition-colors hover:text-slate-700"
        >
          {visible ? <EyeOffIcon width={13} height={13} /> : <EyeIcon width={13} height={13} />}
        </button>
      </div>

      <div className="mt-2 flex items-center gap-1.5">
        <button
          type="button"
          onClick={handleSave}
          className="inline-flex flex-1 items-center justify-center gap-1 rounded-lg bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-white transition-[transform,background-color] duration-150 ease-out-quint hover:bg-slate-800 active:scale-[0.97]"
        >
          {feedback === "saved" ? (
            <>
              <CheckIcon width={13} height={13} className="text-emerald-300" />
              Saved
            </>
          ) : (
            "Save key"
          )}
        </button>
        {configured && (
          <button
            type="button"
            onClick={handleClear}
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-600 transition-[transform,background-color,color] duration-150 ease-out-quint hover:bg-slate-50 hover:text-slate-900 active:scale-[0.97]"
          >
            Clear
          </button>
        )}
      </div>

      <p className="mt-2 px-1 text-[11px] leading-relaxed text-slate-500">
        {feedback === "cleared"
          ? "Removed from this browser."
          : "Only required when backend API_KEY is configured."}
      </p>
    </div>
  );
}
