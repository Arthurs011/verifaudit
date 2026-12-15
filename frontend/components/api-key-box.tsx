"use client";
import { useEffect, useState } from "react";
import { getApiKey, setApiKey } from "@/lib/api";

export function ApiKeyBox() {
  const [key, setKey] = useState("");
  const [saved, setSaved] = useState(false);
  useEffect(() => { setKey(getApiKey()); }, []);
  return (
    <div className="mt-6 border-t border-slate-200 pt-4 px-2">
      <label className="block text-xs font-medium text-slate-600">API key (optional)</label>
      <input value={key} onChange={(e)=>{setKey(e.target.value); setSaved(false);}} placeholder="x-api-key" className="mt-1 w-full rounded-md border border-slate-300 px-2 py-1.5 text-xs" />
      <div className="mt-2 flex items-center gap-2">
        <button onClick={()=>{setApiKey(key); setSaved(true);}} className="rounded bg-slate-800 px-2 py-1 text-xs text-white">Save</button>
        {saved && <span className="text-xs text-emerald-600">Saved</span>}
      </div>
      <p className="mt-2 text-[11px] text-slate-500">Needed only when backend <code>API_KEY</code> is set.</p>
    </div>
  );
}
