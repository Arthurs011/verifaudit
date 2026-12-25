"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { ApiKeyBox } from "./api-key-box";
import {
  AuditsIcon,
  ChartIcon,
  DashboardIcon,
  MenuIcon,
  PlusIcon,
  ShieldIcon,
  XIcon,
} from "./icons";

const NAV = [
  { href: "/", label: "Dashboard", icon: DashboardIcon, match: (p: string) => p === "/" },
  {
    href: "/audits",
    label: "Audits",
    icon: AuditsIcon,
    match: (p: string) => p === "/audits" || (p.startsWith("/audits/") && p !== "/audits/new"),
  },
  {
    href: "/audits/new",
    label: "New audit",
    icon: PlusIcon,
    match: (p: string) => p === "/audits/new",
  },
  {
    href: "/evaluation",
    label: "Evaluation",
    icon: ChartIcon,
    match: (p: string) => p.startsWith("/evaluation"),
  },
];

export function Sidebar() {
  const pathname = usePathname() || "/";
  const [open, setOpen] = useState(false);

  useEffect(() => {
    setOpen(false);
  }, [pathname]);

  const navContent = (
    <div className="flex h-full flex-col px-3.5 py-5">
      <div className="mb-6 flex items-center justify-between px-1.5">
        <Link href="/" className="group flex items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-slate-900 text-teal-400 transition-transform duration-150 ease-out-quint group-active:scale-[0.95]">
            <ShieldIcon width={17} height={17} />
          </div>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold tracking-tight text-slate-900">
              AI Security Auditor
            </div>
            <div className="text-[11px] text-slate-500">
              Verified taint pipeline
            </div>
          </div>
        </Link>
        <button
          type="button"
          onClick={() => setOpen(false)}
          aria-label="Close navigation menu"
          className="rounded-md p-1.5 text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 lg:hidden"
        >
          <XIcon width={18} height={18} />
        </button>
      </div>

      <nav aria-label="Primary navigation" className="space-y-0.5">
        {NAV.map((item) => {
          const active = item.match(pathname);
          const Icon = item.icon;
          return (
            <Link
              key={item.href}
              href={item.href}
              aria-current={active ? "page" : undefined}
              className={`flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98] ${
                active
                  ? "bg-white text-slate-900 ring-1 ring-slate-200/90"
                  : "text-slate-600 hover:bg-slate-200/60 hover:text-slate-900"
              }`}
            >
              <Icon
                width={16}
                height={16}
                className={active ? "text-teal-700" : "text-slate-400"}
              />
              <span>{item.label}</span>
            </Link>
          );
        })}
      </nav>

      <ApiKeyBox />
    </div>
  );

  return (
    <>
      {/* Mobile top bar */}
      <header className="sticky top-0 z-30 flex items-center justify-between border-b border-slate-200 bg-[#f0f3f6]/95 px-4 py-3 backdrop-blur lg:hidden">
        <Link href="/" className="flex items-center gap-2">
          <div className="flex h-7 w-7 items-center justify-center rounded-md bg-slate-900 text-teal-400">
            <ShieldIcon width={15} height={15} />
          </div>
          <span className="text-sm font-semibold tracking-tight text-slate-900">
            AI Security Auditor
          </span>
        </Link>
        <button
          type="button"
          onClick={() => setOpen(true)}
          aria-label="Open navigation menu"
          className="rounded-lg border border-slate-200 bg-white p-2 text-slate-700 hover:bg-slate-50"
        >
          <MenuIcon width={18} height={18} />
        </button>
      </header>

      {/* Mobile slide-over drawer */}
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div
            className="fixed inset-0 bg-slate-900/35 backdrop-blur-[1px]"
            onClick={() => setOpen(false)}
            aria-hidden="true"
          />
          <aside className="fixed inset-y-0 left-0 z-50 w-64 border-r border-slate-200 bg-[#f0f3f6]">
            {navContent}
          </aside>
        </div>
      )}

      {/* Desktop persistent sidebar */}
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 border-r border-slate-200 bg-[#f0f3f6] lg:block">
        {navContent}
      </aside>
    </>
  );
}
