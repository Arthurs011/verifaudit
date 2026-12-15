import type { Metadata } from "next";
import Link from "next/link";
import { ApiKeyBox } from "@/components/api-key-box";
import "./globals.css";

export const metadata: Metadata = {
  title: "AI Software Security Auditor",
  description: "Evidence-backed vulnerability scanning with deterministic verification",
};

const NAV = [
  { href: "/", label: "Dashboard" },
  { href: "/audits", label: "Audits" },
  { href: "/audits/new", label: "New audit" },
  { href: "/evaluation", label: "Evaluation" },
];

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <div className="flex min-h-screen">
          <aside className="w-60 shrink-0 border-r border-slate-200 bg-white px-4 py-6">
            <div className="mb-6 px-2">
              <div className="text-sm font-bold tracking-tight text-slate-900">
                AI Security Auditor
              </div>
              <div className="mt-1 text-xs text-slate-500">
                static + LLM + verified
              </div>
            </div>
            <nav className="space-y-1">
              {NAV.map((item) => (
                <Link
                  key={item.href}
                  href={item.href}
                  className="block rounded-md px-2 py-1.5 text-sm text-slate-700 hover:bg-slate-100"
                >
                  {item.label}
                </Link>
              ))}
            </nav>
            <ApiKeyBox />
          </aside>
          <main className="min-w-0 flex-1 px-8 py-8">{children}</main>
        </div>
      </body>
    </html>
  );
}