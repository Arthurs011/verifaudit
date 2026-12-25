"use client";

import { useMemo } from "react";
import type { SourceSinkPath } from "@/lib/api";
import { ArrowRightIcon } from "./icons";
import { Card } from "./ui";

interface GraphNode {
  id: string;
  label?: string;
  kind?: string;
  name?: string;
}

interface GraphEdge {
  source: string;
  target: string;
  label?: string;
}

function parseChain(pathRepr: string): string[] {
  return pathRepr
    .split(/\s*(?:->|→)\s*/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function kindOf(part: string): "source" | "sink" | "path" {
  const lower = part.toLowerCase();
  if (/(params|args|form|input|request|cookie|header|values)/.test(lower)) return "source";
  if (/(execute|system|open|popen|subprocess|render|return|send|compile|call)/.test(lower))
    return "sink";
  return "path";
}

const KIND_STYLE: Record<string, { box: string; tag: string; label: string }> = {
  source: {
    box: "border-emerald-200 bg-emerald-50/70 text-emerald-950",
    tag: "text-emerald-700",
    label: "Source",
  },
  sink: {
    box: "border-rose-200 bg-rose-50/70 text-rose-950",
    tag: "text-rose-700",
    label: "Sink",
  },
  path: {
    box: "border-slate-200 bg-slate-50 text-slate-900",
    tag: "text-slate-500",
    label: "Propagation",
  },
};

function ChainView({ path }: { path: SourceSinkPath }) {
  const steps = useMemo(() => parseChain(path.path_repr), [path.path_repr]);
  if (steps.length === 0) {
    return (
      <div className="text-sm text-slate-500">
        No source-to-sink path recorded for this candidate.
      </div>
    );
  }
  return (
    <div className="flex flex-wrap items-stretch gap-2.5">
      {steps.map((step, i) => {
        const k = kindOf(step);
        const s = KIND_STYLE[k];
        return (
          <div key={i} className="flex items-center gap-2.5">
            <div className={`max-w-full rounded-lg border px-3 py-2 ${s.box}`}>
              <div className={`text-[11px] font-semibold uppercase tracking-wide ${s.tag}`}>
                {s.label}
              </div>
              <div className="mt-0.5 break-all font-mono text-xs">{step}</div>
            </div>
            {i < steps.length - 1 && (
              <ArrowRightIcon width={15} height={15} className="shrink-0 text-slate-400" />
            )}
          </div>
        );
      })}
    </div>
  );
}

function layoutNodes(nodes: GraphNode[], edges: GraphEdge[]) {
  const indegree: Record<string, number> = {};
  const adj: Record<string, string[]> = {};
  for (const n of nodes) {
    adj[n.id] = [];
    indegree[n.id] = 0;
  }
  for (const e of edges) {
    (adj[e.source] ||= []).push(e.target);
    indegree[e.target] = (indegree[e.target] ?? 0) + 1;
  }
  const depth: Record<string, number> = {};
  let frontier = nodes.filter((n) => indegree[n.id] === 0).map((n) => n.id);
  const seen = new Set<string>();
  let d = 0;
  while (frontier.length) {
    const next: string[] = [];
    for (const id of frontier) {
      seen.add(id);
      depth[id] = d;
      for (const t of adj[id]) if (!seen.has(t)) next.push(t);
    }
    d += 1;
    frontier = [...new Set(next)];
  }
  for (const n of nodes) if (depth[n.id] === undefined) depth[n.id] = d;
  const cols: Record<number, GraphNode[]> = {};
  for (const n of nodes) (cols[depth[n.id]] ||= []).push(n);
  return { depth, cols };
}

function SvgGraph({ nodes, edges }: { nodes: GraphNode[]; edges: GraphEdge[] }) {
  const { cols } = useMemo(() => layoutNodes(nodes, edges), [nodes, edges]);
  const NODE_W = 190;
  const NODE_H = 48;
  const GAP_X = 68;
  const GAP_Y = 52;
  const PAD = 32;
  const W = PAD * 2 + Object.keys(cols).length * (NODE_W + GAP_X) - GAP_X;
  const maxCol = Math.max(1, ...Object.values(cols).map((c) => c.length));
  const H = PAD * 2 + maxCol * (NODE_H + GAP_Y) - GAP_Y;

  const pos: Record<string, { x: number; y: number }> = {};
  for (const [ci, col] of Object.entries(cols)) {
    const c = Number(ci);
    const startY = (H - col.length * (NODE_H + GAP_Y) + GAP_Y) / 2;
    for (const [ri, n] of col.entries()) {
      pos[n.id] = { x: PAD + c * (NODE_W + GAP_X), y: startY + ri * (NODE_H + GAP_Y) };
    }
  }
  const kind = (n: GraphNode) => kindOf(`${n.kind ?? ""} ${n.label ?? n.name ?? ""}`);

  return (
    <div className="overflow-x-auto">
      <svg width="100%" viewBox={`0 0 ${W} ${H}`} className="min-w-[420px]">
        <defs>
          <marker
            id="arrow"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8" />
          </marker>
        </defs>
        {edges.map((e, i) => {
          const a = pos[e.source];
          const b = pos[e.target];
          if (!a || !b) return null;
          const x1 = a.x + NODE_W;
          const y1 = a.y + NODE_H / 2;
          const x2 = b.x;
          const y2 = b.y + NODE_H / 2;
          return (
            <g key={i}>
              <line
                x1={x1}
                y1={y1}
                x2={x2}
                y2={y2}
                stroke="#94a3b8"
                strokeWidth={1.5}
                markerEnd="url(#arrow)"
              />
              {e.label && (
                <text
                  x={(x1 + x2) / 2}
                  y={(y1 + y2) / 2 - 6}
                  fontSize={10}
                  fill="#64748b"
                  textAnchor="middle"
                >
                  {e.label}
                </text>
              )}
            </g>
          );
        })}
        {nodes.map((n) => {
          const p = pos[n.id];
          if (!p) return null;
          const k = kind(n);
          return (
            <g key={n.id}>
              <rect
                x={p.x}
                y={p.y}
                width={NODE_W}
                height={NODE_H}
                rx={8}
                className={
                  k === "source"
                    ? "fill-emerald-50"
                    : k === "sink"
                      ? "fill-rose-50"
                      : "fill-slate-50"
                }
                stroke={k === "source" ? "#6ee7b7" : k === "sink" ? "#fda4af" : "#cbd5e1"}
                strokeWidth={1.25}
              />
              <text x={p.x + 10} y={p.y + 18} fontSize={10.5} fontWeight={600} fill="#0f172a">
                {(n.kind ?? "node").slice(0, 14)}
              </text>
              <text x={p.x + 10} y={p.y + 35} fontSize={10} fill="#334155">
                {(n.label ?? n.name ?? n.id).slice(0, 30)}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export function SourceSinkView({ paths }: { paths: SourceSinkPath[] }) {
  return (
    <Card>
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold text-slate-900">Source to sink flow</h2>
        <span className="tabular-nums text-xs text-slate-500">
          {paths.length} {paths.length === 1 ? "path" : "paths"}
        </span>
      </div>
      {paths.length === 0 ? (
        <div className="text-sm text-slate-500">No path recorded.</div>
      ) : (
        <div className="space-y-4">
          {paths.map((p) => {
            const hasGraph = Array.isArray(p.nodes) && p.nodes.length > 0;
            return (
              <div key={p.id}>
                {hasGraph ? (
                  <SvgGraph nodes={p.nodes as GraphNode[]} edges={p.edges as GraphEdge[]} />
                ) : (
                  <ChainView path={p} />
                )}
              </div>
            );
          })}
        </div>
      )}
    </Card>
  );
}
