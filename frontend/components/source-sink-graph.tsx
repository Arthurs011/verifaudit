"use client";

import { useMemo } from "react";
import type { SourceSinkPath } from "@/lib/api";
import { Card } from "@/components/ui";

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
    .split(/\s*->\s*/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function kindOf(part: string): "source" | "sink" | "path" {
  const lower = part.toLowerCase();
  if (/(params|args|form|input|request|cookie|header)/.test(lower)) return "source";
  if (/(execute|system|open|popen|subprocess|render|return|send|compile|call)/.test(lower)) return "sink";
  return "path";
}

const KIND_COLOR: Record<string, string> = {
  source: "border-emerald-400 bg-emerald-50",
  sink: "border-red-400 bg-red-50",
  path: "border-slate-300 bg-white",
};

function ChainView({ path }: { path: SourceSinkPath }) {
  const steps = useMemo(() => parseChain(path.path_repr), [path.path_repr]);
  if (steps.length === 0) {
    return <div className="text-sm text-slate-400">No source→sink path recorded for this candidate.</div>;
  }
  return (
    <div className="flex flex-wrap items-center gap-2">
      {steps.map((step, i) => (
        <div key={i} className="flex items-center gap-2">
          <span
            className={`rounded-md border px-3 py-1.5 font-mono text-xs ${KIND_COLOR[kindOf(step)]}`}
            title={step}
          >
            {step}
          </span>
          {i < steps.length - 1 && <span className="text-slate-400">→</span>}
        </div>
      ))}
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
    // de-dupe next
    frontier = [...new Set(next)];
  }
  for (const n of nodes) if (depth[n.id] === undefined) depth[n.id] = d;
  const cols: Record<number, GraphNode[]> = {};
  for (const n of nodes) (cols[depth[n.id]] ||= []).push(n);
  return { depth, cols };
}

function SvgGraph({ nodes, edges }: { nodes: GraphNode[]; edges: GraphEdge[] }) {
  const { cols } = useMemo(() => layoutNodes(nodes, edges), [nodes, edges]);
  const NODE_W = 180;
  const NODE_H = 44;
  const GAP_X = 70;
  const GAP_Y = 56;
  const PAD = 40;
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
    <svg width="100%" viewBox={`0 0 ${W} ${H}`} className="w-full">
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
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
            <line x1={x1} y1={y1} x2={x2} y2={y2} stroke="#94a3b8" strokeWidth={1.5} markerEnd="url(#arrow)" />
            {e.label && (
              <text x={(x1 + x2) / 2} y={(y1 + y2) / 2 - 6} fontSize={10} fill="#64748b" textAnchor="middle">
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
              className={k === "source" ? "fill-emerald-50" : k === "sink" ? "fill-red-50" : "fill-white"}
              stroke={k === "source" ? "#34d399" : k === "sink" ? "#f87171" : "#cbd5e1"}
              strokeWidth={1.5}
            />
            <text x={p.x + 8} y={p.y + 17} fontSize={11} fontWeight={600} fill="#0f172a">
              {(n.kind ?? "node").slice(0, 12)}
            </text>
            <text x={p.x + 8} y={p.y + 33} fontSize={10} fill="#334155" className="truncate">
              {(n.label ?? n.name ?? n.id).slice(0, 32)}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export function SourceSinkView({ paths }: { paths: SourceSinkPath[] }) {
  return (
    <Card>
      <div className="mb-3 text-xs font-medium uppercase tracking-wide text-slate-500">Source → sink</div>
      {paths.length === 0 ? (
        <div className="text-sm text-slate-400">No path recorded.</div>
      ) : (
        paths.map((p) => {
          const hasGraph = Array.isArray(p.nodes) && p.nodes.length > 0;
          return (
            <div key={p.id} className="mb-4 last:mb-0">
              <div className="mb-2 text-xs text-slate-500">path: <span className="font-mono">{p.path_repr}</span></div>
              {hasGraph ? (
                <SvgGraph nodes={p.nodes as GraphNode[]} edges={p.edges as GraphEdge[]} />
              ) : (
                <ChainView path={p} />
              )}
            </div>
          );
        })
      )}
    </Card>
  );
}