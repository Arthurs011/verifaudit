"""Stage 3: Repository Security Graph.

A lightweight JSON graph: function/file nodes, call + import edges, plus
annotations (source / sink / sanitizer) derived from the static pass. Later
stages attach verified source→sink paths to this structure.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .analyzer import RepoIndex


@dataclass
class SecurityGraph:
    nodes: list[dict] = field(default_factory=list)
    edges: list[dict] = field(default_factory=list)
    statistics: dict = field(default_factory=dict)
    node_map: dict[str, dict] = field(default_factory=dict)

    def add_node(self, nid: str, label: str, kind: str, **extra) -> str:
        if nid in self.node_map:
            self.node_map[nid].update(extra)
            return nid
        node = {"id": nid, "label": label, "kind": kind, **extra}
        self.node_map[nid] = node
        self.nodes.append(node)
        return nid

    def add_edge(self, src: str, dst: str, kind: str, **extra) -> None:
        self.edges.append({"source": src, "target": dst, "kind": kind, **extra})

    def finalize(self) -> dict:
        self.statistics = {
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "node_types": {k: sum(1 for n in self.nodes if n["kind"] == k) for k in sorted({n["kind"] for n in self.nodes})},
            "edge_relations": {k: sum(1 for e in self.edges if e["kind"] == k) for k in sorted({e["kind"] for e in self.edges})},
        }
        return {"nodes": self.nodes, "edges": self.edges, "statistics": self.statistics}


def build_security_graph(index: RepoIndex) -> SecurityGraph:
    g = SecurityGraph()
    file_nodes: dict[str, str] = {}

    for rel in index.files:
        fid = f"file:{rel}"
        g.add_node(fid, rel, "file", path=rel)
        file_nodes[rel] = fid

    # function nodes + call edges
    for rel, model in index.files.items():
        for qual, fn in model.functions.items():
            nid = f"fn:{rel}::{qual}"
            g.add_node(nid, qual, "function", file=rel, line=fn.line, params=fn.params)
            g.add_edge(file_nodes[rel], nid, "defines")

    # call edges resolved within the repo (best effort by name)
    callee_lookup: dict[str, str] = {}
    for rel, funcs in index.files.items():
        for qual in funcs.functions:
            callee_lookup[qual] = f"fn:{rel}::{qual}"
            callee_lookup[qual.split(".")[-1]] = f"fn:{rel}::{qual}"

    for rel, model in index.files.items():
        for qual, fn in model.functions.items():
            src = f"fn:{rel}::{qual}"
            for call in fn.calls:
                dst_node = callee_lookup.get(call.callee)
                if dst_node and dst_node != src:
                    g.add_edge(src, dst_node, "calls")

    # inter-module import edges (module -> module)
    for rel, model in index.files.items():
        for imp in model.imports:
            target = imp.replace(".", "/")
            for other in index.files:
                if other == rel:
                    continue
                stem = other.rsplit("/", 1)[-1] if "/" in other else other
                if other.replace(".py", "") == target or stem == target or f"{target}.py" in other:
                    g.add_edge(file_nodes[rel], file_nodes[other], "imports")
                    break

    return g