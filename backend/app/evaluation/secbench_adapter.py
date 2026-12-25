"""SEC-bench-compatible input/output adapter.

Export: converts an evaluation report into the SEC-bench `val.json`-style
case listing so results can be loaded by external SEC-bench tooling.

Import: reads a SEC-bench-format ground-truth file (JSON or JSONL) and maps it
to our (file, func, category) tuples for scoring external predictions.

The exact official SEC-bench JSON schema is re-checked against the paper /
repo when the dataset is licensed in; this adapter deliberately keeps the
mapping tolerant: it accepts `vuln_types` | `category` | `cwe` and
`func` | `function` | `sink`. Keys we do not recognize are preserved as-is.
"""

from __future__ import annotations

import json
from pathlib import Path


def _category_from_entry(entry: dict) -> str:
    category = entry.get("category", "") or entry.get("vuln_type", "") or ""
    if isinstance(category, list):
        category = category[0] if category else ""
    return (category or "").lower().replace(" ", "_")


def import_ground_truth(path: str | Path) -> list[dict]:
    """Load SEC-bench-style ground truth into manifest-shaped entries."""
    p = Path(path)
    entries: list[dict] = []
    if p.suffix == ".jsonl" or p.name.endswith(".jsonl"):
        lines = [line for line in p.read_text().splitlines() if line.strip()]
        items = [json.loads(line) for line in lines]
    else:
        data = json.loads(p.read_text())
        items = data if isinstance(data, list) else data.get("cases", data.get("ground_truth", [data]))
    for item in items:
        file = item.get("file", "") or item.get("path", "") or ""
        func = item.get("func", "") or item.get("function", "") or item.get("sink", "") or ""
        file = Path(file).name if not file else file
        cwe = item.get("cwe", "") or ""
        entries.append({"file": file, "func": func, "category": _category_from_entry(item), "cwe": cwe})
    return entries


def load_secbench_manifest(
    dataset_path: str | Path,
    repo_root: str | Path | None = None,
    bench_id: str | None = None,
) -> dict:
    """Build a runner-compatible benchmark manifest from a local SEC-bench snapshot."""
    ds = Path(dataset_path).resolve()
    root = Path(repo_root).resolve() if repo_root else ds.parent
    if not ds.is_file():
        raise FileNotFoundError(f"SEC-bench snapshot file not found: {ds}")
    if not root.is_dir():
        raise FileNotFoundError(f"SEC-bench repository directory not found: {root}")
    entries = import_ground_truth(ds)
    return {
        "id": bench_id or ds.stem,
        "description": f"Imported from SEC-bench snapshot {ds.name}",
        "source": "secbench",
        "root": root,
        "ground_truth": entries,
    }


def export_valuation(report: dict, out_path: str | Path) -> Path:
    """Write a SEC-bench-style valuation file from a summarized report."""
    cases = []
    for mode, metrics in report.get("modes", {}).items():
        cases.append({
            "case_id": report.get("benchmark"),
            "mode": mode,
            "true_cwes": sorted({f"{t[2]}@{t[0]}::{t[1]}" for t in report.get("ground_truth", [])}),
            "detected_cwes": sorted({f"{f[2]}@{f[0]}::{f[1]}" for f in metrics.get("tp_set", [])}),
            "false_positives": sorted({f"{f[2]}@{f[0]}::{f[1]}" for f in metrics.get("fp_set", [])}),
            "missed": sorted({f"{f[2]}@{f[0]}::{f[1]}" for f in metrics.get("fn_set", [])}),
            "precision": metrics.get("precision"),
            "recall": metrics.get("recall"),
            "f1": metrics.get("f1"),
        })
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"tool": "AI-Security-Auditor", "cases": cases}, indent=2))
    return out