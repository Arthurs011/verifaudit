"""Curated local benchmark registry.

Each benchmark directory contains a `benchmark.json` manifest plus the
repository source under it. `ground_truth` is a list of:

    {"file": "app.py", "func": "login", "category": "sqli", "cwe": "CWE-89"}

`category` matches the scanner vocabulary (sqli / cmdi / path_traversal / xss).

No network or Docker is required; everything runs against the local copy.
"""

from __future__ import annotations

import json
from pathlib import Path

BENCHMARKS_DIR = Path(__file__).resolve().parent.parent.parent.parent / "benchmarks"


def discover_benchmarks(benchmarks_dir: Path = BENCHMARKS_DIR) -> list[dict]:
    manifests = []
    if not benchmarks_dir.is_dir():
        return manifests
    for manifest_path in sorted(benchmarks_dir.glob("*/benchmark.json")):
        with open(manifest_path) as fh:
            manifest = json.load(fh)
        manifest["root"] = manifest_path.parent
        manifests.append(manifest)
    return manifests


def load_benchmark(bench_id: str, benchmarks_dir: Path = BENCHMARKS_DIR) -> dict:
    manifest_path = benchmarks_dir / bench_id / "benchmark.json"
    with open(manifest_path) as fh:
        manifest = json.load(fh)
    manifest["root"] = manifest_path.parent
    return manifest


def ground_truth_tuples(manifest: dict) -> set[tuple[str, str, str]]:
    """Normalize ground truth into (file, func, category) tuples."""
    gt = set()
    for entry in manifest.get("ground_truth", []):
        file = entry.get("file", "")
        func = entry.get("func", "") or entry.get("function", "")
        category = entry.get("category", "") or entry.get("vuln_type", "")
        if file and func and category:
            gt.add((file.replace("\\", "/"), func, category))
    return gt


def candidate_tuple(candidate: dict) -> tuple[str, str, str]:
    """Normalize a static candidate into the same (file, func, category) shape."""
    file = (candidate.get("file", "") or "").replace("\\", "/")
    func = candidate.get("func", "") or candidate.get("target_func", "") or ""
    category = candidate.get("category", "") or ""
    return (file, func, category)