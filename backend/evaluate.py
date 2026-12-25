"""Evaluation mode CLI: compares the proposed pipeline against baselines.

Usage:
    python evaluate.py [--bench vulnapp] [--mode all|static,llm_triage,proposed]
                       [--out ../../reports/evaluation/<id>.md]

Runs each selected baseline over each benchmark, scores against the curated
ground truth, and writes a markdown + JSON report plus a SEC-bench-format
valuation file.

NOTE: `proposed` runs the full sandboxed regression/verification pass, which
creates per-finding workspaces and takes several minutes on the local venv
fallback. `static` and `llm_triage` are fast.
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean

# The evaluation CLI is a trusted, local-only entry point: it audits benchmark
# directories directly on disk. Enable local repo paths BEFORE settings are
# first loaded (get_settings() is cached).
os.environ["ALLOW_LOCAL_REPO_PATHS"] = "1"

from app.database import SessionLocal, init_db
from app.evaluation.benchmark import discover_benchmarks
from app.evaluation.runner import run_benchmark, summarize
from app.evaluation.secbench_adapter import export_valuation, load_secbench_manifest

ALL_MODES = ["static", "llm_triage", "proposed"]
OUT_DIR = Path(__file__).resolve().parent.parent / "storage" / "results" / "evaluation"


def _fmt(x) -> str:
    if isinstance(x, float):
        return f"{x:0.3f}"
    return str(x)


def render_markdown(reports: list[dict], summaries: list[dict]) -> str:
    lines = ["# Evaluation Report\n"]
    stamps = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines.append(f"_generated {stamps}_\n")

    for summary in summaries:
        bench = summary["benchmark"]
        lines.append(f"## Benchmark `{bench}`\n")
        lines.append("| mode | precision | recall | F1 | FPR | TP | FP | FN | TN | llm_calls |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|")
        for mode, m in summary["modes"].items():
            lines.append(
                f"| {mode} | {_fmt(m['precision'])} | {_fmt(m['recall'])} | {_fmt(m['f1'])} | "
                f"{_fmt(m['fpr'])} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} | {m.get('llm_calls', 0)} |"
            )
        lines.append("")
        if "proposed" in summary["modes"]:
            p = summary["modes"]["proposed"]
            lines.append(f"- Proposed pipeline: score **{p.get('security_score')}**, patch claims "
                         f"**{p.get('patch_claims')}**, patches verified in sandbox **{p.get('verified_patches')}**\n")
        lines.append("### Detail per item\n")
        for mode in summary["modes"]:
            m = summary["modes"][mode]
            lines.append(f"**{mode}** — missed: {', '.join(map(str, m.get('fn_set', []))) or 'none'}; "
                         f"false positives: {', '.join(map(str, m.get('fp_set', []))) or 'none'}\n")

    # Cross-mode macro averages
    lines.append("## Macro averages\n")
    lines.append("| mode | precision | recall | F1 | FPR |")
    lines.append("|---|---|---|---|---|")
    for mode in ALL_MODES:
        vals = [s["modes"][mode] for s in summaries if mode in s["modes"]]
        if not vals:
            continue
        lines.append(
            f"| {mode} | {_fmt(mean(v['precision'] for v in vals))} | {_fmt(mean(v['recall'] for v in vals))} | "
            f"{_fmt(mean(v['f1'] for v in vals))} | {_fmt(mean(v['fpr'] for v in vals))} |"
        )
    lines.append("")
    lines.append("## Interpretation\n")
    lines.append(
        "- `static` claims every scanner hit: maximal recall, precision set by the scanner's over-generation.\n"
        "- `llm_triage` filters candidates with an LLM verdict.<br>\n"
        "- `proposed` is `llm_triage` + deterministic evidence checks + security regression test + "
        "patch-and-sandbox verification, which is the false-positive-reduction research layer.\n"
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="AI Security Auditor — evaluation mode")
    parser.add_argument("--bench", default="", help="benchmark id(s) comma separated; empty = all")
    parser.add_argument("--secbench", default="", help="path to a local SEC-bench JSON/JSONL ground-truth snapshot")
    parser.add_argument("--secbench-repo", default="", help="repo root directory for --secbench (defaults to snapshot parent)")
    parser.add_argument("--mode", default="all", help="comma separated of static,llm_triage,proposed; 'all' default")
    parser.add_argument("--out", default="", help="output md path (default: storage/results/evaluation/<ts>.md)")
    args = parser.parse_args()

    if args.secbench:
        benchers = [load_secbench_manifest(args.secbench, args.secbench_repo or None)]
    else:
        benchers = [b for b in discover_benchmarks()
                    if not args.bench or b["id"] in {s.strip() for s in args.bench.split(",")}]
    if not benchers:
        raise SystemExit(f"no benchmarks found (bench={args.bench!r}); put a benchmark.json under benchmarks/<id>/")

    modes = ALL_MODES if args.mode in ("all", "") else [m.strip() for m in args.mode.split(",")]

    init_db()
    db = SessionLocal()
    try:
        reports: list[dict] = []
        for manifest in benchers:
            print(f"== benchmark {manifest['id']} ({manifest['root']}) modes={modes}")
            report = run_benchmark(manifest, modes, db)
            reports.append(report)

        summaries = [summarize(r) for r in reports]
        md = render_markdown(reports, summaries)

        out_path = Path(args.out) if args.out else OUT_DIR / f"eval_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md)

        json_path = out_path.with_suffix(".json")
        json_path.write_text(json.dumps({"summaries": summaries, "reports": reports}, indent=2, default=str))

        for summary in summaries:
            export_valuation(summary, out_path.parent / f"{summary['benchmark']}_valuation.json")

        print(md)
        print(f"\nWrote {out_path}, {json_path}")
    finally:
        db.close()


if __name__ == "__main__":
    main()