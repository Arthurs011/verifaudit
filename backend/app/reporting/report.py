"""Stage 10: Security report generation (markdown + JSON)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from ..config import REPORT_DIR


def severity_weight(sev: str) -> int:
    return {"critical": 25, "high": 15, "medium": 8, "low": 3}.get(sev, 1)


def compute_score(findings: list[dict], summary: dict) -> int:
    """Base 100; penalize confirmed/likely findings by severity weight."""
    penalty = 0
    for f in findings:
        if f.get("verification_status") in ("confirmed", "likely"):
            penalty += severity_weight(f.get("severity", "low"))
    # cap very noisy unverified candidates so static-only noise cannot zero out a repo
    penalty += min(20, 2 * summary.get("counts", {}).get("possible", 0))
    return max(0, min(100, 100 - penalty))


def build_summary(findings: list[dict]) -> dict:
    counts = {k: 0 for k in ("confirmed", "likely", "possible", "false_positive")}
    by_cat: dict[str, int] = {}
    by_sev = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    patched = verified = 0
    for f in findings:
        vs = f.get("verification_status", "possible")
        counts[vs] = counts.get(vs, 0) + 1
        by_cat[f.get("category", "other")] = by_cat.get(f.get("category", "other"), 0) + 1
        by_sev[f.get("severity", "low")] = by_sev.get(f.get("severity", "low"), 0) + 1
        if f.get("patch_verified"):
            verified += 1
        if f.get("has_patch"):
            patched += 1
    return {
        "counts": {"verified": verified, "patched": patched, **counts},
        "by_category": by_cat,
        "by_severity": by_sev,
    }


def render_markdown(audit_name: str, repo_url: str | None, score: int | None, summary: dict, findings: list[dict]) -> str:
    score_line = (
        f"- **Security Score: {score}/100**"
        if score is not None
        else "- **Security Score: N/A** (no Python or JS/TS source files analyzed)"
    )
    lines = [
        f"# Security Audit Report — {audit_name}",
        "",
        f"- Repository: {repo_url or '(local)'}",
        f"- Generated: {datetime.utcnow().isoformat(timespec='seconds')}Z",
        score_line,
        "",
        "## Executive Summary",
        "",
        f"- Confirmed: {summary['counts'].get('confirmed', 0)}  Likely: {summary['counts'].get('likely', 0)}  "
        f"Possible: {summary['counts'].get('possible', 0)}  False positives: {summary['counts'].get('false_positive', 0)}",
        f"- Findings that include an evidence-grounded fix: {summary['counts'].get('patched', 0)}; "
        f"patches verified by security regression test: {summary['counts'].get('verified', 0)}",
        "",
        "## Findings",
        "",
    ]
    for i, f in enumerate(findings, 1):
        lines += [
            f"### {i}. [{f.get('severity', 'low').upper()}] {f.get('title', 'finding')}",
            "",
            f"- **CWE**: {f.get('cwe')} {f.get('cwe_name', '')}",
            f"- **Category**: {f.get('category')}",
            f"- **Verification status**: {f.get('verification_status')}",
            f"- **Confidence**: {f.get('confidence')}",
            f"- **Affected**: `{f.get('affected_file')}`",
            f"- **Function**: `{f.get('affected_function') or '-'}`",
            "",
        ]
        if f.get("source"):
            lines.append(f"- **Source**: `{f['source']}`")
        if f.get("sink"):
            lines.append(f"- **Sink**: `{f['sink']}`")
        lines += [
            "",
            f"> {f.get('description', '')}",
            "",
        ]
        for sp in f.get("paths", []):
            lines.append(f"  - Path: `{sp.get('path_repr', '')}`")
        if f.get("has_patch"):
            lines += ["", "**Patch**:", "", "```diff", f.get("patch_diff", ""), "```", ""]
        lines.append("---")
        lines.append("")
    lines.append("## Method")
    lines.append("")
    lines.append(
        "Findings were produced by the neurosymbolic pipeline: static source/sink "
        "specification resolution (AST-based, IRIS-inspired), an LLM security reasoner, "
        "deterministic evidence checks, and — where a fix was generated — a dynamic "
        "security regression test in an isolated sandbox. Verification status reflects "
        "evidence: statically-suggested → evidence-supported → dynamically reproduced → "
        "patched & regression-verified. No finding is reported without the evidence "
        "shown above."
    )
    return "\n".join(lines)


def write_report(
    audit_name: str,
    repo_url: str | None,
    score: int | None,
    summary: dict,
    findings: list[dict],
) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    md_path = REPORT_DIR / f"{audit_name}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.md"
    md_path.write_text(render_markdown(audit_name, repo_url, score, summary, findings))
    return md_path