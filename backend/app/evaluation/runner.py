"""Evaluation runner: execute the three baselines over a benchmark.

    static       static scan candidates are all claimed (no triage, no verify)
    llm_triage   LLM reasoner filters candidates; survivors are claimed
    proposed     the full pipeline: reasoner + evidence + deterministic
                 regression test + patch + sandbox verification

All three share the same upstream candidate set, so the delta between
`static`→`llm_triage`→`proposed` isolates the contribution of the triage and
verification layers to precision (false-positive reduction).
"""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from ..agents.llm import LLMClient
from ..agents.security_reasoner import reason_over_candidate
from ..audit import run_audit
from ..database import init_db
from ..models import Audit
from ..repository.analyzer import scan_repo
from ..static_analysis.js_scan import scan_js_ts_repo
from ..static_analysis.run import run_static_scan
from .benchmark import candidate_tuple, ground_truth_tuples


def _scan(manifest: dict) -> tuple:
    index = scan_repo(manifest["root"])
    static = run_static_scan(index)
    py_candidates = static.get("candidates", [])
    _, js_candidates = scan_js_ts_repo(manifest["root"])
    return index, py_candidates + js_candidates


def collect_static(manifest: dict) -> dict:
    _, candidates = _scan(manifest)
    predictions = [
        {"file": c.get("file", ""), "func": c.get("func", "") or c.get("target_func", ""),
         "category": c.get("category", ""), "cwe": c.get("cwe", ""), "status": "claimed"}
        for c in candidates
    ]
    return {"mode": "static", "llm_calls": 0, "predictions": predictions}


def collect_llm_triage(manifest: dict) -> dict:
    index, candidates = _scan(manifest)
    client = LLMClient()
    predictions = []
    kept = 0
    for c in candidates:
        verdict = reason_over_candidate(c, index, client)
        if verdict.is_vulnerable:
            kept += 1
            predictions.append(
                {"file": c.get("file", ""), "func": c.get("func", "") or c.get("target_func", ""),
                 "category": c.get("category", ""), "cwe": verdict.cwe or c.get("cwe", ""), "status": "claimed"})
        else:
            predictions.append(
                {"file": c.get("file", ""), "func": c.get("func", "") or c.get("target_func", ""),
                 "category": c.get("category", ""), "cwe": c.get("cwe", ""), "status": "dismissed",
                 "reason": verdict.reason})
    return {"mode": "llm_triage", "llm_calls": len(candidates),
            "reasoned_candidates": len(candidates), "kept": kept, "predictions": predictions}


def collect_proposed(manifest: dict, db: Session) -> dict:
    init_db()
    audit = Audit(
        id=uuid.uuid4().hex,
        name=f"eval-{manifest['id']}-{uuid.uuid4().hex[:6]}",
        repo_url=str(manifest["root"]),
        repo_branch="main",
        repo_path="",
    )
    db.add(audit)
    db.commit()
    run_audit(audit, db, str(manifest["root"]), "main")
    db.refresh(audit)
    predictions = []
    patch_claims = 0
    verified_patches = 0
    for f in sorted(audit.findings, key=lambda x: (x.category, x.affected_function)):
        claimed = f.verification_status.value in ("confirmed", "likely")
        predictions.append({
            "file": f.affected_file or "",
            "func": f.affected_function or "",
            "category": f.category or "",
            "cwe": f.cwe or "",
            "status": "claimed" if claimed else f.verification_status.value,
            "patch": f.has_patch,
            "patch_verified": f.patch_verified,
        })
        if claimed and f.has_patch:
            patch_claims += 1
        if claimed and f.patch_verified:
            verified_patches += 1
    return {
        "mode": "proposed",
        "llm_calls": len(audit.findings),
        "audit_id": audit.id,
        "audit_status": audit.status.value,
        "security_score": audit.security_score,
        "predictions": predictions,
        "patch_claims": patch_claims,
        "verified_patches": verified_patches,
        "report_path": audit.report_path,
    }


def run_benchmark(manifest: dict, modes: list[str], db: Session) -> dict:
    index, candidates = _scan(manifest)
    gt = ground_truth_tuples(manifest)
    cand_set = {candidate_tuple(c) for c in candidates} - {("", "", "")}
    gt = {t for t in gt if t[0] and t[1] and t[2]}

    results = {"benchmark": manifest.get("id"), "repo": str(manifest["root"]),
               "ground_truth": sorted(gt), "candidates": sorted(cand_set), "modes": {}}

    if "static" in modes:
        col = collect_static(manifest)
        results["modes"]["static"] = col
    if "llm_triage" in modes:
        col = collect_llm_triage(manifest)
        results["modes"]["llm_triage"] = col
    if "proposed" in modes:
        col = collect_proposed(manifest, db)
        results["modes"]["proposed"] = col
    return results


def summarize(results: dict) -> dict:
    from .metrics import evaluate_performance

    gt = set(tuple(x) for x in results["ground_truth"])
    cand = set(tuple(x) for x in results["candidates"])
    out = {"benchmark": results["benchmark"], "modes": {}}
    for mode, col in results["modes"].items():
        claims = {tuple((p["file"], p["func"], p["category"])) for p in col["predictions"] if p["status"] == "claimed"}
        per = evaluate_performance(cand, claims, gt)
        cat = dict(col)
        cat.pop("predictions", None)
        out["modes"][mode] = per
        out["modes"][mode].update(cat)
    return out