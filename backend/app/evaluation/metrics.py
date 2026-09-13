"""Baseline comparison metrics for the research evaluation.

Definitions (per benchmark):

    candidates   the scanner's false-positive-laden search space
    claims       what the tested system flags as vulnerable
    ground_truth the curated set of real vulnerabilities

    TP  claimed and in ground truth
    FP  claimed but NOT in ground truth
    FN  in ground truth but not claimed
    TN  a candidate that was dismissed and is NOT in ground truth

    precision     TP / (TP + FP)
    recall        TP / (TP + FN)
    F1            2 * P * R / (P + R)
    FPR           FP / (FP + TN)   -- fraction of dismissed fake findings that leaked through
    localization  fraction of ground-truth items for which the system claimed the
                  exact same file+function (correct place, category may differ)

The universe is the candidate set, so systems that flag everything (the
static baseline) report recall 1.0 and precision that reflects the scanner's
over-generation; the verification layer separates the two.
"""

from __future__ import annotations

from typing import Iterable


def evaluate_performance(
    candidates: Iterable[tuple[str, str, str]],
    claims: Iterable[tuple[str, str, str]],
    ground_truth: Iterable[tuple[str, str, str]],
) -> dict:
    cand = set(candidates)
    gt = set(ground_truth)
    claimed = set(claims)

    tp = claimed & gt
    fp = claimed - gt
    fn = gt - claimed
    dismissed = cand - claimed
    tn = dismissed - gt

    n = lambda x: len(x)  # noqa: E731
    precision = n(tp) / (n(tp) + n(fp)) if (n(tp) + n(fp)) else 0.0
    recall = n(tp) / (n(tp) + n(fn)) if (n(tp) + n(fn)) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = n(fp) / (n(fp) + n(tn)) if (n(fp) + n(tn)) else 0.0

    gt_funcs = {(f, fn_) for f, fn_, _ in gt}
    found_place = sum(
        1 for f, fn_ in gt_funcs if any(cf == f and cfn == fn_ for cf, cfn, _ in claimed)
    )
    localization = found_place / len(gt_funcs) if gt_funcs else 0.0

    return {
        "candidates": n(cand),
        "claims": n(claimed),
        "ground_truth": n(gt),
        "tp": n(tp),
        "fp": n(fp),
        "fn": n(fn),
        "tn": n(tn),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "loc_sub": localization,
        "tp_set": sorted(tp),
        "fp_set": sorted(fp),
        "fn_set": sorted(fn),
    }


def macro_average(results: list[dict]) -> dict:
    keys = ("precision", "recall", "f1", "fpr")
    agg = {k: sum(r[k] for r in results) / len(results) for k in keys} if results else {}
    agg["tp"] = sum(r["tp"] for r in results)
    agg["fp"] = sum(r["fp"] for r in results)
    agg["fn"] = sum(r["fn"] for r in results)
    agg["tn"] = sum(r["tn"] for r in results)
    return agg