"""Stage 5: Evidence Verification.

Deterministic, rule-based checks over the static candidate plus the LLM
verdict. Produces a classification:

    CONFIRMED       every check passes (and, when dynamic verification runs,
                    the security regression test reproduces the behavior)
    LIKELY          source is user-controlled, sink reached, no sanitizer
    POSSIBLE        static-only / weak source control evidence
    FALSE_POSITIVE  reasoner or checks determined it is not exploitable

The goal of this stage is exactly the research contribution of the project:
cutting false positives produced by static-only (or LLM-only) detection.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..agents.security_reasoner import ReasonerVerdict
from ..repository.analyzer import RepoIndex


@dataclass
class EvidenceResult:
    classification: str = "possible"
    rationale: str = ""
    checks: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"classification": self.classification, "rationale": self.rationale, "checks": self.checks}


HTTP_SOURCE_RE = re.compile(r"request\.(args|form|json|values|headers|cookies|params|files)|flask\.request")
HANDLER_FUNC_RE = re.compile(r"(index|get|post|delete|put|view|handle|login|search|download|run|echo)\b", re.I)


def _check_user_control(source_expr: str) -> tuple[bool, str]:
    ok = bool(HTTP_SOURCE_RE.search(source_expr))
    return ok, "source expression is HTTP request data (user-controlled)" if ok else "source not obviously request-derived"


def _check_no_sanitization(candidate: dict) -> tuple[bool, str]:
    checks = candidate.get("checks", {})
    if checks.get("parameterized"):
        return False, "SQL is parameterized (placeholder present) — not injectable"
    if checks.get("shell_flag") is False and "subprocess" in candidate.get("sink_expr", ""):
        return False, "subprocess invoked with an argument list (no shell)"
    if candidate.get("sanitized"):
        return False, "sanitizer applied to the tainted variable before the sink"
    return True, "no sanitizer/parameterization detected on the tainted path"


def _check_ctx_is_web(candidate: dict, index: RepoIndex) -> tuple[bool, str]:
    fn = index.function_index.get(candidate.get("func", ""), {})
    src = fn.get("source", "")
    if HTTP_SOURCE_RE.search(src) or HANDLER_FUNC_RE.search(candidate.get("func", "")):
        return True, "function reads HTTP input or names an HTTP handler"
    return False, "no HTTP context found; candidate may need an external caller"


def verify_candidate(
    candidate: dict,
    verdict: ReasonerVerdict,
    index: RepoIndex,
    dynamic_ok: bool | None = None,
) -> EvidenceResult:
    checks: dict[str, dict] = {}
    for name, fn in (
        ("user_input_control", _check_user_control(candidate.get("source_expr", ""))),
        ("no_sanitization", _check_no_sanitization(candidate)),
        ("web_context", _check_ctx_is_web(candidate, index)),
    ):
        ok, msg = fn
        checks[name] = {"pass": ok, "note": msg}

    if verdict.is_vulnerable and checks["user_input_control"]["pass"] and checks["no_sanitization"]["pass"]:
        if dynamic_ok is True:
            classification = "confirmed"
        else:
            classification = "likely"
    elif verdict.is_vulnerable:
        classification = "possible"
    else:
        classification = "false_positive"

    rationale = verdict.reason or "; ".join(
        f"{k} {'ok' if v['pass'] else 'fail'}" for k, v in checks.items()
    )
    if dynamic_ok is True:
        rationale += " [dynamic security test reproduced the behavior]"
    elif dynamic_ok is False:
        rationale += " [dynamic security test could NOT reproduce the behavior]"

    return EvidenceResult(classification=classification, rationale=rationale, checks=checks)


def classify_final(evidence: EvidenceResult, dynamic_ok: bool | None) -> str:
    if evidence.classification != "false_positive" and dynamic_ok is True:
        return "confirmed"
    if evidence.classification != "false_positive" and dynamic_ok is False:
        return "false_positive"
    return evidence.classification