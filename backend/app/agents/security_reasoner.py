"""Stage 4: LLM Security Reasoner.

IRIS-style false-positive filter: given a static candidate plus the
surrounding code and the source→sink path, the model returns a structured
verdict that separates real vulnerabilities from patterns that merely look
suspicious. No chain-of-thought is exposed — the model returns evidence and
a concise reason only.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..repository.analyzer import RepoIndex
from .llm import LLMClient

SYSTEM_PROMPT = (
    "You are a senior application-security engineer auditing Python source code. "
    "A static scanner emitted a candidate: it thinks user-controlled input reaches "
    "a dangerous sink (execute/open/system/render) without sanitization. "
    "Determine whether this is a real, exploitable vulnerability based ONLY on the "
    "evidence given. Be conservative: if the input is parameterized, whitelisted, "
    "escaped, reached through safe APIs, or otherwise not attacker-controlled, mark "
    "is_vulnerable=false. Never invent attack scenarios that the code does not support. "
    'Respond with STRICT JSON only: {"is_vulnerable": bool, "cwe": str, '
    '"confidence": number 0..1, "reason": str, "evidence": [str], "exploitable": bool}.'
)


@dataclass
class ReasonerVerdict:
    is_vulnerable: bool = False
    cwe: str = ""
    confidence: float = 0.0
    reason: str = ""
    evidence: list[str] = field(default_factory=list)
    exploitable: bool = False
    raw: str = ""

    def to_dict(self) -> dict:
        return {
            "is_vulnerable": self.is_vulnerable,
            "cwe": self.cwe,
            "confidence": self.confidence,
            "reason": self.reason,
            "evidence": self.evidence,
            "exploitable": self.exploitable,
            "raw": self.raw[:2000],
        }


def _build_prompt(candidate: dict, index: RepoIndex) -> str:
    func = candidate.get("func", "")
    cfile = candidate.get("file", "")
    fn = index.function_index.get(func, {})
    src_ctx = fn.get("source", "") or "<function body unavailable>"

    return f"""SECURITY CANDIDATE
Category:      {candidate.get('category')}
CWE:           {candidate.get('cwe')} ({candidate.get('cwe_name')})
Severity:      {candidate.get('severity')}
File:          {cfile}
Function:      {func}

STATIC CHECKS (from the automated scanner, may be imperfect):
{_fmt_checks(candidate.get('checks', {}))}

SOURCE expression (user-controlled per scanner):
{snippet(candidate.get('source_expr', ''), src_ctx, candidate.get('line', 0))}

SINK expression reached by source:
{candidate.get('sink_expr', '')}

PATH taken:
{candidate.get('path_repr', '')}

FUNCTION SOURCE where the sink is reached:
```python
{src_ctx}
```

Decide: is this actually exploitable? Answer with strict JSON."""


def _fmt_checks(checks: dict) -> str:
    if not checks:
        return "none recorded"
    return "\n".join(f"  - {k}: {v}" for k, v in checks.items())


def snippet(expr: str, context: str, line: int) -> str:
    lines = context.splitlines()
    return context if len(lines) <= 6 else "\n".join(lines[max(0, min(line, len(lines)) - 3) : line + 3])


def reason_over_candidate(
    candidate: dict,
    index: RepoIndex,
    client: LLMClient | None = None,
) -> ReasonerVerdict:
    """Ask the model to verdict a single candidate. Never raises on LLM issues."""
    client = client or LLMClient()
    if isinstance(client, LLMClient) and not client.is_configured:
        return ReasonerVerdict(
            is_vulnerable=True,
            cwe=candidate.get("cwe", ""),
            confidence=0.5,
            reason="LLM API key not configured; keeping candidate for deterministic evidence stage",
            evidence=[],
            exploitable=False,
            raw="",
        )
    prompt = _build_prompt(candidate, index)
    try:
        content, _ = client.chat(SYSTEM_PROMPT, prompt, json_mode=True, max_tokens=1200)
    except Exception as exc:  # noqa: BLE001
        return ReasonerVerdict(is_vulnerable=True, cwe=candidate.get("cwe", ""), confidence=0.5,
                               reason=f"reasoner unavailable ({exc}); keeping candidate for evidence stage",
                               evidence=[], exploitable=False, raw="")
    parsed = client.parse_json(content)
    return ReasonerVerdict(
        is_vulnerable=bool(parsed.get("is_vulnerable", True)),
        cwe=parsed.get("cwe") or candidate.get("cwe", ""),
        confidence=float(parsed.get("confidence", 0.5) or 0.5),
        reason=str(parsed.get("reason", "")),
        evidence=[str(e) for e in parsed.get("evidence", [])],
        exploitable=bool(parsed.get("exploitable", False)),
        raw=content,
    )