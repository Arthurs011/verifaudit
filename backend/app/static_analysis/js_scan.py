"""Lightweight static security scanner for JavaScript and TypeScript repos.

Focuses on high-signal, low-noise patterns across `.js`, `.jsx`, `.mjs`, `.cjs`,
`.ts`, and `.tsx` files so mixed or JS/TS-only repositories produce actionable
findings rather than an empty scan. Comments are stripped while preserving line
numbers so documentation examples never trigger false positives.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

JS_EXTENSIONS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"})
EXCLUDE_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".next",
        "dist",
        "build",
        "out",
        "coverage",
        ".turbo",
        ".vercel",
        "__pycache__",
        ".venv",
        "venv",
    }
)

_HTTP_INPUT_RE = re.compile(
    r"\b(?:req\.(?:query|params|body|headers|cookies)|request\.(?:json|formData|nextUrl\.searchParams)|searchParams\.get|useSearchParams|URLSearchParams)\b"
)
_FUNC_DEF_RE = re.compile(
    r"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\("
    r"|(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>"
    r"|(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{"
)
_SKIP_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "function", "return", "constructor"})


@dataclass(frozen=True)
class _Rule:
    id: str
    category: str
    cwe: str
    cwe_name: str
    severity: str
    pattern: re.Pattern[str]
    safe_pattern: re.Pattern[str] | None = None
    default_source: str = ""


_RULES: tuple[_Rule, ...] = (
    _Rule(
        id="js_dangerously_set_inner_html",
        category="xss",
        cwe="CWE-79",
        cwe_name="Cross-Site Scripting",
        severity="high",
        pattern=re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?!['\"]['\"])([^}]+)\}\}"),
        safe_pattern=re.compile(r"DOMPurify\.sanitize\(|sanitizeHtml\(|escapeHtml\("),
        default_source="dynamic HTML prop",
    ),
    _Rule(
        id="js_inner_html_assign",
        category="xss",
        cwe="CWE-79",
        cwe_name="Cross-Site Scripting",
        severity="medium",
        pattern=re.compile(r"\.(?:innerHTML|outerHTML)\s*=\s*(?!['\"][^'\"]*['\"])([^;\n]+)"),
        safe_pattern=re.compile(r"DOMPurify\.sanitize\(|sanitizeHtml\(|escapeHtml\("),
        default_source="dynamic DOM value",
    ),
    _Rule(
        id="js_document_write",
        category="xss",
        cwe="CWE-79",
        cwe_name="Cross-Site Scripting",
        severity="medium",
        pattern=re.compile(r"\bdocument\.write(?:ln)?\(\s*(?!['\"][^'\"]*['\"]\s*\))([^)\n]+)\)"),
        safe_pattern=re.compile(r"DOMPurify\.sanitize\(|sanitizeHtml\("),
        default_source="dynamic HTML expression",
    ),
    _Rule(
        id="js_sql_injection",
        category="sqli",
        cwe="CWE-89",
        cwe_name="SQL Injection",
        severity="critical",
        pattern=re.compile(
            r"\.(?:query|execute|raw)\(\s*(?:"
            r"`[^`]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM)[^`]*\$\{[^`]+`"
            r"|['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM)[^'\"]*['\"]\s*\+\s*[A-Za-z_$]"
            r")",
            re.IGNORECASE,
        ),
        default_source="interpolated SQL input",
    ),
    _Rule(
        id="js_cmdi_exec",
        category="cmdi",
        cwe="CWE-78",
        cwe_name="OS Command Injection",
        severity="critical",
        pattern=re.compile(
            r"\b(?:child_process\.)?(?:exec|execSync)\(\s*(?:"
            r"`[^`]*\$\{[^`]+`"
            r"|['\"][^'\"]*['\"]\s*\+\s*[A-Za-z_$]"
            r"|[A-Za-z_$][\w$.]*\s*(?:,|\))"
            r")"
        ),
        default_source="dynamic shell command",
    ),
    _Rule(
        id="js_cmdi_spawn_shell",
        category="cmdi",
        cwe="CWE-78",
        cwe_name="OS Command Injection",
        severity="critical",
        pattern=re.compile(
            r"\b(?:child_process\.)?(?:spawn|spawnSync|execFile|execFileSync)\([^;\n]*shell\s*:\s*true",
            re.DOTALL,
        ),
        default_source="spawn with shell: true",
    ),
    _Rule(
        id="js_path_traversal",
        category="path_traversal",
        cwe="CWE-22",
        cwe_name="Path Traversal",
        severity="high",
        pattern=re.compile(
            r"\b(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|createReadStream)|res\.(?:sendFile|download))\("
            r"[^;\n]*(?:req\.(?:query|params|body)|params\.|searchParams\.get|path\.(?:join|resolve)\([^)\n]*(?:req\.|params\.|query\.))",
        ),
        safe_pattern=re.compile(r"path\.basename\("),
        default_source="user-supplied path",
    ),
    _Rule(
        id="js_eval_injection",
        category="code_injection",
        cwe="CWE-94",
        cwe_name="Code Injection",
        severity="high",
        pattern=re.compile(
            r"(?<![.\w$])(?:eval|new\s+Function)\(\s*(?!['\"][^'\"]*['\"]\s*\))([^)\n]+)\)"
        ),
        default_source="dynamic code expression",
    ),
    _Rule(
        id="js_secret_aws_key",
        category="hardcoded_secret",
        cwe="CWE-798",
        cwe_name="Hardcoded Credentials",
        severity="high",
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        default_source="hardcoded AWS access key",
    ),
    _Rule(
        id="js_secret_github_token",
        category="hardcoded_secret",
        cwe="CWE-798",
        cwe_name="Hardcoded Credentials",
        severity="high",
        pattern=re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        default_source="hardcoded GitHub token",
    ),
    _Rule(
        id="js_secret_api_key",
        category="hardcoded_secret",
        cwe="CWE-798",
        cwe_name="Hardcoded Credentials",
        severity="high",
        pattern=re.compile(r"\bsk-(?:proj-|ant-|live_)[A-Za-z0-9_-]{20,}\b"),
        default_source="hardcoded API key",
    ),
    _Rule(
        id="js_secret_private_key",
        category="hardcoded_secret",
        cwe="CWE-798",
        cwe_name="Hardcoded Credentials",
        severity="critical",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        default_source="hardcoded private key",
    ),
)


def _strip_comments_preserve_lines(source: str) -> str:
    """Replace JS/TS comments with spaces while keeping newlines intact."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_str: str | None = None
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n and not (source[i] == "*" and i + 1 < n and source[i + 1] == "/"):
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_excluded(path: Path) -> bool:
    if any(part in EXCLUDE_DIRS for part in path.parts):
        return True
    name = path.name.lower()
    if name.endswith(".d.ts") or name.endswith(".min.js"):
        return True
    return False


def _snippet(lines: list[str], line_no: int, span: int = 2) -> str:
    start = max(0, line_no - 1 - span)
    end = min(len(lines), line_no + span)
    return "\n".join(lines[start:end])


def _enclosing_func(lines: list[str], line_no: int) -> str:
    for idx in range(line_no - 1, max(-1, line_no - 80), -1):
        m = _FUNC_DEF_RE.search(lines[idx])
        if not m:
            continue
        name = next((g for g in m.groups() if g), "")
        if name and name not in _SKIP_KEYWORDS:
            return name
    return "<module>"


def _nearby_source(lines: list[str], line_no: int) -> tuple[str, int] | None:
    start = max(0, line_no - 25)
    for idx in range(line_no - 1, start - 1, -1):
        m = _HTTP_INPUT_RE.search(lines[idx])
        if m:
            return lines[idx].strip(), idx + 1
    return None


def _mask_secret(line: str) -> str:
    def _redact(m: re.Match[str]) -> str:
        tok = m.group(0)
        if len(tok) <= 10:
            return "***"
        return f"{tok[:6]}...{tok[-4:]}"

    return re.sub(
        r"(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|sk-(?:proj-|ant-|live_)[A-Za-z0-9_-]{20,})",
        _redact,
        line,
    )


def discover_js_ts_files(root: Path) -> list[Path]:
    root = Path(root).resolve()
    files: list[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if p.suffix.lower() not in JS_EXTENSIONS:
            continue
        if _is_excluded(p.relative_to(root)):
            continue
        files.append(p)
    return files


def scan_js_ts_repo(root: Path) -> tuple[list[str], list[dict]]:
    """Scan JS/TS files under `root`, returning (relative_paths, candidates)."""
    root = Path(root).resolve()
    files = discover_js_ts_files(root)
    rel_paths = [str(p.relative_to(root)) for p in files]
    candidates: list[dict] = []
    seen: set[tuple[str, str, int]] = set()

    for p, rel in zip(files, rel_paths):
        try:
            raw = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if len(raw) > 512_000:
            continue
        lines = raw.splitlines()
        cleaned = _strip_comments_preserve_lines(raw)
        clean_lines = cleaned.splitlines()

        for rule in _RULES:
            for m in rule.pattern.finditer(cleaned):
                line_no = cleaned.count("\n", 0, m.start()) + 1
                line_text = clean_lines[line_no - 1] if 0 < line_no <= len(clean_lines) else ""
                if rule.safe_pattern and rule.safe_pattern.search(line_text):
                    continue
                key = (rule.id, rel, line_no)
                if key in seen:
                    continue
                seen.add(key)

                orig_line = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""
                sink_line = _mask_secret(orig_line) if rule.category == "hardcoded_secret" else orig_line
                sink_snip = _mask_secret(_snippet(lines, line_no)) if rule.category == "hardcoded_secret" else _snippet(lines, line_no)
                nearby = _nearby_source(clean_lines, line_no) if rule.category != "hardcoded_secret" else None
                source_expr = nearby[0] if nearby else rule.default_source
                source_line = nearby[1] if nearby else line_no
                source_snip = _mask_secret(lines[source_line - 1].strip()) if (rule.category == "hardcoded_secret" and 0 < source_line <= len(lines)) else (lines[source_line - 1].strip() if 0 < source_line <= len(lines) else "")

                func = _enclosing_func(lines, line_no)
                candidates.append(
                    {
                        "category": rule.category,
                        "cwe": rule.cwe,
                        "cwe_name": rule.cwe_name,
                        "severity": rule.severity,
                        "file": rel,
                        "func": func,
                        "target_func": func,
                        "line": line_no,
                        "source_expr": source_expr,
                        "sink_expr": sink_line[:300],
                        "source_snippet": source_snip[:400],
                        "sink_snippet": sink_snip[:1000],
                        "path_repr": f"{source_expr} → {sink_line[:160]}",
                        "sanitized": False,
                        "cross_function": False,
                        "checks": {
                            "language": "js_ts",
                            "rule_id": rule.id,
                            "user_input": bool(nearby),
                            "parameterized": False,
                            "shell_flag": "shell" in rule.id,
                        },
                        "evidence": {"language": "js_ts", "rule_id": rule.id, "source_line": source_line},
                    }
                )
    return rel_paths, candidates
