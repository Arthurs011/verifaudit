"""Stage 7: Patch generation (deterministic templates first, LLM fallback).

The model produces a replacement for the vulnerable function. We never modify
the user's repository — the patch is stored and applied only to an isolated
workspace copy during verification.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field

from ..repository.analyzer import RepoIndex
from .llm import LLMClient

PATCH_SYSTEM = (
    "You are a security engineer producing minimal, correct fixes. Given a "
    "Python function containing a security vulnerability, return STRICT JSON: "
    '{"after_code": str} — the complete replacement body-level code (the same '
    "function definition header as before, full body), fixing the vulnerability "
    "with the smallest safe change (e.g., parameterized SQL, shlex.quote, "
    "realpath containment checks, html escaping). Keep function signature and "
    "name identical. Do not fix unrelated issues."
)


@dataclass
class Patch:
    diff: str
    before: str
    after: str
    description: str = ""
    imports: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"diff": self.diff, "before": self.before, "after": self.after, "description": self.description}


def build_patch(candidate: dict, index: RepoIndex) -> Patch | None:
    """Deterministic patch template for the common shapes we scan.

    Returns a Patch whose `after` re-indents into the function block; `imports`
    lists any missing stdlib imports that must be added to the file.
    Returns None when the shape is unsupported (caller falls back to LLM).
    """
    func = candidate.get("func", "") or candidate.get("target_func", "")
    file = candidate.get("file", "")
    before = _current_fn_source(index, func, file)
    if not before:
        return None
    category = candidate.get("category", "")
    after, imports, desc = _template_fix(category, before)
    if after is None:
        return None
    diff = "\n".join(
        difflib.unified_diff(before.splitlines(), after.splitlines(), fromfile=file, tofile=file, lineterm="")
    )
    return Patch(diff=diff, before=before, after=after, description=desc, imports=imports)


def _template_fix(category: str, src: str) -> tuple[str | None, list[str], str]:
    if category == "sqli":
        return _fix_sqli(src)
    if category == "cmdi":
        if "os.system" in src:
            return _fix_os_system(src)
        if "subprocess" in src and re.search(r"subprocess\.(run|call|Popen)", src):
            return _fix_subprocess(src)
    if category == "path_traversal":
        return _fix_path(src)
    if category == "xss":
        return _fix_xss(src)
    return None, [], ""


def _fix_sqli(src: str) -> tuple[str | None, list[str], str]:
    # Pattern: `query = "SELECT ... WHERE name = '" + user + "'"` then `cur.execute(query)`
    var_query = None
    param = None
    lead = None
    for ln in src.splitlines():
        for q in ('"', "'"):
            m = re.search(
                rf'^\s*([A-Za-z_]\w*)\s*=\s*{q}(?P<lead>.*?){q}\s*\+\s*(?P<param>[A-Za-z_]\w*)\s*\+\s*{q}(?P<tail>[^{q}]*){q}\s*$',
                ln,
            )
            if m:
                var_query = m.group(1)
                lead = m.group("lead").rstrip()
                param = m.group("param")
                break
        if var_query:
            break
    if not var_query or not param or lead is None:
        return None, [], ""
    if lead.endswith("'") or lead.endswith('"'):
        lead = lead[:-1]
    query_line = lead.rstrip() + " = ?"
    query_line = re.sub(r"\s+=\s*=\s*\?", " = ?", query_line)  # collapse accidental `= = ?`
    out = []
    patched = False
    for ln in src.splitlines():
        stripped = ln.strip()
        if re.match(rf'^\s*{re.escape(var_query)}\s*=\s*["\'].*["\']\s*\+\s*.*\s*\+\s*["\']', stripped):
            head = ln[: len(ln) - len(ln.lstrip())]
            out.append(f'{head}{var_query} = "{query_line}"')
            patched = True
            continue
        if v := re.match(rf'^(\s*)(.*?)\.execute\(\s*{re.escape(var_query)}\s*\)\s*$', ln):
            out.append(f'{v.group(1)}{v.group(2)}.execute({var_query}, ({param},))')
            continue
        out.append(ln)
    if not patched:
        return None, [], ""
    return "\n".join(out), [], "parameterized SQL query"


def _fix_os_system(src: str) -> tuple[str | None, list[str], str]:
    if "os.system" not in src:
        return None, [], ""
    new_src = re.sub(r"os\.system\(\s*([^),\n]+)\s*\)", r"os.system(shlex.quote(\1))", src)
    return new_src, ["import shlex"], "quote shell command before os.system"


def _fix_subprocess(src: str) -> tuple[str | None, list[str], str]:
    m = re.search(r"subprocess\.(run|call)\(\s*([^),\n]+)\s*\)", src)
    if not m:
        return None, [], ""
    kind, expr = m.group(1), m.group(2).strip()
    new_src = src.replace(
        m.group(0),
        f'subprocess.{kind}(shlex.split({expr}) if isinstance({expr}, str) else {expr})',
    )
    return new_src, ["import shlex"], "split shell command (no shell interpretation)"


def _fix_path(src: str) -> tuple[str | None, list[str], str]:
    m = re.search(r"open\(\s*[\"'](?P<base>[^\"']*?)[\"']\s*\+\s*(?P<var>[A-Za-z_]\w*)\s*\)", src)
    if not m:
        return None, [], ""
    base, var = m.group("base"), m.group("var")
    new_src = src.replace(
        m.group(0),
        f'open(os.path.join({base!r}, os.path.basename({var})))',
    )
    return new_src, ["import os"], "strip directory components from requested filename"


def _fix_xss(src: str) -> tuple[str | None, list[str], str]:
    m = re.search(r"([A-Za-z_]\w*)\s*=\s*request\.(?:args|form)\.(?:get|\[\"([A-Za-z_]\w*)\"\])\s*\(?", src)
    if not m:
        return None, [], ""
    name = m.group(1)
    new_src = src
    for ln in src.splitlines():
        if not ln.strip().startswith("return"):
            continue
        new_line = ln.replace(" + " + name + " + ", f" + html.escape({name}) + ")
        new_line = new_line.replace("+ " + name + " +", f"+ html.escape({name}) +")
        new_src = new_src.replace(ln, new_line)
    return new_src, ["import html"], "html-escape reflected value"


def _current_fn_source(index: RepoIndex, func: str, file: str) -> str:
    fn = index.function_index.get(func, {})
    src = fn.get("source", "")
    if src:
        return src
    # fallback: find by file
    model = index.files.get(file)
    if not model:
        return ""
    fns = {k.split(".")[-1]: v for k, v in index.files.get(file, {}).functions.items()}
    f = fns.get(func.split(".")[-1])
    return "\n".join(f.source_lines) if f else ""


def generate_patch(candidate: dict, index: RepoIndex, client: LLMClient | None = None) -> Patch | None:
    client = client or LLMClient()
    if isinstance(client, LLMClient) and not client.is_configured:
        return None
    func = candidate.get("func", "") or candidate.get("target_func", "")
    file = candidate.get("file", "")
    before = _current_fn_source(index, func, file)
    if not before:
        return None

    user = f"""File: {file}
Function: {func}
CWE: {candidate.get('cwe')} ({candidate.get('cwe_name')})
Issue: {candidate.get('sink_expr')}

VULNERABLE CODE:
```python
{before}
```"""
    try:
        content, _ = client.chat(PATCH_SYSTEM, user, json_mode=True, max_tokens=3000)
    except Exception:  # noqa: BLE001
        return None
    parsed = client.parse_json(content)
    after = str(parsed.get("after_code", "")).strip()
    if not after:
        return None

    # normalize header indentation and build a unified diff
    diff = "\n".join(
        difflib.unified_diff(before.splitlines(), after.splitlines(), fromfile=file, tofile=file, lineterm="")
    )
    return Patch(diff=diff, before=before, after=after)