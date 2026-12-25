"""Stage 8a: Security regression test generation.

Two-tier generation:
  1. `build_security_test` — deterministic template for the common Python shapes
     we scan (module-level function feeding web-request fields into a SQL cursor,
     a shell API, the file API, or rendering them back; or a function taking a
     plain parameter). Templates are reproducible and immune to provider flakiness.
  2. `generate_security_test` — LLM-written script, used as fallback when the
     template does not support the shape.

The script prints the well-known marker only when the VULNERABLE behavior is
observed; running it against the patched code must not print the marker.
"""

from __future__ import annotations

import re

from ..repository.analyzer import RepoIndex
from .llm import LLMClient

MARKER = "SECURITY_TEST_REPRODUCED"

_SQLI_PAYLOAD = "' OR 1=1--"
_CMDI_PAYLOAD = "id; echo safe"
_PT_PAYLOAD = "../../etc/passwd"
_XSS_PAYLOAD = "<script>alert(1)</script>"

_PAYLOADS = {
    "sqli": _SQLI_PAYLOAD,
    "cmdi": _CMDI_PAYLOAD,
    "path_traversal": _PT_PAYLOAD,
    "xss": _XSS_PAYLOAD,
}

_HEADER = """\
import sys, os, builtins

sys.path.insert(0, os.path.abspath("."))
import importlib.util
try:
    import {mod_name}
except Exception:
    spec = importlib.util.spec_from_file_location({mod_name!r}, {file!r})
    {mod_name} = importlib.util.module_from_spec(spec)
    spec.loader.exec_module({mod_name})

TARGET = {mod_name}
_PAYLOAD = {payload!r}

if not hasattr(TARGET, {func!r}):
    print("SKIP: function {func} not found")
    sys.exit(3)


def _finish(_vuln):
    if _vuln:
        print("{MARKER}")
        sys.exit(0)
    sys.exit(1)
"""


def build_security_test(candidate: dict, index: RepoIndex) -> str | None:
    """Return a deterministic regression-test script, or None if unsupported."""
    func = candidate.get("func", "") or candidate.get("target_func", "")
    file = candidate.get("file", "")
    fn = index.function_index.get(func, {})
    fn_source = fn.get("source", "") or _read_source(index, file, func)
    if not fn_source:
        return None
    category = candidate.get("category", "")
    return _by_template(category, fn_source, func, file)


def _read_source(index: RepoIndex, file: str, func: str) -> str:
    for mod in index.files:
        if mod.path == file and func in mod.functions:
            return mod.functions[func].get("source", "")
    return ""


def _by_template(category: str, src: str, func: str, file: str) -> str | None:
    is_web = "request" in src
    arg = _request_field(src) if is_web else None
    header = _HEADER.format(
        mod_name=_module_name(file),
        file=file,
        func=func,
        payload=_PAYLOADS[category],
        MARKER=MARKER,
    )

    if category == "sqli" and ("sqlite3.connect" in src or "psycopg2.connect" in src):
        return header + _sqli_body(src, func, arg, is_web)
    if category == "cmdi":
        if "os.system" in src:
            return header + _cmdi_os_body(src, func, arg, is_web)
        if "os.popen" in src:
            return header + _cmdi_popen_body(src, func, arg, is_web)
        if re.search(r"subprocess\.(run|call|Popen)", src):
            return header + _cmdi_subprocess_body(src, func, arg, is_web)
    if category == "path_traversal" and "open(" in src:
        return header + _path_body(src, func, arg, is_web)
    if category == "xss":
        return header + _xss_body(src, func, arg, is_web)
    return None


def _module_name(file: str) -> str:
    base = re.sub(r"\.py$", "", file)
    return re.sub(r"[^A-Za-z0-9_]", "_", base.replace("/", "__")) or "app"


def _request_field(src: str) -> str | None:
    m = re.search(
        r"request\.(?:args|form|values)\.get\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]",
        src,
    )
    if m:
        return m.group(1)
    m = re.search(
        r"request\.(?:args|form|values)\s*\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\]",
        src,
    )
    return m.group(1) if m else None


def _first_param(src: str) -> str:
    m = re.search(r"def\s+[A-Za-z_]\w*\s*\(\s*([A-Za-z_]\w*)", src)
    if m and m.group(1) != "self":
        return m.group(1)
    return "value"


def _request_sequence(func: str, arg: str) -> str:
    return f"""\
from types import SimpleNamespace
_req = SimpleNamespace(args={{{arg!r}: _PAYLOAD}}, form={{{arg!r}: _PAYLOAD}},
                       values={{{arg!r}: _PAYLOAD}}, method='GET')
TARGET.request = _req


def _call():
    return TARGET.{func}()
"""


def _direct_sequence(func: str, arg: str) -> str:
    return f"""\

def _call():
    return TARGET.{func}(**{{{arg!r}: _PAYLOAD}})
"""


def _sqli_body(src: str, func: str, arg: str | None, is_web: bool) -> str:
    stub = """\
import sqlite3 as _db
_REC = []
def _fake_exec(cursor_self, query, params=None):
    _REC.append((query, params))
class _Cur:
    def execute(self, query, params=None):
        _REC.append((query, params))
def _curs():
    return _Cur()
class _Conn:
    def cursor(self):
        return _Cur()
    def commit(self):
        pass
    def close(self):
        pass
def _fake_connect(*a, **k):
    return _Conn()
_db.connect = _fake_connect
sys.modules['sqlite3'].connect = _fake_connect
"""
    call = _request_sequence(func, arg) if is_web else _direct_sequence(func, _first_param(src))
    check = """\
try:
    _call()
    _vuln = False
    for q, p in _REC:
        if isinstance(q, str) and _PAYLOAD in q and (p is None or _PAYLOAD not in repr(p)):
            _vuln = True
    _finish(_vuln)
except Exception as _e:
    print('SKIP:' + repr(_e))
    sys.exit(3)
"""
    return stub + call + check


def _cmdi_os_body(src: str, func: str, arg: str | None, is_web: bool) -> str:
    stub = """\
import os as _os
_CAPT = []
def _cap_system(cmd):
    if isinstance(cmd, str):
        _CAPT.append(cmd)
    return 0
_os.system = _cap_system
"""
    return _shared_cmdi(stub, src, func, arg, is_web)


def _cmdi_popen_body(src: str, func: str, arg: str | None, is_web: bool) -> str:
    stub = """\
import os as _os
_CAPT = []
def _cap_popen(cmd, *a, **k):
    if isinstance(cmd, str):
        _CAPT.append(cmd)
    return getattr(__import__('subprocess'), 'Popen')(['true'])
_os.popen = _cap_popen
"""
    return _shared_cmdi(stub, src, func, arg, is_web)


def _cmdi_subprocess_body(src: str, func: str, arg: str | None, is_web: bool) -> str:
    stub = """\
import subprocess as _sp
_CAPT = []
def _cap(cmd, *a, **k):
    if isinstance(cmd, str):
        _CAPT.append(cmd)
    elif isinstance(cmd, (list, tuple)) and len(cmd) and isinstance(cmd[0], str):
        _CAPT.append(' '.join(cmd))
    return _sp.CompletedProcess(args=cmd if isinstance(cmd, (list, tuple)) else [cmd], returncode=0, stdout=b'OK')
_sp.run = _cap
_sp.call = _cap
_sp.Popen = _cap
"""
    return _shared_cmdi(stub, src, func, arg, is_web)


def _shared_cmdi(stub: str, src: str, func: str, arg: str | None, is_web: bool) -> str:
    call = _request_sequence(func, arg) if is_web else _direct_sequence(func, _first_param(src))
    body = """\
try:
    _call()
    _vuln = any(c == _PAYLOAD for c in _CAPT)
    _finish(_vuln)
except Exception as _e:
    print('SKIP:' + repr(_e))
    sys.exit(3)
"""
    return stub + call + body


def _path_body(src: str, func: str, arg: str | None, is_web: bool) -> str:
    stub = """\
_OPENED = []
_orig_open = builtins.open
class _DummyFile:
    def __init__(self, *a): pass
    def read(self, *a): return ""
    def write(self, *a): return len(a[0]) if a else 0
    def __enter__(self): return self
    def __exit__(self, *a): return False
def _patched_open(path, *a, **k):
    _OPENED.append(str(path))
    return _DummyFile()
builtins.open = _patched_open
"""
    call = _request_sequence(func, arg) if is_web else _direct_sequence(func, _first_param(src))
    body = """\
try:
    _call()
    _vuln = any('..' in p for p in _OPENED)
    _finish(_vuln)
except Exception as _e:
    print('SKIP:' + repr(_e))
    sys.exit(3)
"""
    return stub + call + body


def _xss_body(src: str, func: str, arg: str | None, is_web: bool) -> str:
    # Stub harmless DB/file side effects so non-HTML handlers run to their return
    # value instead of aborting with OperationalError / FileNotFoundError.
    stub = """\
import sqlite3 as _db
class _XssCur:
    def execute(self, *a, **k): return self
    def fetchone(self): return None
    def fetchall(self): return []
class _XssConn:
    def cursor(self): return _XssCur()
    def commit(self): pass
    def close(self): pass
_db.connect = lambda *a, **k: _XssConn()
sys.modules['sqlite3'].connect = _db.connect
class _XssFile:
    def __init__(self, *a): pass
    def read(self, *a): return ""
    def write(self, *a): return len(a[0]) if a else 0
    def __enter__(self): return self
    def __exit__(self, *a): return False
builtins.open = lambda *a, **k: _XssFile()
"""
    if arg is None and not is_web:
        call = _direct_sequence(func, _first_param(src))
    elif is_web:
        call = _request_sequence(func, arg or "msg")
    else:
        call = _direct_sequence(func, arg or "value")
    body = """\
try:
    res = _call()
    _finish(_PAYLOAD in str(res))
except Exception as _e:
    print('SKIP:' + repr(_e))
    sys.exit(3)
"""
    return stub + call + body


def feedback_from_run(stdout: str, stderr: str) -> str:
    """Build regeneration feedback from a failed run."""
    return (
        "The previous script did not reproduce or errored. stderr tail:\n"
        + (stderr[-1500:] if stderr else "(none)")
        + "\nstdout tail:\n" + (stdout[-800:] if stdout else "(none)")
    )


_CATEGORY_GUIDANCE: dict[str, str] = {
    "sqli": (
        "Monkeypatch the CONNECTION factory (e.g. sqlite3.connect / psycopg2.connect) to "
        "return a fake connection whose cursor() yields a fake cursor with an execute() "
        "that records the SQL into a SHARED MODULE-LEVEL VARIABLE you declare at the top "
        "(e.g. RECORDED = []). You must READ that shared variable AFTER calling the "
        "target — never create a fresh fake after the call and inspect it. IMPORTANT: do "
        "NOT patch sqlite3.Cursor.execute directly — it is immutable. If the target "
        "function reads the attacker input from a web request (request.args / "
        "request.form), the cheapest reliable way to supply it is to patch the "
        "MODULE-LEVEL `request` name the module imported (e.g. 'from flask import "
        "request'): from types import SimpleNamespace; MODULE.request = "
        "SimpleNamespace(args={'user': payload}, form={}, method='GET') then call "
        "MODULE.<func>() directly. Fallback: wrap the call in a REAL framework request "
        "context via the module's Flask instance (with MODULE.app.test_request_context('/?user=' "
        "+ payload): ...). Never call test_request_context on the module itself. Use a "
        "benign injection payload like \"' OR 1=1--\". Print the marker ONLY if the "
        "recorded SQL embeds the payload unescaped (concatenated into the query text) "
        "rather than bound as a parameter."
    ),
    "cmdi": (
        "Monkeypatch os.system / os.popen / subprocess.run/call/Popen to capture the "
        "command into a SHARED MODULE-LEVEL VARIABLE read AFTER calling the target "
        "(never inspect a fresh fake). Call the target function with a benign payload "
"like 'id; echo safe'. Print the marker ONLY if the captured command is an ordinary string "  
        "whose content is EXACTLY the payload string (i.e. the shell would run attacker "
        "text as-is). If the command was quoted/escaped (e.g. shlex.quote output like "
        "\"'id'\") or was passed as an argument list, do NOT print the marker. If the "
        "function reads the attacker input from a web request, use the module-global "
        "`request` patch described for sqli (SimpleNamespace on the module-global "
        "request name); it is the cheapest reliable choice."
    ),
    "path_traversal": (
        "Monkeypatch open()/the file API actually used to record the resolved path into "
        "a SHARED MODULE-LEVEL VARIABLE read AFTER calling the target. Call the target "
        "function with a payload like '../../etc/passwd'. Print the marker ONLY if the "
        "path that would be opened escapes the intended base directory (still contains "
        "an unresolved '..' or resolves outside root). If the function reads the "
        "attacker input from a web request (request.args / request.form), patch the "
        "MODULE-LEVEL `request` name with a stand-in: from types import SimpleNamespace; "
        "MODULE.request = SimpleNamespace(args={'file': '../../etc/passwd'}, form={}) "
        "and call MODULE.<func>() directly; do not invent werkzeug objects "
        "(LocalProxy/Local/MultiDict)."
    ),
    "xss": (
        "Drive the function with '<script>alert(1)</script>' and inspect the "
        "returned/rendered string; print the marker ONLY if the payload appears "
        "unescaped (contains '<script'). If the function reads the attacker input from "
        "a web request, patch the MODULE-LEVEL `request` name with a stand-in: "
        "from types import SimpleNamespace; MODULE.request = SimpleNamespace(args={'msg': "
        "payload}, form={'msg': payload}, values={'msg': payload}, method='POST') and "
        "call MODULE.<func>() directly — the function reads the module-global request "
        "object. Do not invent werkzeug LocalProxy/Local/MultiDict objects."
    ),
}

_IMPORT_HINTS = (
    "The module file path relative to the repo root is given. Prepend the repo root "
    "to sys.path. To import: try `import <stem>` (the module); if that fails, load the "
    "file by path with importlib.util.spec_from_file_location. The function may be a "
    "method on a class — instantiate the class if needed, or call the unbound function."
)

_GENERATE_SYSTEM = (
    "You write a standalone Python *security regression test* script (NO pytest; plain "
    "python that runs top-to-bottom). The script drives the supplied function with a "
    "benign but observable input and prints this exact string when the VULNERABLE "
    "behavior is present:\n"
    f"  print(\"{MARKER}\")   # only when the vulnerability reproduces\n"
    "Rules:\n"
    "- Never perform destructive or network actions; payloads must be harmless.\n"
    "- If a dependency is missing or the function cannot be reached, print "
    "\"SKIP: reason\" and exit with code 3 (do not print the marker).\n"
    "- If the function is reached but the vulnerable behavior is NOT observed, do not "
    "print the marker and exit 1.\n"
    "- Wrap everything in try/except so the script always returns a clean exit code.\n"
    f"{_IMPORT_HINTS}\n"
    "Return STRICT JSON: {\"script\": str}."
)


def _guidance(category: str) -> str:
    return _CATEGORY_GUIDANCE.get(
        category,
        "Call the function with a malicious but harmless input and verify (with "
        "monkeypatching where needed) whether the vulnerable behavior occurs; print "
        "the marker only if it does.",
    )


def _build_prompt(candidate: dict, file: str, func: str, fn_source: str) -> str:
    feedback = candidate.get("_regression_feedback", "")
    feedback_block = f"\nPREVIOUS ATTEMPT FAILED — fix it:\n{feedback}\n" if feedback else ""
    return f"""CATEGORY: {candidate.get('category')}
CWE: {candidate.get('cwe')} ({candidate.get('cwe_name')})
FILE (repo-relative): {file}
FUNCTION TO EXERCISE: {func}

APPROACH FOR THIS CATEGORY:
{_guidance(candidate.get('category', ''))}
{feedback_block}
TARGET FUNCTION SOURCE:
```python
{fn_source}
```

Write the security regression test script. Return strict JSON."""


def generate_security_test(
    candidate: dict,
    index: RepoIndex,
    client: LLMClient | None = None,
) -> tuple[str | None, str]:
    """Return (script, feedback). feedback is used for regeneration."""
    client = client or LLMClient()
    if isinstance(client, LLMClient) and not client.is_configured:
        return None, "LLM API key not configured"
    func = candidate.get("func", "") or candidate.get("target_func", "")
    file = candidate.get("file", "")
    fn = index.function_index.get(func, {})
    fn_source = fn.get("source", "")
    prompt = _build_prompt(candidate, file, func, fn_source)

    for _ in range(2):  # retry on transient parse failures
        try:
            content, _ = client.chat(_GENERATE_SYSTEM, prompt, json_mode=True, max_tokens=4000)
        except Exception as exc:  # noqa: BLE001
            return None, f"LLM generation failed: {exc}"

        parsed = client.parse_json(content)
        script = str(parsed.get("script", "")).strip()
        if not script or MARKER not in script:
            continue  # retry once with a fresh sample before giving up
        return script, ""
    return None, "generated script missing the status marker (retried once)"