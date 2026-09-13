"""IRIS-style static taint engine.

Resolves declarative source/sink/sanitizer specifications against the
repository's AST to produce candidate taint paths. This is an honest,
best-effort static pass: it produces *candidates* that later stages (LLM
reasoner + evidence verification + dynamic regression test) filter, so the
final report never over-claims.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from .ast_model import CallInfo, FunctionInfo, extract_functions, unparse
from .specs import Spec, get_specs

MAX_INTERPROC_DEPTH = 2


@dataclass
class ReachCandidate:
    category: str
    spec: Spec
    file: str
    func: str
    target_func: str  # function where the sink was reached ('' for intra-procedural)
    line: int
    source_expr: str
    sink_expr: str
    source_snippet: str
    sink_snippet: str
    path_repr: str
    sanitized: bool = False
    cross_function: bool = False
    checks: dict = field(default_factory=dict)
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "cwe": self.spec.cwe,
            "cwe_name": self.spec.cwe_name,
            "severity": self.spec.severity,
            "file": self.file,
            "func": self.func,
            "target_func": self.target_func,
            "line": self.line,
            "source_expr": self.source_expr,
            "sink_expr": self.sink_expr,
            "source_snippet": self.source_snippet,
            "sink_snippet": self.sink_snippet,
            "path_repr": self.path_repr,
            "sanitized": self.sanitized,
            "cross_function": self.cross_function,
            "checks": self.checks,
            "evidence": self.evidence,
        }


@dataclass
class _Taint:
    source_expr: str
    expr: str
    sanitized_for: set[str] = field(default_factory=set)


def _snippet(src_lines: list[str], line: int, span: int = 2) -> str:
    start = max(line - 1 - span, 0)
    end = min(line + span, len(src_lines))
    return "\n".join(src_lines[start:end])


def _line_of(src_lines: list[str], line: int) -> str:
    if 0 < line <= len(src_lines):
        return src_lines[line - 1].strip()
    return ""


def _contains_placeholder(expr: str) -> bool:
    return bool(re.search(r"\?|%s|%\(\w+\)s", expr))


class _TaintEngine:
    def __init__(self, specs: dict[str, Spec], func_index: dict, source: str, file: str):
        self.specs = specs
        self.func_index = func_index  # qualified name -> {source, params, calls, file, path}
        self.source = source
        self.src_lines = source.splitlines()
        self.file = file
        self.candidates: list[ReachCandidate] = []

    # ---- taint propagation ------------------------------------------------

    def _source_for_expr(self, expr: str) -> str:
        """Return the matched source expression if `expr` is itself a source (else '')."""
        for spec in self.specs.values():
            if self._match_any(expr, spec._source_re):
                return expr
        return ""

    def _tainted(self, env: dict[str, _Taint], expr: str) -> _Taint | None:
        if not expr:
            return None
        # literal source expression, e.g. `request.args.get('x')` passed directly
        if self._source_for_expr(expr):
            return _Taint(source_expr=expr, expr=expr)
        # direct variable reference
        m = re.fullmatch(r"([A-Za-z_]\w*)", expr)
        if m:
            return env.get(m.group(1))
        # attribute / subscript referencing a tainted var
        for var, t in env.items():
            if re.search(rf"\b{re.escape(var)}\b", expr):
                return _Taint(source_expr=t.source_expr, expr=expr, sanitized_for=set(t.sanitized_for))
        return None

    def _is_sanitized_for(self, t: _Taint, category: str) -> bool:
        return category in t.sanitized_for

    def _mark_sanitized(self, env: dict[str, _Taint], args: list[str], spec: Spec) -> None:
        for arg in args:
            t = self._tainted(env, arg)
            if t is not None:
                t.sanitized_for.add(spec.key)

    def _match_any(self, expr: str, patterns: list[re.Pattern]) -> bool:
        return any(p.search(expr) for p in patterns)

    def _analyze_call(self, call: CallInfo, env: dict[str, _Taint]) -> None:
        found: list[ReachCandidate] = []
        callee = call.callee
        args = call.args
        kws = call.keyword_args

        for key, spec in self.specs.items():
            # ---- sink detection
            if self._match_any(call.expr, spec._sink_re):
                for i, arg in enumerate(args):
                    t = self._tainted(env, arg)
                    if t is None:
                        continue
                    checks: dict = {"category": key, "parameterized": False, "shell_flag": False}
                    sanitized = False
                    param_arg = args[min(i + 1, len(args) - 1)] if len(args) > i + 1 else ""
                    if key == "sqli" and _contains_placeholder(" ".join(args)):
                        checks["parameterized"] = True
                        sanitized = True
                        if self._tainted(env, param_arg) is not None and not _contains_placeholder(arg) and "?" not in arg and "%s" not in arg and "%(" not in arg:
                            sanitized = True
                    elif key == "cmdi" and "subprocess" in callee:
                        shell_flag = any(
                            (k == "shell" and v.strip().lower() == "true") for k, v in kws.items()
                        )
                        checks["shell_flag"] = shell_flag
                        if not shell_flag and arg.strip().startswith("["):
                            sanitized = True  # arg-list invocation without shell
                    if self._is_sanitized_for(t, key):
                        sanitized = True

                    if not sanitized:
                        self.candidates.append(
                            ReachCandidate(
                                category=key,
                                spec=spec,
                                file=self.file,
                                func="-",
                                target_func=self.file.split("/")[-1].replace(".py", ""),
                                line=call.line,
                                source_expr=t.source_expr,
                                sink_expr=call.expr,
                                source_snippet=_line_of(self.src_lines, call.line),
                                sink_snippet=_snippet(self.src_lines, call.line),
                                path_repr=f"{t.expr} → {call.expr}",
                                sanitized=False,
                                checks=checks,
                                evidence={"sink_arg_index": i},
                            )
                        )
                continue

            # ---- sanitizer application (mark the target var)
            if self._match_any(call.expr, spec._sanitizer_re):
                self._mark_sanitized(env, args, spec)
                continue

    def _process_expr(self, node: ast.expr, env: dict[str, _Taint]) -> None:
        calls = [c for c in ast.walk(node) if isinstance(c, ast.Call)]
        for call_node in calls:
            call = CallInfo(
                expr=unparse(call_node),
                callee=unparse(call_node.func),
                line=call_node.lineno,
                args=[unparse(a) for a in call_node.args],
                keyword_args={k.arg: unparse(k.value) for k in call_node.keywords if k.arg},
            )
            self._analyze_call(call, env)

        # Non-call sinks: string concatenation / f-string returning tainted HTML
        if isinstance(node, ast.Call):
            return
        raw = unparse(node)
        if raw:
            for key, spec in self.specs.items():
                if _contains_placeholder(raw):
                    continue
                if self._match_any(raw, spec._sink_re) and self._tainted(env, raw):
                    self.candidates.append(
                        ReachCandidate(
                            category=key,
                            spec=spec,
                            file=self.file,
                            func="-",
                            target_func="-",
                            line=node.lineno,
                            source_expr=self._tainted(env, raw).source_expr,
                            sink_expr=raw,
                            source_snippet=_line_of(self.src_lines, node.lineno),
                            sink_snippet=_snippet(self.src_lines, node.lineno),
                            path_repr=f"{self._tainted(env, raw).expr} → {raw}",
                            checks={"kind": "expression_sink"},
                        )
                    )

    def _mark_assignments(self, targets: list[ast.expr], value: ast.expr, env: dict[str, _Taint]) -> None:
        raw_value = unparse(value)
        if not raw_value:
            return
        t = self._tainted(env, raw_value)
        for target in targets:
            tname = unparse(target)
            if t is not None:
                env[tname] = _Taint(
                    source_expr=t.source_expr, expr=tname, sanitized_for=set(t.sanitized_for)
                )
            else:
                env[tname] = _Taint(source_expr="", expr=tname)

    def _walk(self, body: list[ast.stmt], env: dict[str, _Taint]) -> None:
        for stmt in body:
            if isinstance(stmt, ast.Assign):
                self._process_expr(stmt.value, env)
                self._mark_assignments(stmt.targets, stmt.value, env)
            elif isinstance(stmt, ast.AnnAssign):
                self._process_expr(stmt.value, env)
                if stmt.value is not None:
                    self._mark_assignments([stmt.target], stmt.value, env)
            elif isinstance(stmt, ast.AugAssign):
                self._process_expr(stmt.value, env)
                raw = unparse(stmt.value)
                t = self._tainted(env, raw)
                tname = unparse(stmt.target)
                env[tname] = _Taint(source_expr=t.source_expr if t else "", expr=tname,
                                    sanitized_for=set(t.sanitized_for) if t else set())
            elif isinstance(stmt, (ast.Expr, ast.Return)):
                self._process_expr(stmt.value, env)
            elif isinstance(stmt, ast.If):
                self._process_expr(stmt.test, env)
                self._walk(stmt.body, env)
                self._walk(stmt.orelse, env)
            elif isinstance(stmt, (ast.For, ast.While)):
                self._process_expr(stmt.iter if isinstance(stmt, ast.For) else stmt.test, env)
                self._walk(stmt.body, env)
                self._walk(stmt.orelse, env)
            elif isinstance(stmt, ast.With):
                for item in stmt.items:
                    self._process_expr(item.context_expr, env)
                self._walk(stmt.body, env)
            elif isinstance(stmt, ast.Try):
                self._walk(stmt.body, env)
                for h in stmt.handlers:
                    if h.body:
                        self._walk(h.body, env)
                self._walk(stmt.orelse, env)
                self._walk(stmt.finalbody, env)
            elif isinstance(stmt, (ast.Match, ast.TryStar)):
                continue  # skipped for MVP

    # ---- public scan -------------------------------------------------------

    def scan_function(self, fn: FunctionInfo, env: dict[str, _Taint] | None = None) -> list[ReachCandidate]:
        if env is None:
            env = {p: _Taint(source_expr="", expr=p) for p in fn.params}
        start = len(self.candidates)
        self._walk(fn.node.body, env)
        new = self.candidates[start:]
        for c in new:
            c.func = fn.name
            c.target_func = fn.name or fn.name
        return new


def _dedupe(caps: list[ReachCandidate]) -> list[dict]:
    seen: set[tuple] = set()
    uniq: list[dict] = []
    for c in caps:
        k = (c.category, c.file, c.source_expr, c.sink_expr)
        if k in seen:
            continue
        seen.add(k)
        uniq.append(c.to_dict())
    return uniq


def scan_repo(
    modules: dict[str, dict[str, FunctionInfo]],
    func_index: dict[str, dict],
    specs: dict[str, Spec] | None = None,
) -> list[dict]:
    """Run the static pass over extracted modules.

    `modules`: {file_path: {fn_name: FunctionInfo}}
    `func_index`: {qualified_name: {source, params, calls, file}}
    Returns candidate dicts (see ReachCandidate.to_dict).
    """
    specs = specs or get_specs()
    caps: list[ReachCandidate] = []
    for file, funcs in modules.items():
        source = funcs.get("__source__", "")
        engine = _TaintEngine(specs, func_index, source, file)
        for name, fn in funcs.items():
            if name == "__source__":
                continue
            env = {p: _Taint(source_expr="", expr=p) for p in fn.params}
            caps.extend(engine.scan_function(fn, env))
    return _dedupe(caps)