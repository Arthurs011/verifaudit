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

from .ast_model import CallInfo, FunctionInfo, unparse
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
    source_line: int = 0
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
    def __init__(
        self,
        specs: dict[str, Spec],
        func_index: dict,
        source: str,
        file: str,
        modules: dict[str, dict[str, FunctionInfo]] | None = None,
        interproc: bool = True,
        depth: int = 0,
    ):
        self.specs = specs
        self.func_index = func_index  # qualified name -> {source, params, calls, file, path}
        self.source = source
        self.src_lines = source.splitlines()
        self.file = file
        self.interproc = interproc
        self.depth = depth
        self.current_func = ""
        self.all_funcs: dict[str, FunctionInfo] = {}
        if modules:
            for funcs in modules.values():
                for qual, info in funcs.items():
                    if qual != "__source__":
                        self.all_funcs[qual] = info
        self.candidates: list[ReachCandidate] = []

    # ---- taint propagation ------------------------------------------------

    def _source_for_expr(self, expr: str) -> str:
        """Return the matched source expression if `expr` is itself a source (else '')."""
        for spec in self.specs.values():
            if self._match_any(expr, spec._source_re):
                return expr
        return ""

    def _tainted(self, env: dict[str, _Taint], expr: str, default_line: int = 0) -> _Taint | None:
        if not expr:
            return None
        # literal source expression, e.g. `request.args.get('x')` passed directly
        if self._source_for_expr(expr):
            return _Taint(source_expr=expr, expr=expr, source_line=default_line)
        # direct variable reference
        m = re.fullmatch(r"([A-Za-z_]\w*)", expr)
        if m:
            t = env.get(m.group(1))
            return t if t is not None and t.source_expr else None
        # attribute / subscript referencing a tainted var
        for var, t in env.items():
            if not t.source_expr:
                continue
            if re.search(rf"\b{re.escape(var)}\b", expr):
                return _Taint(
                    source_expr=t.source_expr,
                    expr=expr,
                    source_line=t.source_line or default_line,
                    sanitized_for=set(t.sanitized_for),
                )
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
        callee = call.callee
        args = call.args
        kws = call.keyword_args

        # ---- interprocedural: propagate taint through repo-internal calls
        if self.interproc:
            internal = self._resolve_internal_callee(callee)
            if internal is not None:
                bound = self._bind_call_args(internal, args, kws, env)
                if self.depth < MAX_INTERPROC_DEPTH and bound:
                    self._sink_through_callee(call, internal, bound, getattr(self, "call_chain", None))
                return  # internal callee: never a library sink / sanitizer here

        for key, spec in self.specs.items():
            # ---- sink detection
            if self._match_any(call.expr, spec._sink_re):
                for i, arg in enumerate(args):
                    t = self._tainted(env, arg, call.line)
                    if t is None:
                        continue
                    checks: dict = {"category": key, "parameterized": False, "shell_flag": False}
                    sanitized = False
                    if key == "sqli":
                        # A placeholder only means "parameterized" when the
                        # tainted value is NOT interpolated into the query text
                        # itself. If a placeholder-bearing query argument also
                        # references the tainted source (e.g.
                        # `"..." + user + " ... %s"`), the taint still reaches
                        # the sink through concatenation and must be reported.
                        query_args = [a for a in args if _contains_placeholder(a)]
                        checks["parameterized"] = bool(query_args)
                        if query_args and not any(
                            self._tainted(env, a) is not None for a in query_args
                        ):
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
                        src_line = t.source_line or call.line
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
                                source_snippet=_line_of(self.src_lines, src_line),
                                sink_snippet=_snippet(self.src_lines, call.line),
                                path_repr=f"{t.source_expr} → {call.expr}",
                                sanitized=False,
                                checks=checks,
                                evidence={"sink_arg_index": i, "source_line": src_line},
                            )
                        )
                continue

            # ---- sanitizer application (mark the target var)
            if self._match_any(call.expr, spec._sanitizer_re):
                self._mark_sanitized(env, args, spec)
                continue

    # ---- interprocedural helpers ------------------------------------------

    def _resolve_internal_callee(self, callee: str) -> str | None:
        if not callee:
            return None
        if callee in self.all_funcs:
            return callee
        base = callee.split(".")[-1]
        matches = [q for q in self.all_funcs if q == base or q.endswith("." + base)]
        return sorted(matches, key=len)[0] if matches else None

    def _bind_call_args(
        self, qual: str, args: list[str], kws: dict[str, str], env: dict[str, _Taint]
    ) -> dict[str, _Taint]:
        params = self.all_funcs[qual].params
        bound: dict[str, _Taint] = {}
        for i, p in enumerate(params):
            t = self._tainted(env, args[i]) if i < len(args) else None
            for k, v in kws.items():
                if k == p:
                    kwt = self._tainted(env, v)
                    t = kwt if t is None else t
                    break
            if t is not None:
                bound[p] = t
        return bound

    def _sink_through_callee(
        self, call: CallInfo, qual: str, bound: dict[str, _Taint], caller_chain: list[str] | None = None
    ) -> None:
        chain = list(caller_chain) if caller_chain else []
        if self.current_func and (not chain or chain[-1] != self.current_func):
            chain.append(self.current_func)
        eng_chain = chain + [qual]
        g_info = self.all_funcs[qual]
        meta = self.func_index.get(qual, {})
        g_file = meta.get("file", self.file)
        eng = _TaintEngine(
            self.specs,
            self.func_index,
            "\n".join(g_info.source_lines) or self.source,
            g_file,
            modules=None,
            interproc=True,
            depth=self.depth + 1,
        )
        eng.all_funcs = self.all_funcs
        eng.current_func = qual
        eng.call_chain = eng_chain
        env = {
            p: _Taint(
                source_expr=t.source_expr,
                expr=t.expr,
                source_line=t.source_line,
                sanitized_for=set(t.sanitized_for),
            )
            for p, t in bound.items()
        }
        start = len(eng.candidates)
        eng._walk(g_info.node.body, env)
        for c in eng.candidates[start:]:
            first = not c.cross_function
            if first:
                c.func = qual
                c.target_func = qual
                c.file = g_file
            c.cross_function = True
            if first:
                c.checks.setdefault("interprocedural", True)
                c.checks["callee"] = qual
                c.evidence["interprocedural"] = True
                c.evidence["callee"] = qual
                if self.current_func:
                    c.checks["caller"] = self.current_func
                    c.evidence["caller"] = self.current_func
                c.checks["call_chain"] = eng_chain
                c.evidence["call_chain"] = eng_chain
            c.evidence["call_site_line"] = call.line
            self.candidates.append(c)

    def _process_expr(self, node: ast.expr | None, env: dict[str, _Taint]) -> None:
        if node is None:
            return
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
            t_raw = self._tainted(env, raw, node.lineno)
            if t_raw is not None:
                src_line = t_raw.source_line or node.lineno
                for key, spec in self.specs.items():
                    if _contains_placeholder(raw):
                        continue
                    if self._match_any(raw, spec._sink_re):
                        self.candidates.append(
                            ReachCandidate(
                                category=key,
                                spec=spec,
                                file=self.file,
                                func="-",
                                target_func="-",
                                line=node.lineno,
                                source_expr=t_raw.source_expr,
                                sink_expr=raw,
                                source_snippet=_line_of(self.src_lines, src_line),
                                sink_snippet=_snippet(self.src_lines, node.lineno),
                                path_repr=f"{t_raw.source_expr} → {raw}",
                                checks={"kind": "expression_sink"},
                                evidence={"source_line": src_line},
                            )
                        )

    def _mark_assignments(self, targets: list[ast.expr], value: ast.expr, env: dict[str, _Taint]) -> None:
        raw_value = unparse(value)
        if not raw_value:
            return
        t = self._tainted(env, raw_value, getattr(value, "lineno", 0))
        for target in targets:
            tname = unparse(target)
            if t is not None and t.source_expr:
                env[tname] = _Taint(
                    source_expr=t.source_expr,
                    expr=tname,
                    source_line=t.source_line or getattr(value, "lineno", 0),
                    sanitized_for=set(t.sanitized_for),
                )
            else:
                env.pop(tname, None)

    def _walk(self, body: list[ast.stmt], env: dict[str, _Taint]) -> None:
        for stmt in body:
            if isinstance(stmt, ast.Assign):
                self._process_expr(stmt.value, env)
                self._mark_assignments(stmt.targets, stmt.value, env)
            elif isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    self._process_expr(stmt.value, env)
                    self._mark_assignments([stmt.target], stmt.value, env)
            elif isinstance(stmt, ast.AugAssign):
                self._process_expr(stmt.value, env)
                raw = unparse(stmt.value)
                t = self._tainted(env, raw, getattr(stmt.value, "lineno", 0))
                tname = unparse(stmt.target)
                if t is not None and t.source_expr:
                    env[tname] = _Taint(
                        source_expr=t.source_expr,
                        expr=tname,
                        source_line=t.source_line or getattr(stmt.value, "lineno", 0),
                        sanitized_for=set(t.sanitized_for),
                    )
                else:
                    env.pop(tname, None)
            elif isinstance(stmt, (ast.Expr, ast.Return)):
                if stmt.value is not None:
                    self._process_expr(stmt.value, env)
            elif isinstance(stmt, ast.If):
                self._process_expr(stmt.test, env)
                self._walk(stmt.body, env)
                self._walk(stmt.orelse, env)
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                self._process_expr(stmt.iter if isinstance(stmt, (ast.For, ast.AsyncFor)) else stmt.test, env)
                self._walk(stmt.body, env)
                self._walk(stmt.orelse, env)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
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
        self.current_func = fn.name
        if env is None:
            env = {}
        start = len(self.candidates)
        self._walk(fn.node.body, env)
        new = self.candidates[start:]
        for c in new:
            if not c.cross_function:
                c.func = fn.name
                c.target_func = fn.name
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
        engine = _TaintEngine(specs, func_index, source, file, modules=modules)
        for name, fn in funcs.items():
            if name == "__source__":
                continue
            caps.extend(engine.scan_function(fn, {}))
    return _dedupe(caps)