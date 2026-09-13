"""AST extraction of function-level structure needed by the taint engine."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field


@dataclass
class CallInfo:
    expr: str              # rendered call expression, e.g. cur.execute(...)
    callee: str            # resolved callee name, e.g. cur.execute (best effort)
    line: int
    args: list[str] = field(default_factory=list)   # rendered argument expressions
    keyword_args: dict[str, str] = field(default_factory=dict)


@dataclass
class FunctionInfo:
    name: str
    params: list[str]
    line: int
    node: ast.FunctionDef | ast.AsyncFunctionDef
    calls: list[CallInfo] = field(default_factory=list)
    source_lines: list[str] = field(default_factory=list)


def _render(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node).strip()
    except Exception:  # noqa: BLE001
        return "<?>"


def _strip_suffix(name: str) -> str:
    for attr in (".get", ".getlist", ".to_dict"):
        if name.endswith(attr):
            return name[: -len(attr)]
    return name


def _collect_calls(body: list[ast.stmt], src_lines: list[str]) -> list[CallInfo]:
    calls: list[CallInfo] = []
    for node in ast.walk(_wrap(body)):
        if isinstance(node, ast.Call):
            callee = _render(node.func)
            args = [_render(a) for a in node.args]
            kwargs = {
                k.arg: _render(k.value) for k in node.keywords if k.arg and k.value is not None
            }
            calls.append(CallInfo(expr=_render(node), callee=callee, line=node.lineno, args=args, keyword_args=kwargs))
    return calls


def _wrap(body: list[ast.stmt]) -> ast.Module:
    mod = ast.Module(body=[], type_ignores=[])
    try:
        mod.body = body  # only use as traversal root
    except Exception:  # noqa: BLE001
        pass
    return mod


def extract_functions(source: str, path: str = "<module>") -> dict[str, FunctionInfo]:
    """Return {fn_name: FunctionInfo} for every function/class-method in source."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    src_lines = source.splitlines()

    infos: dict[str, FunctionInfo] = {}
    stack: list[str] = []

    def visit_body(body: list[ast.stmt]) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = ".".join(stack + [node.name])
                params = [a.arg for a in node.args.args]
                fn_lines = src_lines[node.lineno - 1 : node.end_lineno or node.lineno]
                info = FunctionInfo(
                    name=qual,
                    params=params,
                    line=node.lineno,
                    node=node,
                    calls=_collect_calls(node.body, src_lines),
                    source_lines=fn_lines,
                )
                infos[qual] = info
                stack.append(node.name)
                visit_body(node.body)
                stack.pop()
            elif isinstance(node, ast.ClassDef):
                stack.append(node.name)
                visit_body(node.body)
                stack.pop()

    try:
        visit_body(tree.body)
    except RecursionError:
        return infos
    return infos


def unparse(node: ast.AST | None) -> str:
    return _render(node)


def safe_attr_name(expr: str) -> str:
    return _strip_suffix(expr)


def is_assignment_target(node: ast.AST) -> bool:
    return isinstance(node, (ast.Name, ast.Attribute, ast.Subscript))