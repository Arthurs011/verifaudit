"""Repository scan: extract Python modules, functions, imports, tests, deps."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..static_analysis.ast_model import FunctionInfo, extract_functions

EXCLUDE_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", ".tox", ".eggs",
    "dist", "build", "site-packages", "env",
}


def _is_excluded(path: Path) -> bool:
    return any(part in EXCLUDE_DIRS for part in path.parts)


@dataclass
class FileModel:
    path: str
    functions: dict[str, FunctionInfo]
    source: str
    size: int
    imports: list[str] = field(default_factory=list)
    module_name: str = ""


@dataclass
class RepoIndex:
    root: Path
    files: dict[str, FileModel] = field(default_factory=dict)
    call_graph: dict[str, set[str]] = field(default_factory=dict)   # fn -> set(fn) within repo
    function_index: dict[str, dict] = field(default_factory=dict)   # fn -> {source, params, calls, file, path, line}
    deps: list[str] = field(default_factory=list)
    has_tests: bool = False
    test_files: list[str] = field(default_factory=list)
    entrypoints: list[str] = field(default_factory=list)


def _collect_imports(tree: ast.Module) -> list[str]:
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    return imports


def _collect_deps(root: Path) -> list[str]:
    deps: set[str] = set()
    for fname in ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg", "environment.yml"):
        p = root / fname
        if not p.exists():
            continue
        try:
            text = p.read_text()
        except OSError:
            continue
        if fname.endswith(".txt"):
            for line in text.splitlines():
                line = line.strip()
                if line and not line.startswith(("#", "-", "http://", "https://", "git+")):
                    deps.add(re.split(r"[<>=!~;]", line, 1)[0].strip())
        elif fname == "pyproject.toml":
            for line in text.splitlines():
                line = line.strip().strip(",").strip('"').strip("'")
                m = re.match(r"^([A-Za-z0-9_.-]+)\s*[=<>~!]", line)
                if m:
                    deps.add(m.group(1))
    return sorted(deps)


def _is_test_file(path: Path) -> bool:
    name = path.name
    return (name.startswith("test_") or name.endswith("_test.py") or "tests" in path.parts)


_TOKEN = re.compile(r"\b[A-Za-z_]\w*\b")


def _collect_call_refs(tree: ast.Module, module_name: str) -> set[str]:
    refs: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name):
                refs.add(fn.id)
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                # module-level: `module.func(...)` or `self.method(...)`
                if fn.value.id != "self" and re.fullmatch(r"[a-z_]\w*", fn.value.id):
                    refs.add(f"{module_name}.{fn.attr}")
                elif fn.value.id == "self":
                    refs.add("self." + fn.attr)
    return refs


def _collect_entrypoints(root: Path) -> list[str]:
    files = root.rglob("*.py")
    hits: list[str] = []
    for p in files:
        if _is_excluded(p):
            continue
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        if re.search(r"if\s+__name__\s*==\s*['\"]__main__['\"]", text):
            hits.append(str(p.relative_to(root)))
    return hits


def scan_repo(root: Path) -> RepoIndex:
    root = root.resolve()
    index = RepoIndex(root=root)
    funcs_by_qual: dict[str, dict] = {}
    call_refs: dict[str, set[str]] = {}

    for p in sorted(root.rglob("*.py")):
        if _is_excluded(p) or ".git" in p.parts:
            continue
        try:
            source = p.read_text(errors="ignore")
        except OSError:
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        rel = str(p.relative_to(root))
        fns = extract_functions(source, rel)
        imports = _collect_imports(tree)
        model = FileModel(
            path=rel,
            functions=fns,
            source=source,
            size=len(source.encode()),
            imports=imports,
            module_name=p.stem,
        )
        index.files[rel] = model
        for qual, info in fns.items():
            funcs_by_qual[qual] = {
                "source": "\n".join(info.source_lines),
                "params": info.params,
                "calls": [c.callee for c in info.calls],
                "file": rel,
                "line": info.line,
                "path": str(p),
            }
        call_refs[rel] = _collect_call_refs(tree, p.stem)
        if _is_test_file(p):
            index.test_files.append(rel)

    index.function_index = funcs_by_qual
    index.has_tests = bool(index.test_files)
    index.deps = _collect_deps(root)
    index.entrypoints = _collect_entrypoints(root)

    # intra-file call graph edges (resolved within the repo's own functions)
    for rel, refs in call_refs.items():
        for ref in refs:
            resolved = _resolve_ref(ref, rel, funcs_by_qual)
            if resolved:
                index.call_graph.setdefault(rel, set()).add(resolved)

    return index


def _resolve_ref(ref: str, from_file: str, funcs_by_qual: dict[str, dict]) -> str | None:
    if ref in funcs_by_qual:
        return ref
    # Class.func or Class.method
    for qual in funcs_by_qual:
        if qual.endswith("." + ref) or qual == ref:
            return qual
    return None


__all__ = [
    "FileModel",
    "RepoIndex",
    "scan_repo",
    "_collect_deps",
    "_is_test_file",
    "_is_excluded",
]