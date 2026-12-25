from tests.helpers import (
    CMDI_SRC,
    INTERPROC_SRC,
    PARAM_SAFE_SRC,
    PT_SRC,
    SQLI_CONCAT_PARAM_SRC,
    SQLI_SRC,
    SQLI_TAINTED_PARAM_SRC,
    SUBPROCESS_ARGLIST_SRC,
    SUBPROCESS_SHELL_SRC,
    XSS_SRC,
    taint_candidates,
)


def _cats(cands):
    return [c["category"] for c in cands]


def test_sqli_source_to_sink():
    cands = taint_candidates({"app.py": SQLI_SRC})
    sqli = [c for c in cands if c["category"] == "sqli"]
    assert sqli, _cats(cands)
    assert sqli[0]["func"] == "login"
    assert "request.args.get" in sqli[0]["source_expr"]
    assert sqli[0]["sink_expr"] == "cur.execute(query)"


def test_sqli_parameterized_safe():
    cands = taint_candidates({"app.py": PARAM_SAFE_SRC})
    assert not [c for c in cands if c["category"] == "sqli"], cands


def test_sqli_placeholder_in_same_query_keeps_candidate():
    cands = taint_candidates({"app.py": SQLI_CONCAT_PARAM_SRC})
    sqli = [c for c in cands if c["category"] == "sqli"]
    assert sqli, _cats(cands)


def test_sqli_placeholder_with_bound_taint_is_safe():
    cands = taint_candidates({"app.py": SQLI_TAINTED_PARAM_SRC})
    assert not [c for c in cands if c["category"] == "sqli"], _cats(cands)


def test_cmdi_os_system():
    cands = taint_candidates({"app.py": CMDI_SRC})
    cmdi = [c for c in cands if c["category"] == "cmdi"]
    assert cmdi
    assert cmdi[0]["sink_expr"] == "os.system(cmd)"
    assert cmdi[0]["checks"]["shell_flag"] is False


def test_cmdi_subprocess_with_shell_flag_true():
    cands = taint_candidates({"app.py": SUBPROCESS_SHELL_SRC})
    cmdi = [c for c in cands if c["category"] == "cmdi"]
    assert cmdi
    assert cmdi[0]["checks"]["shell_flag"] is True


def test_cmdi_subprocess_arglist_safe():
    cands = taint_candidates({"app.py": SUBPROCESS_ARGLIST_SRC})
    cmdi = [c for c in cands if c["category"] == "cmdi"]
    assert not cmdi, cands


def test_path_traversal_open():
    cands = taint_candidates({"app.py": PT_SRC})
    pt = [c for c in cands if c["category"] == "path_traversal"]
    assert pt
    assert "open(" in pt[0]["sink_expr"]


def test_xss_concatenation_return():
    cands = taint_candidates({"app.py": XSS_SRC})
    xss = [c for c in cands if c["category"] == "xss"]
    assert xss
    assert xss[0]["func"] == "echo"


def test_interprocedural_taint_propagates():
    cands = taint_candidates({"app.py": INTERPROC_SRC})
    cross = [c for c in cands if c["category"] == "sqli" and c.get("cross_function")]
    assert cross
    assert cross[0]["func"] == "lookup"
    assert cross[0]["checks"].get("interprocedural")
    assert "call_chain" in cross[0]["evidence"]


def test_clean_repo_no_candidates():
    cands = taint_candidates({"app.py": "def hello():\n    return 'hi'\n"})
    assert cands == []


def test_dedupe_same_category_source_sink():
    src = '''
def one():
    arg = request.args.get("q")
    cur.execute(arg)

def two():
    arg = request.args.get("q")
    cur.execute(arg)
'''
    cands = taint_candidates({"app.py": src})
    sqli = [c for c in cands if c["category"] == "sqli"]
    assert len(sqli) == 1


def test_bare_return_and_empty_annassign_do_not_crash():
    src = '''
async def handler(items, ctx):
    x: int
    async with ctx():
        async for item in items:
            if not item:
                return
'''
    cands = taint_candidates({"app.py": src})
    assert cands == []


def test_untainted_params_and_fstrings_do_not_emit_empty_source_candidates():
    src = '''
from pathlib import Path

def report(data_dir, title, rank):
    p = Path(data_dir)
    lines = [f"## {rank}. {title}"]
    print(f"loading from {p}")
    return "\\n".join(lines)
'''
    cands = taint_candidates({"app.py": src})
    assert cands == [], cands


def test_source_snippet_points_to_source_line():
    cands = taint_candidates({"app.py": SQLI_SRC})
    sqli = [c for c in cands if c["category"] == "sqli"]
    assert sqli
    assert "request.args.get" in sqli[0]["source_snippet"]
    assert "cur.execute" not in sqli[0]["source_snippet"]

