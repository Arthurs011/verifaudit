from app.repository.analyzer import RepoIndex
from app.repository.graph import build_security_graph


def _index(tmp_path):
    (tmp_path / "a.py").write_text(
        "def alpha():\n    return beta()\n\n\ndef beta():\n    return 1\n"
    )
    (tmp_path / "b.py").write_text("def gamma():\n    return alpha()\n")
    index = scan(tmp_path)
    return index


def scan(root):
    from app.repository.analyzer import scan_repo

    return scan_repo(root)


def test_build_security_graph_nodes_and_edges(tmp_path):
    g = build_security_graph(_index(tmp_path))
    result = g.finalize()
    assert result["statistics"]["node_count"] > 0
    node_types = result["statistics"]["node_types"]
    assert node_types.get("file") == 2
    assert node_types.get("function", 0) >= 3


def test_build_security_graph_call_edges(tmp_path):
    g = build_security_graph(_index(tmp_path)).finalize()
    call_edges = [e for e in g["edges"] if e["kind"] == "calls"]
    assert call_edges, g["edges"]


def test_add_node_dedupes():
    g = build_security_graph(RepoIndex(root=__import__("pathlib").Path(".")))
    g.add_node("n1", "a", "file")
    g.add_node("n1", "a", "file", path="x.py")
    assert len(g.nodes) == 1