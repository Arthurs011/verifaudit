import ast

from app.static_analysis.ast_model import extract_functions, is_assignment_target, safe_attr_name, unparse


def test_extract_functions_top_level():
    src = "def hello(a, b):\n    return a + b\n"
    fns = extract_functions(src)
    assert "hello" in fns
    assert fns["hello"].params == ["a", "b"]
    assert fns["hello"].line == 1


def test_extract_functions_class_method_qualified_names():
    src = "class User:\n    def get_name(self):\n        return 'x'\n"
    fns = extract_functions(src)
    assert "User.get_name" in fns


def test_extract_nested_function_qualified():
    src = "def outer():\n    def inner():\n        return 1\n    return inner()\n"
    fns = extract_functions(src)
    assert "outer" in fns
    assert "outer.inner" in fns


def test_extract_async_function():
    src = "async def fetch():\n    return 1\n"
    fns = extract_functions(src)
    assert "fetch" in fns


def test_extract_collects_calls_with_callee():
    src = "def go():\n    return foo(1, x=2)\n"
    fns = extract_functions(src)
    assert any(c.callee == "foo" for c in fns["go"].calls)
    call = next(c for c in fns["go"].calls if c.callee == "foo")
    assert call.line == 2


def test_extract_syntax_error_returns_empty():
    assert extract_functions("def broken(:\n") == {}


def test_source_lines_present():
    src = "def go():\n    return 1\n"
    fns = extract_functions(src)
    assert fns["go"].source_lines == ["def go():", "    return 1"]


def test_unparse_renders_ast():
    node = ast.parse("x + 1", mode="eval").body
    assert unparse(node) == "x + 1"


def test_safe_attr_name_strips_get_suffix():
    assert safe_attr_name("request.args.get") == "request.args"
    assert safe_attr_name("request.form.getlist") == "request.form"
    assert safe_attr_name("plain") == "plain"


def test_is_assignment_target():
    assert is_assignment_target(ast.Name(id="x"))
    assert is_assignment_target(ast.Attribute(value=ast.Name(id="a"), attr="b"))
    assert is_assignment_target(ast.Subscript(value=ast.Name(id="a"), slice=ast.Constant(0)))
    assert not is_assignment_target(ast.Constant(1))