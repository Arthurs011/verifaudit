from app.static_analysis.specs import Spec, get_specs, load_specs


def test_load_specs_categories():
    specs = load_specs()
    assert set(specs) == {"sqli", "cmdi", "path_traversal", "xss"}


def test_spec_field_mapping():
    specs = load_specs()
    sqli = specs["sqli"]
    assert sqli.cwe == "CWE-89"
    assert sqli.cwe_name == "SQL Injection"
    assert sqli.severity == "critical"
    assert sqli.sources and sqli.sinks and sqli.sanitizers


def test_spec_compiles_patterns():
    specs = load_specs()
    for spec in specs.values():
        assert all(p.pattern for p in spec._source_re)
        assert all(p.pattern for p in spec._sink_re)


def test_get_specs_cached():
    assert get_specs() is get_specs()


def test_spec_post_init_compiles_sanitizers():
    spec = Spec(key="k", cwe="x", cwe_name="n", severity="low", sanitizers=[{"patterns": ["\\bhtml\\.escape\\("]}])
    assert len(spec._sanitizer_re) == 1