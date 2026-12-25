from app.static_analysis.js_scan import scan_js_ts_repo


def test_js_scan_detects_xss_and_ignores_sanitized(tmp_path):
    (tmp_path / "page.tsx").write_text(
        "export function Unsafe({ html }: { html: string }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
        "}\n"
        "export function Safe({ html }: { html: string }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;\n"
        "}\n"
    )
    files, cands = scan_js_ts_repo(tmp_path)
    assert files == ["page.tsx"]
    assert len(cands) == 1
    assert cands[0]["category"] == "xss"
    assert cands[0]["cwe"] == "CWE-79"
    assert cands[0]["func"] == "Unsafe"
    assert cands[0]["checks"]["language"] == "js_ts"


def test_js_scan_detects_sqli_cmdi_traversal_eval(tmp_path):
    (tmp_path / "api.ts").write_text(
        "import fs from 'fs';\n"
        "import { exec } from 'child_process';\n"
        "export async function handler(req: any, res: any) {\n"
        "  const id = req.query.id;\n"
        "  db.query(`SELECT * FROM users WHERE id = ${id}`);\n"
        "  exec(`ping -c 1 ${req.query.host}`);\n"
        "  fs.readFile(path.join('/data', req.params.file));\n"
        "  eval(req.body.expr);\n"
        "}\n"
    )
    _, cands = scan_js_ts_repo(tmp_path)
    cats = {c["category"] for c in cands}
    assert {"sqli", "cmdi", "path_traversal", "code_injection"} <= cats
    assert all(c["checks"]["user_input"] for c in cands)


def test_js_scan_skips_comments_and_node_modules(tmp_path):
    (tmp_path / "clean.ts").write_text(
        "// eval(userInput)\n"
        "/* db.query(`SELECT * FROM t WHERE x = ${y}`) */\n"
        "export const msg = 'hello';\n"
    )
    nm = tmp_path / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text("eval(x);\n")

    files, cands = scan_js_ts_repo(tmp_path)
    assert files == ["clean.ts"]
    assert cands == []


def test_js_scan_redacts_hardcoded_secrets(tmp_path):
    fake_aws = "AKIA" + "1234567890ABCDEF"
    (tmp_path / "cfg.js").write_text(f"export const aws = '{fake_aws}';\n")
    _, cands = scan_js_ts_repo(tmp_path)
    assert len(cands) == 1
    assert cands[0]["category"] == "hardcoded_secret"
    assert fake_aws not in cands[0]["sink_expr"]
    assert fake_aws not in cands[0]["sink_snippet"]
