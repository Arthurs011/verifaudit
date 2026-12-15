from app.agents.llm import LLMClient
from app.static_analysis.ast_model import extract_functions
from app.static_analysis.taint import scan_repo

SQLI_SRC = '''
import sqlite3
from flask import request

def login():
    user = request.args.get("user")
    query = "SELECT * FROM users WHERE name = '" + user + "'"
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(query)
    return cur.fetchall()
'''

CMDI_SRC = '''
import os
from flask import request

def run():
    cmd = request.args.get("cmd")
    os.system(cmd)
'''

PT_SRC = '''
from flask import request

def download():
    name = request.args.get("file")
    open("data/" + name).read()
'''

XSS_SRC = '''
from flask import request

def echo():
    msg = request.args.get("msg")
    return "<div>" + msg + "</div>"
'''

PARAM_SAFE_SRC = '''
import sqlite3

def login(user):
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (user,))
'''

SQLI_CONCAT_PARAM_SRC = '''
import sqlite3
from flask import request

def login():
    user = request.args.get("user")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + user + "' AND active = ?", (1,))
'''

SQLI_TAINTED_PARAM_SRC = '''
import sqlite3
from flask import request

def login():
    user = request.args.get("user")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (user,))
'''

SUBPROCESS_ARGLIST_SRC = '''
import subprocess
from flask import request

def execute_list():
    args = request.args.get("cmd")
    subprocess.run([args])
'''

SUBPROCESS_SHELL_SRC = '''
import subprocess
from flask import request

def execute_cmd():
    cmd = request.args.get("cmd")
    subprocess.run(cmd, shell=True)
'''

INTERPROC_SRC = '''
import sqlite3
from flask import request

def login():
    user = request.args.get("user")
    return lookup(user)

def lookup(name):
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
'''


def modules_from_sources(sources: dict[str, str]) -> tuple[dict, dict]:
    modules: dict = {}
    func_index: dict = {}
    for rel, src in sources.items():
        fns = extract_functions(src, rel)
        modules[rel] = {**fns, "__source__": src}
        for qual, info in fns.items():
            func_index[qual] = {
                "source": "\n".join(info.source_lines),
                "params": info.params,
                "calls": [c.callee for c in info.calls],
                "file": rel,
            }
    return modules, func_index


def taint_candidates(sources: dict[str, str]) -> list[dict]:
    modules, func_index = modules_from_sources(sources)
    return scan_repo(modules, func_index)


def write_repo_files(root, files: dict[str, str]) -> None:
    from pathlib import Path

    for rel, content in files.items():
        p = Path(root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)


VULN_REPO_FILES = {
    "app.py": SQLI_SRC + CMDI_SRC.split("\n\n", 1)[1] + PT_SRC.split("\n\n", 1)[1] + XSS_SRC.split("\n\n", 1)[1],
    "requirements.txt": "flask\nsqlite3\n",
    "tests/test_smoke.py": "def test_ok():\n    assert True\n",
}


class FakeLLM:
    def __init__(self, content: str = ""):
        self.total_tokens = 0
        self.content = content

    def chat(self, system, user, **kwargs):
        return self.content, 0

    def parse_json(self, content: str) -> dict:
        return LLMClient.parse_json(content)