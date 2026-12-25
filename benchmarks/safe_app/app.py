import html
import os
import sqlite3
import subprocess
from pathlib import Path
from types import SimpleNamespace

request = SimpleNamespace(args={}, form={}, values={})


def safe_login():
    user = request.args.get("user")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (user,))
    return "ok"


def safe_cmd():
    subprocess.run(["echo", "health"], check=False)
    return "ok"


def safe_path(data_dir):
    p = Path(data_dir)
    print(f"checked {p}")
    return os.path.basename(str(p))


def safe_render():
    msg = request.form.get("msg")
    return html.escape(msg or "")
