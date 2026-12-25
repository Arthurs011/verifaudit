import os
import sqlite3
import subprocess
from types import SimpleNamespace

request = SimpleNamespace(args={}, form={}, values={})


def login():
    user = request.args.get("user")
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    query = "SELECT * FROM users WHERE name = '" + user + "'"
    cur.execute(query)
    return "ok"


def ping():
    cmd = request.args.get("cmd")
    os.system(cmd)
    return "done"


def read_doc():
    name = request.args.get("file")
    with open("/srv/docs/" + name) as fh:
        return fh.read()


def greet():
    msg = request.form.get("msg")
    return "<h1>" + msg + "</h1>"


def safe_search():
    q = request.args.get("q")
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM items WHERE name = ?", (q,))
    return "ok"


def safe_ls():
    subprocess.run(["ls", "-l"], check=False)
    return "listed"


def safe_hello():
    name = "world"
    print(f"greeting {name}")
    return "hello"
