import os
import sqlite3
from flask import Flask, request

app = Flask(__name__)

@app.route("/login")
def login():
    user = request.args.get("user")
    conn = sqlite3.connect("db.sqlite")
    cur = conn.cursor()
    query = "SELECT * FROM users WHERE name = '" + user + "'"
    cur.execute(query)
    return "ok"

@app.route("/run")
def run():
    cmd = request.args.get("cmd")
    os.system(cmd)
    return "ran"

@app.route("/dl")
def download():
    name = request.args.get("file")
    with open("/srv/files/" + name) as f:
        return f.read()

@app.route("/echo")
def echo():
    msg = request.form.get("msg")
    return "<html><body>" + msg + "</body></html>"
