# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
# Cas annotés des règles de teinte étendues (1.6.1, Q1) : jamais exécuté.
import os, pickle, shlex, subprocess, uuid
from flask import request, render_template_string
from fastapi import FastAPI
from markupsafe import Markup, escape

app = FastAPI()


def cmd(db):
    host = request.args.get("host")
    # ruleid: scanoria-python-taint-command
    subprocess.run("ping " + host, shell=True)  # nosec B602  # faille voulue, jamais exécutée
    # ok: scanoria-python-taint-command
    subprocess.run(["ping", host])
    # ok: scanoria-python-taint-command
    os.system("ping " + shlex.quote(host))  # nosec B605  # cas sûr de la règle, jamais exécuté


def code():
    expr = request.form["e"]
    # ruleid: scanoria-python-taint-code
    eval(expr)
    # ruleid: scanoria-python-taint-code
    return render_template_string("<p>" + expr + "</p>")


def code_ok():
    # ok: scanoria-python-taint-code
    return render_template_string("<p>{{ v }}</p>", v=request.args["v"])


def sql(cur):
    q = "SELECT * FROM t WHERE name = '%s'" % request.args.get("n")
    # ruleid: scanoria-python-taint-sql
    cur.execute(q)
    # ok: scanoria-python-taint-sql
    cur.execute("SELECT * FROM t WHERE name = %s", (request.args.get("n"),))
    # ok: scanoria-python-taint-sql
    cur.execute("SELECT * FROM t WHERE id = %d" % int(request.args.get("id")))


@app.get("/users/{name}")
def user(name: str, cur):
    # ruleid: scanoria-python-taint-sql
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")


@app.get("/items/{ref}")
def item(ref: uuid.UUID, cur):
    # ok: scanoria-python-taint-sql
    cur.execute(f"SELECT * FROM items WHERE ref = '{ref}'")


def load():
    # ruleid: scanoria-python-taint-deserialization
    return pickle.loads(request.data)


def page():
    # ruleid: scanoria-python-taint-xss
    a = Markup("<b>" + request.args["x"] + "</b>")
    # ok: scanoria-python-taint-xss
    return a + Markup("<b>" + escape(request.args["x"]) + "</b>")
