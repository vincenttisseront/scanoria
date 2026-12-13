# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
# Cas annotés des règles de teinte Python (1.2.1, P2) : jamais exécuté.
import os
import requests
from flask import redirect, request, send_file, url_for


def download():
    name = request.args.get("f")
    # ruleid: scanoria-python-taint-path
    return send_file(os.path.join("/data", name))


def download_safe():
    # ok: scanoria-python-taint-path
    return send_file(os.path.join("/data", os.path.basename(request.args.get("f"))))


def read_form():
    # ruleid: scanoria-python-taint-path
    with open("/srv/" + request.form["x"]) as fh:
        return fh.read()


def proxy():
    # ruleid: scanoria-python-taint-ssrf
    return requests.get(request.args["u"]).text


def proxy_fixed():
    # ok: scanoria-python-taint-ssrf
    return requests.get("https://api.exemple.test/v1", params={"q": request.args["q"]}).text


def back():
    # ruleid: scanoria-python-taint-redirect
    return redirect(request.args.get("next"))


def home():
    # ok: scanoria-python-taint-redirect
    return redirect(url_for("home"))


def proxy_kw():
    # ruleid: scanoria-python-taint-ssrf
    return requests.get(url=request.args["u"]).text
