# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
# Entrée dans un fichier, puits dans un autre (1.6.1, Q1) : jamais exécuté.
from flask import request
from interfile.py.store import find, read_doc


def view():
    name = request.args.get("name")
    return read_doc(name)


def search(cur):
    return find(cur, request.args.get("q"))
