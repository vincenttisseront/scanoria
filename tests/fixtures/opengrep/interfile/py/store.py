# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
# Entrée dans un fichier, puits dans un autre (1.5.1, Q1) : jamais exécuté.
def read_doc(name):
    path = "/srv/" + name
    # flow: interfile/py/views.py:9
    # ruleid: scanoria-python-taint-path
    return open(path).read()


def find(cur, text):
    query = "SELECT * FROM docs WHERE title = '%s'" % text
    # flow: interfile/py/views.py:14
    # ruleid: scanoria-python-taint-sql
    return cur.execute(query)


def health(cur):
    # ok: scanoria-python-taint-sql
    return cur.execute("SELECT 1")
