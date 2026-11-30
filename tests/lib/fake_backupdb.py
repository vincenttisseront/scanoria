#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Faux runuser des batteries b53 (sauvegardes globales, contrat 57) : psql,
pg_dump et pg_restore, sans PostgreSQL. L'état (destinations, credentials,
exécutions, réglage de la clé) vit dans $B53_DB (JSON) ; chaque requête SQL
reçue est ajoutée à $B53_DB.sql, avec ses variables -v, pour les contrôles.

pg_dump écrit « PGDMP » suivi d'un marqueur (B53_DUMP_MARK) ; pg_restore lit
l'entrée et échoue si elle ne commence pas par « PGDMP ». La version de schéma
est B53_SCHEMA (25 par défaut) pour scanoria, B53_CHECK_SCHEMA pour la base
jetable de vérification.
"""

import datetime
import json
import os
import sys
import uuid

DB = os.environ["B53_DB"]


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load():
    try:
        with open(DB, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {"destinations": {}, "credentials": {}, "runs": {}, "settings": {}}


def save(st):
    tmp = DB + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, indent=1, sort_keys=True)
    os.replace(tmp, DB)


def psql(args):
    variables = {}
    db = None
    i = 0
    while i < len(args):
        if args[i] == "-v" and "=" in args[i + 1]:
            k, v = args[i + 1].split("=", 1)
            variables[k] = v
            i += 2
            continue
        if args[i] == "-d":
            db = args[i + 1]
            i += 2
            continue
        i += 1
    sql = sys.stdin.read()
    with open(DB + ".sql", "a", encoding="utf-8") as f:
        f.write(json.dumps({"db": db, "vars": {k: v for k, v in variables.items() if k != "ON_ERROR_STOP"},
                            "sql": sql}) + "\n")
    if os.environ.get("B53_PSQL_FAIL") and os.environ["B53_PSQL_FAIL"] in sql:
        return 1
    st = load()
    out = ""
    v = variables.get
    if "FROM schema_migrations" in sql:
        out = os.environ.get("B53_CHECK_SCHEMA" if db == "scanoria_restore_check" else "B53_SCHEMA", "25")
    elif "DATABASE" in sql:
        out = ""
    elif "FROM backup_destinations d LEFT JOIN credentials" in sql:
        d = st["destinations"].get(v("dest"))
        if d:
            row = dict(d)
            c = st["credentials"].get(d.get("credential_id") or "")
            row.update(cred_kind=c and c["kind"], cred_username=c and c.get("username"),
                       secret_b64=c and c["secret_b64"])
            out = json.dumps(row)
    elif "WHERE d.enabled;" in sql:
        out = json.dumps([k for k, d in sorted(st["destinations"].items()) if d.get("enabled")])
    elif "appliance_settings s JOIN credentials" in sql:
        cid = st["settings"].get(v("key"))
        c = st["credentials"].get(cid or "")
        if c:
            out = json.dumps({"id": cid, "kind": c["kind"], "secret_b64": c["secret_b64"]})
    elif "FROM backup_runs r WHERE r.id" in sql:
        r = st["runs"].get(v("run"))
        if r:
            out = json.dumps({k: r.get(k) for k in ("id", "destination_id", "trigger", "status", "sha256",
                                                    "size_bytes", "contents", "created_at")})
    elif sql.startswith("INSERT INTO backup_runs (destination_id, trigger)"):
        rid = str(uuid.uuid4())
        st["runs"][rid] = {"id": rid, "destination_id": v("dest"), "trigger": v("trigger"), "status": "pending",
                           "created_at": now(), "restore_tested_at": None}
        out = rid
    elif sql.startswith("INSERT INTO backup_runs (id,"):
        if v("run") not in st["runs"]:
            st["runs"][v("run")] = {"id": v("run"), "destination_id": v("dest"), "trigger": "manual",
                                    "status": "succeeded", "created_at": v("at"), "finished_at": v("at"),
                                    "size_bytes": int(v("size")), "sha256": v("sha"),
                                    "contents": json.loads(v("contents")), "restore_tested_at": None}
    elif "SET status = 'running'" in sql:
        r = st["runs"].get(v("run"))
        if r and r["status"] == "pending":
            r.update(status="running", started_at=now(), error=None)
            out = r["id"]
    elif "SET status = 'succeeded'" in sql:
        r = st["runs"][v("run")]
        r.update(status="succeeded", finished_at=now(), size_bytes=int(v("size")), sha256=v("sha"),
                 contents=json.loads(v("contents")), error=None)
    elif "SET status = 'failed'" in sql and "interrupted" not in sql:
        r = st["runs"].get(v("run"))
        if r and r["status"] in ("pending", "running"):
            r.update(status="failed", finished_at=now(), error=v("err"))
    elif "SET restore_tested_at" in sql:
        r = st["runs"][v("run")]
        r["restore_tested_at"] = now()
        if v("contents"):
            r["contents"] = json.loads(v("contents"))
    elif "UPDATE backup_destinations SET last_test_at" in sql:
        d = st["destinations"][v("dest")]
        d.update(last_test_at=now(), last_error=v("err") or None)
    elif "json_agg(id::text) FROM backup_runs" in sql:
        out = json.dumps(sorted(st["runs"]))
    elif "DISTINCT ON (r.destination_id)" in sql:
        due = []
        for did, d in sorted(st["destinations"].items()):
            if not d.get("enabled"):
                continue
            runs = [r for r in st["runs"].values() if r["destination_id"] == did]
            if any(r.get("restore_tested_at") for r in runs):
                continue
            ok = sorted((r for r in runs if r["status"] == "succeeded"), key=lambda r: r.get("finished_at") or "")
            if ok:
                due.append(ok[-1]["id"])
        out = json.dumps(due)
    save(st)
    if out:
        sys.stdout.write(out + "\n")
    return 0


def main():
    args = sys.argv[1:]
    if "--" in args:
        args = args[args.index("--") + 1:]
    if not args:
        return 0
    tool = os.path.basename(args[0])
    if tool == "psql":
        return psql(args[1:])
    if tool == "pg_dump":
        sys.stdout.write("PGDMP" + os.environ.get("B53_DUMP_MARK", "fake-dump") + "\n")
        return 0
    if tool == "pg_restore":
        data = sys.stdin.buffer.read()
        with open(DB + ".restored", "ab") as f:
            f.write(data[:64] + b"\n")
        return 0 if data.startswith(b"PGDMP") else 1
    if tool in ("dropdb", "createdb"):
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
