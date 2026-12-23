#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b69-contexte — contexte d'un résultat relu dans les sources (1.4.19), sans root
# ni conteneur : runner.annotate_context note « NOSONAR » et les règles sans objet
# (boucle locale, capacités réduites, surcouche Compose, ports web, mandataire du
# socket Docker, SQL constant, image de base étiquetée). Chaque cas a son
# contraire, qui reste un résultat ordinaire ; chemins hostiles, lien symbolique
# et sortie illisible ne changent rien.
# Dépendances : bash, python3.

# shellcheck disable=SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/root"
export SCANORIA_TEST_ROOT="$TMP/root"

ok() { echo + >> "$TMP/tally"; printf 'ok   %s\n' "$1"; }
ko() { echo - >> "$TMP/tally"; printf 'FAIL %s\n' "$1"; }
command -v python3 > /dev/null || { echo "outil manquant : python3" >&2; exit 2; }
report() {
	while IFS= read -r line; do
		case "$line" in
			"ok "*) ok "${line#ok }" ;;
			"ko "*) ko "${line#ko }" ;;
			*) printf '     %s\n' "$line" ;;
		esac
	done
}

python3 -I -B - "$PYLIB" << 'PYEOF' | report || ko "bloc Python interrompu"
import json, os, sys, tempfile
sys.path.insert(0, sys.argv[1])
from scanoria import runner, sourcecontext as sc
def check(label, cond): print(("ok " if cond else "ko ") + label)

d = tempfile.mkdtemp()
src = os.path.join(d, "src")
os.makedirs(src)
def put(name, text):
    p = os.path.join(src, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)
def at(name, needle, nth=1):
    with open(os.path.join(src, name), encoding="utf-8") as f:
        return [i for i, t in enumerate(f, 1) if needle in t][nth - 1]
def run(tool, rule, name, line, extra=None):
    res = {"ruleId": rule, "message": {"text": "m"}, "locations": [
        {"physicalLocation": {"artifactLocation": {"uri": name}, "region": {"startLine": line}}}]}
    res.update(extra or {})
    path = os.path.join(d, "out.sarif")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool}}, "results": [res]}]}, f)
    runner.annotate_context(path, src, tool)
    with open(path, encoding="utf-8") as f:
        out = json.load(f)["runs"][0]["results"][0]
    return (out.get("properties") or {}).get(sc.PROP), bool(out.get("suppressions"))

HTTP, HTTPS_CK, TLS_CK = "2e8d4922-8362-4606-8c14-aa10466a1ce3", "CKV2_ANSIBLE_1", "CKV_ANSIBLE_1"
put("play.yml", """- name: local
  ansible.builtin.uri:
    url: "http://127.0.0.1:{{ item.port }}/health"
- name: distant
  ansible.builtin.uri:
    url: "http://app.exemple.test/health"
- name: piege
  ansible.builtin.uri:
    url: "http://127.0.0.1.exemple.test/"
- name: hote variable
  ansible.builtin.uri:
    url: "http://127.0.0.1:{{ p }}.exemple.test/"
- name: identifiants
  ansible.builtin.uri:
    url: "http://127.0.0.1:80@app.exemple.test/"
- name: relu
  ansible.builtin.uri:
    url: "http://{{ hote }}/health"  # NOSONAR - test de fumee
    validate_certs: false
- name: regle visee
  ansible.builtin.uri:
    url: "http://{{ hote }}/x"  # NOSONAR yaml:S5332
""")
check("boucle locale : KICS sur la ligne, Checkov sur la tâche",
      run("kics", HTTP, "play.yml", at("play.yml", "url:")) == ("loopback", False)
      and run("checkov", HTTPS_CK, "play.yml", 1) == ("loopback", False))
check("hôte distant, nom ou identifiants trompeurs : résultat gardé",
      all(run("checkov", HTTPS_CK, "play.yml", at("play.yml", "- name: " + n)) == (None, False)
          for n in ("distant", "piege", "hote variable", "identifiants")))
relu = at("play.yml", "- name: relu")
check("NOSONAR sur la ligne jugée : annoté", run("checkov", HTTPS_CK, "play.yml", relu) == (None, True))
check("NOSONAR sur une autre ligne de la tâche : rien", run("checkov", TLS_CK, "play.yml", relu) == (None, False))
check("NOSONAR suivi d'une règle de SonarQube : rien",
      run("checkov", HTTPS_CK, "play.yml", at("play.yml", "- name: regle")) == (None, False))
check("vulnérabilité et module non concerné : jamais annotés",
      run("trivy", "CVE-2026-0001", "play.yml", relu + 2) == (None, False)
      and run("gitleaks", "generic-api-key", "play.yml", relu + 2) == (None, False))

CAPS, SOCK, PORTS, OPT = (sc.CAPS_RULE[1], "d6355c88-1e8d-49e9-b2f2-f8a1ca12c75b", sc.PORTS_RULE[1], sc.SECURITY_OPT_RULE[1])
put("docker-compose.yml", """services:
  reduit:
    image: a:1
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    cap_add:
      - CHOWN   # droits du volume
      - NET_BIND_SERVICE
    ports:
      - "80:80"
      - "443:443"
      - "127.0.0.1:8080:8080"
  admin:
    image: b:1
    cap_drop: [ALL]
    cap_add: [SYS_ADMIN]
    ports:
      - "80:80"
      - "5432:5432"
  sans_drop:
    image: c:1
    cap_add:
      - CHOWN
  privilegie:
    image: d:1
    privileged: true
    cap_drop: [ALL]
    cap_add: [CHOWN]
""")
put("docker-compose.logs.yml", """services:
  mandataire:
    image: tecnativa/docker-socket-proxy:v0.5.0
    environment:
      CONTAINERS: 1
      POST: 0
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  ouvert:
    image: tecnativa/docker-socket-proxy:v0.5.0
    environment:
      - POST=1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  direct:
    image: outil:1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  reduit:
    environment:
      A: b
  sans_drop:
    environment:
      A: b
  inconnu:
    environment:
      A: b
""")
C, L = "docker-compose.yml", "docker-compose.logs.yml"
caps = [run("kics", CAPS, C, at(C, "cap_add", n))[0] for n in (1, 2, 3, 4)]
check("cap_add après cap_drop ALL : moins de droits que par défaut", caps[0] == "reduced-capabilities")
check("SYS_ADMIN, sans cap_drop ou privilégié : résultats gardés", caps[1:] == [None] * 3)
check("ports 80 et 443 : service web ; base de données publiée : gardée",
      [run("kics", PORTS, C, at(C, "ports:", n))[0] for n in (1, 2)] == ["public-web-port", None])
check("socket Docker : mandataire en lecture seulement ; ouvert en écriture ou direct : gardés",
      [run("kics", SOCK, L, at(L, "docker.sock", n))[0] for n in (1, 2, 3)] == ["docker-socket-proxy", None, None])
over = {s: [run("kics", r, L, at(L, "  %s:" % s))[0] for r in (CAPS, OPT)] for s in ("reduit", "sans_drop", "inconnu", "mandataire")}
check("surcouche : réglage lu dans le fichier Compose principal", over["reduit"] == ["compose-overlay"] * 2)
check("surcouche sans réglage, service absent ou complet : gardés",
      over["sans_drop"] == over["inconnu"] == over["mandataire"] == [None, None])
put("privilegie.yml", """services:
  m:
    image: tecnativa/docker-socket-proxy:v0.5.0
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
""")
check("mandataire privilégié : gardé", run("kics", SOCK, "privilegie.yml", 6) == (None, False))
put("ancre.yml", "services:\n  a: &base\n    cap_drop: [ALL]\n    cap_add: [CHOWN]\n")
check("ancre YAML : dans le doute, gardé", run("kics", CAPS, "ancre.yml", 4) == (None, False))

put("migration.py", '''from ailleurs import _IMPORTEE
_TABLE = "liens"
_CALCULEE = _TABLE + suffixe()
def upgrade(nom):
    op.execute(f"UPDATE {_TABLE} SET a = '' WHERE a IS NULL")
    op.execute(
        f"DELETE FROM {_TABLE} WHERE id NOT IN ("
        f"SELECT MIN(id) FROM {_TABLE})"
    )
    op.execute(f"DROP TABLE {nom}")
    op.execute(f"DROP TABLE {_CALCULEE}")
    op.execute(f"DROP TABLE {_IMPORTEE}")
    op.execute(f"DELETE FROM {_TABLE} WHERE a = '%s'" % nom)
    op.execute(
        f"DELETE FROM {_TABLE} WHERE a = "
        f"{nom}"
    )
''')
put("tuple.py", """T = "liens"
U = "liens"
V = "liens"
T, _ = args.get('t'), 0
(a, U) = args
for V in args: pass
op.execute(f"DELETE FROM {T}")
op.execute(f"DELETE FROM {U}")
op.execute(f"DELETE FROM {V}")
""")
check("constante réaffectée (plusieurs noms, boucle) : gardée", [run("bandit", "B608", "tuple.py", n)[0] for n in (7, 8, 9)] == [None] * 3)
M = "migration.py"
def sql(needle, nth=1): return run("bandit", "B608", M, at(M, needle, nth))[0]
check("SQL fait de constantes du fichier : sur une ligne ou plusieurs",
      sql("UPDATE") == sql("DELETE FROM") == "constant-sql"
      and run("opengrep", "regles.scanoria-python-sql-format", M, at(M, "op.execute(", 2))[0] == "constant-sql")
check("paramètre, valeur calculée ou importée, formatage % : gardés",
      [sql("{nom}"), sql("{_CALCULEE}"), sql("{_IMPORTEE}"), sql("% nom"), sql("DELETE FROM", 3)] == [None] * 5)

put("Dockerfile", "ARG A=r.exemple.test/py:3.14\nARG B=r.exemple.test/py:latest\nARG D=r.exemple.test:5000/py\nFROM ${A} AS a\nFROM ${B}\nFROM $D\nFROM $E\n")
check("image de base : étiquette précise écartée ; latest, port seul, ARG absent gardés",
      [run("checkov", "CKV_DOCKER_7", "Dockerfile", n)[0] for n in (4, 5, 6, 7)] == ["tagged-base-image", None, None, None])

os.symlink(os.path.join(src, "play.yml"), os.path.join(src, "lien.yml"))
check("lien symbolique, chemin hostile, ligne hors du fichier : rien",
      run("kics", HTTP, "lien.yml", 3) == run("kics", HTTP, "../src/play.yml", 3) == run("kics", HTTP, "play.yml", 9999) == (None, False))
check("raison écrite par la sortie de l'outil : retirée",
      run("kics", HTTP, "play.yml", 6, {"properties": {sc.PROP: "loopback"}}) == (None, False))
import time
def many(tool, rule, name, count, lines):
    path = os.path.join(d, "gros.sarif")
    with open(path, "w") as f:
        json.dump({"version": "2.1.0", "runs": [{"results": [{"ruleId": rule, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": name}, "region": {"startLine": 1 + i % lines}}}]} for i in range(count)]}]}, f)
    t = time.monotonic(); runner.annotate_context(path, src, tool); return time.monotonic() - t
put("long.yml", "url: http://a # NOSONAR" + " " * 900000 + "x\n")
put("espaces.yml", "services:\n" + "".join("  s%d:\n    image: a%sb\n" % (i, " " * 900) for i in range(1000)))
put("noms.py", "T = 'a'\n" + ("x(f'{T}') ; " + "T: " * 300 + "\n") * 1000)
put("services.yml", "services:\n" + "".join("  s%d:\n    cap_add:\n      - CHOWN\n" % i for i in range(5000)))
spent = [many("kics", HTTP, "long.yml", 5000, 1), many("kics", CAPS, "espaces.yml", 5000, 2000),
         many("bandit", "B608", "noms.py", 5000, 1000), many("kics", CAPS, "services.yml", 5000, 15000)]
check("fichiers piégés, 5 000 résultats : moins de 10 s chacun (%s)" % ", ".join("%.1f" % s for s in spent), max(spent) < 10)
bad = os.path.join(d, "bad.sarif")
with open(bad, "w") as f: f.write("{pas du json")
check("sortie illisible : intacte", runner.annotate_context(bad, src, "kics") == 0 and open(bad).read() == "{pas du json")
bad2 = os.path.join(d, "bad2.sarif")
with open(bad2, "w") as f: json.dump({"runs": [{"results": [None, 3, {"locations": [None]}, {"ruleId": 4, "locations": {"a": 1}}]}, 7]}, f)
check("document mal formé : aucune erreur", runner.annotate_context(bad2, src, "kics") == 0)
PYEOF

total=$(wc -l < "$TMP/tally"); failed=$(grep -c '^-' "$TMP/tally" || true)
echo "b69 : $((total - failed))/$total"
[[ $failed -eq 0 ]]
