#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b47 — registres surveillés (H10) et DefectDojo de la 0.10 (chantier B),
# sans root ni conteneur :
#   1. manifestes : defectdojo (service, deux images épinglées, conteneurs
#      annexes, PostgreSQL, libellé, licence), trivy, grype et syft (analyse
#      d'une archive d'image par scan.image_command) ;
#   2. conteneurs annexes (service.sidecars) : manifestes hostiles refusés par
#      catalogverify, unités Quadlet générées (dépendances, point d'entrée,
#      volumes partagés, aucun port publié, confinement) ;
#   3. source « image » du runner (imagesrc.py) : archive OCI valide copiée en
#      lecture seule, empreinte qui ne correspond pas, chemins piégés, lien
#      symbolique, archive absente ; schéma de tâche ;
#   4. mise en service de DefectDojo (dojo.py) face à un faux serveur : jeton
#      d'API de l'administrateur, contrôle du jeton, jeton chiffré pour la
#      console (seal.mjs, relu par unseal.mjs avec la clé de la console),
#      mot de passe inconnu, réinitialisation par le shell Django (stdin) ;
#   5. client de registre de la console (contrat 51) contre un faux registre
#      (redirections, réponses hostiles) : Vitest registry-client.
# Dépendances : bash, python3 (PyYAML, jsonschema), jq, node.

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
MC="$ROOT/tests/lib/modcheck.py"
TMP=$(mktemp -d)
PIDS=()
cleanup() {
	for p in "${PIDS[@]}"; do kill "$p" 2> /dev/null || true; done
	chmod -R u+rwX "$TMP" 2> /dev/null || true
	rm -rf "$TMP"
}
trap cleanup EXIT
for t in python3 jq node; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
python3 -c 'import yaml, jsonschema' 2> /dev/null || { echo "python3-yaml et python3-jsonschema requis" >&2; exit 2; }

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
check() { local l=$1; shift; if "$@" > "$TMP/last.log" 2>&1; then ok "$l"; else ko "$l"; sed 's/^/     /' "$TMP/last.log" | head -n 10; fi; }
yq() { python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))))' "$1"; }
export PYLIB

# --- 1. Manifestes ------------------------------------------------------------------------
check "defectdojo : manifeste conforme" python3 "$MC" manifest "$ROOT/modules/defectdojo/module.yaml"
check "dépôt : tous les modules et leurs liens" python3 "$MC" repo "$ROOT"
yq "$ROOT/modules/defectdojo/module.yaml" > "$TMP/dd.json"
expect "defectdojo : type service, libellé defectdojo" "$(jq -r '[.type, .hostname] | join(" ")' "$TMP/dd.json")" "service defectdojo"
expect "defectdojo : licence BSD-3-Clause vérifiée" "$(jq -r '[.license.spdx, .license.restrictions, (.license.verified_at | test("^2026-"))] | map(tostring) | join(" ")' "$TMP/dd.json")" "BSD-3-Clause none true"
expect "defectdojo : appliance 0.10 requise" "$(jq -r .requires.appliance "$TMP/dd.json")" ">=0.10.0"
expect "defectdojo : PostgreSQL de l'appliance" "$(jq -r .needs.postgres "$TMP/dd.json")" true
jq -e '[.image, .service.sidecars[].image] | all(test("@sha256:[0-9a-f]{64}$"))' "$TMP/dd.json" > /dev/null \
	&& ok "defectdojo : trois conteneurs, images épinglées par empreinte" || ko "defectdojo : image non épinglée"
expect "defectdojo : conteneurs annexes uwsgi et celery" "$(jq -r '[.service.sidecars[].name] | join(",")' "$TMP/dd.json")" "uwsgi,celery"
expect "defectdojo : aucun Redis ni Valkey (courtier SQLite partagé)" \
	"$(jq -r '[(.service.env.DD_CELERY_BROKER_URL | split(":")[0]), ([.image, .service.sidecars[].image] | map(test("redis|valkey")) | any)] | map(tostring) | join(" ")' "$TMP/dd.json")" "sqla+sqlite false"
expect "defectdojo : aucune sortie Internet" "$(jq -r '(.service.egress // []) | length' "$TMP/dd.json")" 0
jq -e '.resources.min_ram_mb >= 3072 and .resources.min_cpu >= 2' "$TMP/dd.json" > /dev/null && ok "defectdojo : ressources déclarées" || ko "defectdojo : ressources sous-estimées"
expect "defectdojo : export actif par défaut" "$(jq -r .options.properties.export.default "$TMP/dd.json")" true
expect "defectdojo : mot de passe admin et clés par secrets" \
	"$(jq -r '[.service.secrets[].name] | sort | join(",")' "$TMP/dd.json")" "admin-password,credential-key,db-password,secret-key"
jq -e '[.service.env | to_entries[] | select(.key | test("PASSWORD|SECRET|KEY$"))] | length == 0' "$TMP/dd.json" > /dev/null \
	&& ok "defectdojo : aucun secret en clair dans l'environnement" || ko "defectdojo : secret dans l'environnement"
for id in trivy grype syft; do
	yq "$ROOT/modules/$id/module.yaml" > "$TMP/$id.json"
	jq -e '.scan.inputs | index("image")' "$TMP/$id.json" > /dev/null && ok "$id : entrée image" || ko "$id : entrée image absente"
	jq -e '.scan.image_command | map(select(test("/src/image.tar"))) | length == 1' "$TMP/$id.json" > /dev/null \
		&& ok "$id : archive d'image lue hors ligne (/src/image.tar)" || ko "$id : image_command"
	expect "$id : aucun réseau" "$(jq -r .scan.network "$TMP/$id.json")" none
done
jq -e '.scan.image_command | index("--offline-scan") and index("--skip-db-update")' "$TMP/trivy.json" > /dev/null \
	&& ok "trivy : image analysée sans mise à jour en ligne" || ko "trivy : options hors ligne"

# --- 2. Conteneurs annexes ------------------------------------------------------------------
T="$TMP/root"
STUBS="$TMP/stubs"
mkdir -p "$T/var/lib/scanoria/images" "$T/var/lib/scanoria/console" "$T/etc" "$T/run/scanoria" "$STUBS"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"
python3 - "$ROOT" > "$TMP/sidecars.out" <<'EOF'
import copy, json, sys, yaml
sys.path.insert(0, sys.argv[1] + "/src/rootfs/usr/lib/scanoria/py")
from scanoria import catalogverify, quadlet, services
from scanoria.common import Fail
m = yaml.safe_load(open(sys.argv[1] + "/modules/defectdojo/module.yaml"))
catalogverify.check_module(copy.deepcopy(m))
print("valide\toui")
pin = "docker.io/exemple/app@sha256:" + "a" * 64
def side(**kw):
    s = {"name": "annexe", "image": pin}
    s.update(kw)
    return s
cases = {
    "nom invalide": [side(name="Annexe")],
    "image non épinglée": [side(image="docker.io/exemple/app:latest")],
    "commande avec saut de ligne": [side(command=["a\nExecStartPre=/bin/sh"])],
    "commande avec guillemet": [side(command=['a"b'])],
    "point d'entrée relatif": [side(entrypoint="entrypoint.sh")],
    "volume non déclaré": [side(volumes=["inconnu"])],
    "noms en double": [side(), side()],
    "plus de quatre": [side(name="a%d" % i) for i in range(5)],
    "mémoire excessive": [side(memory_mb=999999)],
}
for label, sc in cases.items():
    h = copy.deepcopy(m)
    h["service"]["sidecars"] = sc
    try:
        catalogverify.check_module(h)
        print("%s\tnon" % label)
    except Fail:
        print("%s\toui" % label)
    except Exception as e:  # noqa: BLE001
        print("%s\texception %r" % (label, e))
sc = yaml.safe_load(open(sys.argv[1] + "/modules/trivy/module.yaml"))
sc["service"] = {"sidecars": [side()]}
try:
    catalogverify.check_module(sc)
    print("annexe sur un scanner\tnon")
except Fail:
    print("annexe sur un scanner\toui")
secs = [(services.podman_secret("defectdojo", n), n, env) for n, env in services.secrets_of(m)]
units = quadlet.render(m, 18100, True, True, secrets=secs)
json.dump(units, open(sys.argv[1] + "/.b47-units.json", "w"))
# Environnement réel : chaque valeur passe le jeu de caractères sûr, hôtes Django précis.
import os
from scanoria import common, modules
os.makedirs(common.ETC, exist_ok=True)
json.dump({"fqdn": "analyse.exemple.test"}, open(common.ETC + "/appliance.json", "w"))
env = dict(l.split("=", 1) for l in quadlet.render_env(m["service"]["env"], modules.env_values(m, {"host_port": 18100, "subnet": 0}, {"export": True})))
print("hôtes Django limités à l'application et à la boucle locale\t%s" % ("oui" if env.get("DD_ALLOWED_HOSTS") == "defectdojo.analyse.exemple.test,127.0.0.1" else env.get("DD_ALLOWED_HOSTS")))
EOF
while IFS=$'\t' read -r label verdict; do expect "annexes : $label refusé (ou accepté si valide)" "$verdict" oui; done < "$TMP/sidecars.out"
mv "$ROOT/.b47-units.json" "$TMP/units.json"
U() { jq -r --arg k "$1" '.[$k] // ""' "$TMP/units.json"; }
main=$(U scanoria-mod-defectdojo.container)
uwsgi=$(U scanoria-mod-defectdojo_uwsgi.container)
celery=$(U scanoria-mod-defectdojo_celery.container)
grep -qx 'Requires=scanoria-mod-defectdojo_uwsgi.service scanoria-mod-defectdojo_celery.service' <<< "$main" \
	&& ok "quadlet : le service principal requiert ses annexes" || ko "quadlet : Requires des annexes"
grep -qx 'PartOf=scanoria-mod-defectdojo.service' <<< "$uwsgi" && grep -qx 'PartOf=scanoria-mod-defectdojo.service' <<< "$celery" \
	&& ok "quadlet : annexes arrêtées avec le service" || ko "quadlet : PartOf"
grep -qx 'PodmanArgs=--entrypoint=/entrypoint-initializer.sh' <<< "$uwsgi" && grep -qx 'Exec="/entrypoint-uwsgi.sh"' <<< "$uwsgi" \
	&& ok "quadlet : initialisation puis uwsgi" || ko "quadlet : point d'entrée de uwsgi"
grep -qx 'PodmanArgs=--entrypoint=/entrypoint-celery-worker.sh' <<< "$celery" && ok "quadlet : worker Celery" || ko "quadlet : celery"
for u in uwsgi celery; do
	text=$(U "scanoria-mod-defectdojo_$u.container")
	grep -q '^PublishPort=' <<< "$text" && ko "quadlet : $u publie un port" || ok "quadlet : $u ne publie aucun port"
	grep -qx 'DropCapability=ALL' <<< "$text" && grep -qx 'NoNewPrivileges=true' <<< "$text" && grep -qx 'Pull=never' <<< "$text" \
		&& ok "quadlet : $u confiné (capacités, privilèges, image préchargée)" || ko "quadlet : confinement de $u"
	grep -qx 'Network=scanoria-mod-defectdojo.network' <<< "$text" && ! grep -q '_scan.network' <<< "$text" \
		&& ok "quadlet : $u sur le réseau du module seulement" || ko "quadlet : réseau de $u"
	grep -qx 'Volume=scanoria-mod-defectdojo_broker.volume:/broker:U' <<< "$text" && ok "quadlet : $u partage le courtier" || ko "quadlet : volume broker de $u"
	grep -q 'Secret=scanoria-mod-defectdojo-db-password,type=env,target=DD_DATABASE_PASSWORD' <<< "$text" && ok "quadlet : $u reçoit le mot de passe par secret" || ko "quadlet : secret de $u"
done
grep -qx 'PublishPort=127.0.0.1:18100:8080' <<< "$main" && ok "quadlet : nginx de l'amont publié sur la boucle locale" || ko "quadlet : port du service"

# --- 3. Source « image » du runner ----------------------------------------------------------
python3 - "$ROOT" "$T" > "$TMP/image.out" <<'EOF'
import hashlib, io, json, os, sys, tarfile
sys.path.insert(0, sys.argv[1] + "/src/rootfs/usr/lib/scanoria/py")
from scanoria import imagesrc
from scanoria.fetch import SourceError
root = sys.argv[2]
images = os.path.join(root, "var/lib/scanoria/images")

def blob(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()

def layout(digest, extra=(), annotate=True, index=None):
    man = json.dumps({"schemaVersion": 2, "layers": []}).encode()
    md = blob(man)
    idx = index if index is not None else {"schemaVersion": 2, "manifests": [{"digest": md, "size": len(man),
        "annotations": ({imagesrc.SOURCE_DIGEST_ANNOTATION: digest} if annotate else {})}]}
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for name, data in [("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", json.dumps(idx).encode()),
                           ("blobs/sha256/" + md[7:], man)] + list(extra):
            if isinstance(data, tarfile.TarInfo):
                t.addfile(data)
                continue
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return bio.getvalue(), md

def put(stage_id, data):
    d = os.path.join(images, stage_id)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "image.tar"), "wb") as f:
        f.write(data)
    os.chmod(os.path.join(d, "image.tar"), 0o600)

def outcome(stage_id, digest):
    ws = os.path.join(root, "ws-" + stage_id[:8])
    os.makedirs(os.path.join(ws, "src"), exist_ok=True)
    if os.path.exists(os.path.join(ws, "src", "image.tar")):
        os.unlink(os.path.join(ws, "src", "image.tar"))
    try:
        r = imagesrc.stage({"kind": "image", "stage_id": stage_id, "digest": digest}, ws)
        dst = os.path.join(ws, "src", "image.tar")
        return "ok %d %o" % (r[0], os.stat(dst).st_mode & 0o777)
    except SourceError as e:
        return e.code

src = "sha256:" + "5" * 64
ids = ["%08x-0000-4000-8000-%012x" % (i, i) for i in range(1, 9)]
good, md = layout(src)
put(ids[0], good)
print("archive valide copiée en lecture seule\t%s" % outcome(ids[0], src))
direct, md2 = layout("unused", annotate=False)
put(ids[1], direct)
print("empreinte du manifeste lui-même acceptée\t%s" % outcome(ids[1], md2))
print("empreinte qui ne correspond pas\t%s" % outcome(ids[0], "sha256:" + "6" * 64))
evil, _ = layout(src, extra=[("../../etc/passwd", b"x")])
put(ids[2], evil)
print("chemin « .. »\t%s" % outcome(ids[2], src))
abs_, _ = layout(src, extra=[("/etc/shadow", b"x")])
put(ids[3], abs_)
print("chemin absolu\t%s" % outcome(ids[3], src))
link = tarfile.TarInfo("blobs/sha256/lien")
link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
sym, _ = layout(src, extra=[("lien", link)])
put(ids[4], sym)
print("lien symbolique dans l'archive\t%s" % outcome(ids[4], src))
two, _ = layout(src, index={"schemaVersion": 2, "manifests": [{"digest": md}, {"digest": md}]})
put(ids[5], two)
print("index à deux manifestes\t%s" % outcome(ids[5], src))
put(ids[6], b"pas une archive tar" * 100)
print("fichier qui n'est pas une archive\t%s" % outcome(ids[6], src))
print("archive absente\t%s" % outcome(ids[7], src))
os.makedirs(os.path.join(images, "lien-%s" % ids[0][:4]), exist_ok=True)
d = os.path.join(images, "00000000-0000-4000-8000-0000000000aa")
os.symlink(os.path.join(images, ids[0]), d)
print("répertoire remplacé par un lien\t%s" % outcome("00000000-0000-4000-8000-0000000000aa", src))
print("identifiant de dépôt invalide\t%s" % outcome("../images", src))
job = {"id": "00000000-0000-4000-8000-000000000001"}
sch = json.load(open(sys.argv[1] + "/src/rootfs/usr/share/scanoria/schemas/scan-job.schema.json"))
branch = [b for b in sch["properties"]["source"]["oneOf"] if b.get("properties", {}).get("kind", {}).get("const") == "image"]
print("schéma de tâche : branche image\t%s" % ("oui" if len(branch) == 1 else "non"))
bad = branch[0]["properties"]["digest"].get("pattern", "")
print("schéma de tâche : empreinte sha256 imposée\t%s" % ("oui" if "sha256" in bad else "non"))
EOF
want() { grep -F "$1"$'\t' "$TMP/image.out" | cut -f2; }
expect "image : archive valide copiée en lecture seule" "$(want 'archive valide copiée en lecture seule')" "ok 1 644"
expect "image : empreinte du manifeste lui-même acceptée" "$(want 'empreinte du manifeste lui-même acceptée')" "ok 1 644"
expect "image : empreinte qui ne correspond pas refusée" "$(want 'empreinte qui ne correspond pas')" E_IMAGE_DIGEST
expect "image : chemin « .. » refusé" "$(want 'chemin « .. »')" E_IMAGE_SOURCE_INVALID
expect "image : chemin absolu refusé" "$(want 'chemin absolu')" E_IMAGE_SOURCE_INVALID
expect "image : lien symbolique dans l'archive refusé" "$(want "lien symbolique dans l'archive")" E_IMAGE_SOURCE_INVALID
expect "image : index ambigu refusé" "$(want 'index à deux manifestes')" E_IMAGE_DIGEST
expect "image : fichier qui n'est pas une archive refusé" "$(want "fichier qui n'est pas une archive")" E_IMAGE_SOURCE_INVALID
expect "image : archive absente" "$(want 'archive absente')" E_IMAGE_SOURCE_MISSING
expect "image : répertoire remplacé par un lien refusé" "$(want 'répertoire remplacé par un lien')" E_IMAGE_SOURCE_MISSING
expect "image : identifiant invalide refusé" "$(want 'identifiant de dépôt invalide')" E_IMAGE_SOURCE_MISSING
expect "image : branche image du schéma de tâche" "$(want 'schéma de tâche : branche image')" oui
expect "image : empreinte sha256 imposée par le schéma" "$(want 'schéma de tâche : empreinte sha256 imposée')" oui

# --- 4. Mise en service de DefectDojo ---------------------------------------------------------
NODE=$(command -v node)
cat > "$STUBS/node" <<-EOF
	#!/bin/bash
	exec "$NODE" "\$@"
EOF
# psql (par runuser) simulé : script conservé, aucune ligne rendue (premier passage).
cat > "$STUBS/runuser" <<-EOF
	#!/bin/bash
	printf '%s\n' "\$*" >> "$TMP/runuser.log"
	cat >> "$TMP/psql-input.log"
	printf '%s\n' '--fin--' >> "$TMP/psql-input.log"
EOF
# podman exec simulé : le script Django reçu sur l'entrée standard est conservé.
cat > "$STUBS/podman" <<-EOF
	#!/bin/bash
	printf '%s\n' "\$*" >> "$TMP/podman.log"
	cat > "$TMP/django-shell.py"
	echo scanoria-ok
EOF
chmod 0755 "$STUBS/node" "$STUBS/runuser" "$STUBS/podman"
head -c 32 /dev/urandom > "$T/var/lib/scanoria/console/secret.key"
chmod 0600 "$T/var/lib/scanoria/console/secret.key"
SDIR="$T/var/lib/scanoria/modules/defectdojo/secrets"
mkdir -p "$SDIR"
ADMIN_PW=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
DOJO_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(20))')
printf '%s\n' "$ADMIN_PW" > "$SDIR/admin-password"
chmod 0600 "$SDIR/admin-password"
jq -n --arg p "$ADMIN_PW" --arg t "$DOJO_TOKEN" '{up: true, admin_password: $p, token: $t}' > "$TMP/dojo.json"
python3 "$ROOT/tests/lib/fake_dojo.py" "$TMP/dojo.json" "$TMP/dojo.port" "$TMP/dojo.log" &
PIDS+=($!)
for _ in $(seq 50); do [[ -s "$TMP/dojo.port" ]] && break; sleep 0.1; done
DPORT=$(cat "$TMP/dojo.port")
provision() {
	python3 - "$ROOT" "$DPORT" "$SDIR" 2>> "$TMP/provision.err" <<-'EOF'
		import json, sys
		sys.path.insert(0, sys.argv[1] + "/src/rootfs/usr/lib/scanoria/py")
		from scanoria import provision
		from scanoria.common import Fail
		m = {"id": "defectdojo"}
		try:
		    print(json.dumps(provision.run(m, {"host_port": int(sys.argv[2]), "secrets_dir": sys.argv[3], "timeout": 5, "phase": "install"})))
		except Fail as f:
		    print(json.dumps({"code": f.code, "message": f.message}))
	EOF
}
R=$(provision)
expect "dojo : mise en service, jeton rangé pour la console" "$(jq -c . <<< "$R")" '{"token_stored":true,"admin_known":true}'
grep -q '"proto": "https"' "$TMP/dojo.log" && ok "dojo : requêtes marquées HTTPS (proxy de l'appliance)" || ko "dojo : X-Forwarded-Proto"
grep -q '"p": "/api/v2/users/?limit=1".*"auth": "Token"' "$TMP/dojo.log" && ok "dojo : jeton contrôlé par l'API" || ko "dojo : contrôle du jeton"
grep -q -- '-d scanoria' "$TMP/runuser.log" && ok "dojo : base de la console par psql (postgres)" || ko "dojo : appel psql"
grep -q "INSERT INTO credentials (id, kind, secret_enc, hint) VALUES (:'cid'::uuid, 'dojo-token'" "$TMP/psql-input.log" \
	&& ok "dojo : credentials « dojo-token »" || ko "dojo : insertion credentials"
grep -q "defectdojo.credential_id" "$TMP/psql-input.log" && ok "dojo : identifiant dans appliance_settings" || ko "dojo : réglage"
grep -qF "$DOJO_TOKEN" "$TMP/psql-input.log" && ko "dojo : jeton en clair vers la base" || ok "dojo : jeton jamais en clair vers la base"
grep -qF "$ADMIN_PW" "$TMP/psql-input.log" "$TMP/runuser.log" && ko "dojo : mot de passe vers la base" || ok "dojo : mot de passe admin jamais en base"
CID=$(sed -n "s/^\\\\set cid '\\([0-9a-f-]*\\)'$/\\1/p" "$TMP/psql-input.log" | tail -1)
ENC=$(sed -n "s/^\\\\set enc '\\([A-Za-z0-9+\\/=]*\\)'$/\\1/p" "$TMP/psql-input.log" | tail -1)
GOT=$(printf '%s' "$ENC" | node "$ROOT/src/rootfs/usr/lib/scanoria/runners/unseal.mjs" "$T/var/lib/scanoria/console/secret.key" "$CID" 2> /dev/null || true)
expect "dojo : jeton relu avec la clé de la console (format du contrat 2)" "$GOT" "$DOJO_TOKEN"
OTHER=$(python3 -c 'import uuid; print(uuid.uuid4())')
printf '%s' "$ENC" | node "$ROOT/src/rootfs/usr/lib/scanoria/runners/unseal.mjs" "$T/var/lib/scanoria/console/secret.key" "$OTHER" > /dev/null 2>&1 \
	&& ko "dojo : jeton lisible sous un autre identifiant" || ok "dojo : jeton lié à son identifiant (données associées)"
printf 'x' | node "$ROOT/src/rootfs/usr/lib/scanoria/dojo/seal.mjs" "$T/var/lib/scanoria/console/secret.key" "pas-un-uuid" > /dev/null 2>&1 \
	&& ko "seal : identifiant invalide accepté" || ok "seal : identifiant invalide refusé"
head -c 16 /dev/urandom > "$TMP/court.key"
printf 'x' | node "$ROOT/src/rootfs/usr/lib/scanoria/dojo/seal.mjs" "$TMP/court.key" "$OTHER" > /dev/null 2>&1 \
	&& ko "seal : clé de mauvaise taille acceptée" || ok "seal : clé de mauvaise taille refusée"

# Clé de la console absente : le service reste utilisable, l'export attendra.
mv "$T/var/lib/scanoria/console/secret.key" "$TMP/secret.key"
R=$(provision)
expect "dojo : sans clé de la console, mise en service sans export" "$(jq -c . <<< "$R")" '{"token_stored":false,"admin_known":true}'
mv "$TMP/secret.key" "$T/var/lib/scanoria/console/secret.key"
jq '.admin_password = "autre-mot-de-passe-de-test"' "$TMP/dojo.json" > "$TMP/d.json" && mv "$TMP/d.json" "$TMP/dojo.json"
expect "dojo : mot de passe admin inconnu" "$(provision | jq -r .code)" E_DOJO_ADMIN
jq --arg p "$ADMIN_PW" '.admin_password = $p | .revoked = true' "$TMP/dojo.json" > "$TMP/d.json" && mv "$TMP/d.json" "$TMP/dojo.json"
expect "dojo : jeton refusé" "$(provision | jq -r .code)" E_DOJO_API
jq '.revoked = false | .up = false' "$TMP/dojo.json" > "$TMP/d.json" && mv "$TMP/d.json" "$TMP/dojo.json"
expect "dojo : service qui ne répond pas" "$(provision | jq -r .code)" E_DOJO_UNAVAILABLE
jq '.up = true' "$TMP/dojo.json" > "$TMP/d.json" && mv "$TMP/d.json" "$TMP/dojo.json"

# Réinitialisation : nouveau mot de passe posé par le shell Django (stdin), fichier remplacé.
R=$(python3 - "$ROOT" "$DPORT" "$SDIR" 2>> "$TMP/provision.err" <<-'EOF'
	import json, sys, time
	sys.path.insert(0, sys.argv[1] + "/src/rootfs/usr/lib/scanoria/py")
	from scanoria import provision
	pw = provision.RESETTERS["defectdojo"](int(sys.argv[2]), sys.argv[3], time.monotonic() + 5)
	print(json.dumps({"pw": pw, "file": open(sys.argv[3] + "/admin-password").read().strip()}))
EOF
)
NEWPW=$(jq -r .pw <<< "$R")
expect "dojo : réinitialisation, fichier remplacé" "$(jq -r .file <<< "$R")" "$NEWPW"
grep -q '^exec -i scanoria-mod-defectdojo_uwsgi python3 manage.py shell$' "$TMP/podman.log" && ok "dojo : shell Django du conteneur uwsgi" || ko "dojo : commande podman exec"
grep -qF "$NEWPW" "$TMP/podman.log" && ko "dojo : mot de passe sur la ligne de commande" || ok "dojo : mot de passe jamais sur la ligne de commande"
grep -qF "u.set_password('$NEWPW')" "$TMP/django-shell.py" && ok "dojo : mot de passe passé par l'entrée standard" || ko "dojo : script Django"
[[ ! -e "$SDIR/admin-password.new" ]] && ok "dojo : aucun fichier intermédiaire laissé" || ko "dojo : admin-password.new laissé"
python3 - "$ROOT" <<-'EOF' > "$TMP/forget.out"
	import sys
	sys.path.insert(0, sys.argv[1] + "/src/rootfs/usr/lib/scanoria/py")
	from scanoria import provision
	provision.forget({"id": "defectdojo"})
	provision.forget({"id": "sonarqube"})
	print(sorted(provision.data_secrets("defectdojo")))
EOF
grep -q "DELETE FROM credentials WHERE kind = 'dojo-token'" "$TMP/psql-input.log" && ok "dojo : désinstallation sans données, jeton retiré" || ko "dojo : oubli du jeton"
expect "dojo : secrets liés à la base sauvegardés avec elle" "$(cat "$TMP/forget.out")" "['admin-password', 'credential-key', 'secret-key']"

# --- 5. Client de registre de la console ----------------------------------------------------
if [[ -d "$ROOT/webui/node_modules" ]]; then
	check "console : client de registre contre un faux registre (Vitest registry-client)" \
		bash -c "cd '$ROOT/webui' && npx vitest run --project server tests/unit/registry-client.test.ts tests/unit/dojo-client.test.ts"
else
	ok "console : client de registre (dépendances absentes, couvert par le travail webui)"
fi

printf '\n%d réussis, %d échoués\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
