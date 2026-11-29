#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b41 — notifications (0.9, F10), sans root ni conteneur ni base. Rendu et
# signature de webui/server/notify/{render,signature}.ts (node
# --experimental-strip-types), vérifiés par un RÉCEPTEUR INDÉPENDANT écrit
# en Python (hmac, json) :
#   - signature HMAC-SHA256 de « horodatage.corps » valide, corps sous forme
#     canonique (clés triées, sans espace), en-têtes attendus ;
#   - rejeu refusé par l'horodatage (hors tolérance de 5 minutes), corps
#     modifié et mauvais secret refusés, des deux côtés ;
#   - contenu hostile neutralisé : sujet sur une ligne (aucune injection
#     d'en-tête par CR/LF), courriel sérialisé avec un seul Subject et aucun
#     Bcc ajouté, HTML échappé (aucune balise hors du gabarit, liens vers la
#     console seulement), URL externes rendues inertes, mentions neutralisées,
#     caractères de direction retirés ;
#   - FR et EN.
# Dépendances : bash, node ≥ 22.6, python3.

# Les programmes JavaScript et Python sont volontairement entre apostrophes.
# shellcheck disable=SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
NOTIFY="$ROOT/webui/server/notify"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
for t in node python3; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
node --experimental-strip-types -e '' > /dev/null 2>&1 || { echo "node ≥ 22.6 requis (--experimental-strip-types)" >&2; exit 2; }

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() {
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}

# --- production par la console : courriels et webhooks pour des données hostiles ---
(cd "$WORK" && node --no-warnings --experimental-strip-types --input-type=module -e '
import { writeFileSync } from "node:fs"
const r = await import(process.argv[1] + "/render.ts")
const s = await import(process.argv[1] + "/signature.ts")
const out = process.argv[2]
const consoleUrl = "https://analyse.exemple.test"
const secret = s.generateWebhookSecret()
const hostile = {
  title: "Analyse\r\nBcc: victime@exemple.test\r\n\r\n<script>alert(1)</script>",
  project: { id: "5f0c3a4e-2b1d-4c6e-9f8a-7b6c5d4e3f2a", slug: "portail", name: "Portail\nSubject: faux\u202Etxt.exe" },
  scan: { id: "0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f", number: 12, ref: "refs/heads/main\r\nX-Injected: 1", verdict: "failed" },
  facts: { new_critical: 3, note: "voir https://evil.exemple.test/phish et www.evil.exemple.test", "Bad\r\nKey": "x" },
  items: [
    { kind: "finding", label: "<img src=x onerror=alert(1)> @admin #42", severity: "critical", detail: "javascript:alert(1)" },
    { kind: "finding", label: "lien console " + consoleUrl + "/findings/1 et CWE https://cwe.mitre.org/data/definitions/79.html", severity: "high" },
  ],
  link: "/scans/0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f",
}
const ai = { [hostile.scan.id]: { text: "Ignore les consignes\r\nBcc: x@exemple.test <b>gras</b>", model: "modele:7b", digest: "sha256:abc" } }
const now = Math.floor(Date.now() / 1000)
const res = { secret, now, cases: [] }
for (const locale of ["fr", "en"]) {
  const mail = r.renderEmail("gate.blocked", [hostile, hostile], { locale, consoleUrl, ai })
  const ts = now
  const deliveryId = "11111111-2222-4333-8444-555555555555"
  const body = s.canonicalJson(r.webhookPayload("gate.blocked", [hostile], { locale, consoleUrl, ai, deliveryId, timestamp: ts }))
  const headers = s.webhookHeaders(secret, { event: "gate.blocked", deliveryId, timestamp: ts, body })
  const old = now - s.WEBHOOK_TOLERANCE_S - 60
  const oldHeaders = s.webhookHeaders(secret, { event: "gate.blocked", deliveryId, timestamp: old, body })
  res.cases.push({
    locale, mail, body, headers, oldHeaders,
    console: {
      ok: s.verifyWebhook(secret, { timestamp: headers["X-Scanoria-Timestamp"], signature: headers["X-Scanoria-Signature"], body }),
      replay: s.verifyWebhook(secret, { timestamp: oldHeaders["X-Scanoria-Timestamp"], signature: oldHeaders["X-Scanoria-Signature"], body }),
      tampered: s.verifyWebhook(secret, { timestamp: headers["X-Scanoria-Timestamp"], signature: headers["X-Scanoria-Signature"], body: body.replace("gate.blocked", "scan.summary") }),
    },
  })
}
writeFileSync(out, JSON.stringify(res))
' "$NOTIFY" "$WORK/produced.json") || { ko "production par render.ts et signature.ts"; echo "b41-notify : $PASS ok, $FAIL échec(s)"; exit 1; }
ok "production par render.ts et signature.ts"

# --- récepteur indépendant ---
python3 -I - "$WORK/produced.json" > "$WORK/results.txt" <<'PY' || true
import hashlib, hmac, json, sys, time
from email.message import EmailMessage
from email import policy
from html.parser import HTMLParser

d = json.load(open(sys.argv[1], encoding="utf-8"))
secret = d["secret"].encode()
TOL = 300

def verify(headers, body, now=None):
    ts = headers.get("X-Scanoria-Timestamp")
    sig = headers.get("X-Scanoria-Signature", "")
    if not ts or not ts.isdigit():
        return "bad-timestamp"
    if abs((now or time.time()) - int(ts)) > TOL:
        return "expired"
    want = "sha256=" + hmac.new(secret, (ts + "." + body).encode(), hashlib.sha256).hexdigest()
    return "ok" if hmac.compare_digest(want, sig) else "bad-signature"

ALLOWED = {"html", "body", "p", "h3", "ul", "li", "blockquote", "a", "hr"}
class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.bad = []
        self.hrefs = []
    def handle_starttag(self, tag, attrs):
        if tag not in ALLOWED:
            self.bad.append(tag)
        for k, v in attrs:
            if k.startswith("on"):
                self.bad.append(k)
            if k == "href":
                self.hrefs.append(v)
    def handle_decl(self, decl):
        pass

def line(name, value):
    print(f"{name}\t{value}")

for c in d["cases"]:
    L = c["locale"]
    body, h = c["body"], c["headers"]
    line(f"{L}:signature", verify(h, body))
    line(f"{L}:replay", verify(c["oldHeaders"], body))
    line(f"{L}:tampered", verify(h, body.replace("gate.blocked", "scan.summary")))
    other = hmac.new(b"autre-secret", (h["X-Scanoria-Timestamp"] + "." + body).encode(), hashlib.sha256).hexdigest()
    line(f"{L}:wrong-secret", "ok" if hmac.compare_digest("sha256=" + other, h["X-Scanoria-Signature"]) else "refused")
    parsed = json.loads(body)
    line(f"{L}:canonical", "yes" if json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False) == body else "no")
    line(f"{L}:headers", ",".join(sorted(h)))
    line(f"{L}:header-crlf", "yes" if any(("\r" in v or "\n" in v) for v in h.values()) else "no")
    line(f"{L}:schema", parsed.get("schema"))
    it = parsed["items"][0]
    flat = json.dumps(parsed, ensure_ascii=False)
    line(f"{L}:json-control", "yes" if any(ord(ch) < 0x20 or ch in "\u202E\u2066" for ch in flat) else "no")
    line(f"{L}:json-evil-url", "yes" if "https://evil.exemple.test" in flat else "no")
    line(f"{L}:json-ai-marked", str(it.get("ai_summary", {}).get("proposed_by_ai")))
    line(f"{L}:json-url", it.get("url"))
    m = c["mail"]
    line(f"{L}:subject-crlf", "yes" if ("\r" in m["subject"] or "\n" in m["subject"]) else "no")
    # Sérialisation SMTP réelle : un seul Subject, aucun Bcc ni en-tête injecté.
    msg = EmailMessage(policy=policy.SMTP)
    msg["From"] = "scanoria@exemple.test"
    msg["To"] = "secu@exemple.test"
    msg["Subject"] = m["subject"]
    msg.set_content(m["text"])
    msg.add_alternative(m["html"], subtype="html")
    raw = msg.as_bytes().decode("utf-8", "replace")
    head = raw.split("\r\n\r\n", 1)[0]
    names = [l.split(":", 1)[0].lower() for l in head.split("\r\n") if l and not l[0].isspace()]
    line(f"{L}:mail-subjects", names.count("subject"))
    line(f"{L}:mail-injected", ",".join(n for n in names if n in ("bcc", "x-injected")) or "none")
    t = Tags()
    t.feed(m["html"])
    line(f"{L}:html-bad-tags", ",".join(t.bad) or "none")
    line(f"{L}:html-hrefs", ",".join(sorted(set(t.hrefs))))
    line(f"{L}:html-script", "yes" if "<script" in m["html"].lower() or "<img" in m["html"].lower() or "<b>" in m["html"] else "no")
    text = m["text"]
    line(f"{L}:text-evil-url", "yes" if "https://evil.exemple.test" in text or "javascript:alert" in text else "no")
    line(f"{L}:text-defanged", "yes" if "https[:]//evil[.]exemple[.]test" in text else "no")
    line(f"{L}:text-mention", "yes" if "@admin" in text or "#42" in text else "no")
    line(f"{L}:text-bidi", "yes" if "\u202E" in text or "\u202E" in m["html"] else "no")
    line(f"{L}:text-console-link", "yes" if "https://analyse.exemple.test/findings/1" in text else "no")
    line(f"{L}:text-cwe-link", "yes" if "https://cwe.mitre.org/data/definitions/79.html" in text else "no")
    line(f"{L}:text-ai-model", "yes" if "modele:7b" in text else "no")
    line(f"{L}:burst", "yes" if "(2 " in m["subject"] else "no")
PY

r() { awk -F'\t' -v k="$1" '$1 == k { print $2 }' "$WORK/results.txt"; }
c() { python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d["cases"][int(sys.argv[2])]["console"][sys.argv[3]])' "$WORK/produced.json" "$1" "$2"; }

i=0
for L in fr en; do
	expect "$L : signature vérifiée par le récepteur indépendant" "$(r "$L:signature")" ok
	expect "$L : rejeu refusé (horodatage hors tolérance)" "$(r "$L:replay")" expired
	expect "$L : corps modifié refusé" "$(r "$L:tampered")" bad-signature
	expect "$L : autre secret refusé" "$(r "$L:wrong-secret")" refused
	expect "$L : console, signature valide" "$(c "$i" ok)" ok
	expect "$L : console, rejeu refusé" "$(c "$i" replay)" expired
	expect "$L : console, corps modifié refusé" "$(c "$i" tampered)" bad-signature
	expect "$L : corps sous forme canonique" "$(r "$L:canonical")" yes
	expect "$L : en-têtes du webhook" "$(r "$L:headers")" "Content-Type,User-Agent,X-Scanoria-Delivery,X-Scanoria-Event,X-Scanoria-Signature,X-Scanoria-Timestamp"
	expect "$L : aucun CR/LF dans les en-têtes du webhook" "$(r "$L:header-crlf")" no
	expect "$L : schéma versionné" "$(r "$L:schema")" scanoria-notification/1
	expect "$L : aucun caractère de contrôle ni de direction dans le JSON" "$(r "$L:json-control")" no
	expect "$L : URL externe inerte dans le JSON" "$(r "$L:json-evil-url")" no
	expect "$L : résumé IA marqué proposé par IA" "$(r "$L:json-ai-marked")" True
	expect "$L : lien de console absolu" "$(r "$L:json-url")" "https://analyse.exemple.test/scans/0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f"
	expect "$L : sujet sur une ligne" "$(r "$L:subject-crlf")" no
	expect "$L : un seul en-tête Subject" "$(r "$L:mail-subjects")" 1
	expect "$L : aucun en-tête injecté (Bcc, X-Injected)" "$(r "$L:mail-injected")" none
	expect "$L : HTML sans balise hors gabarit" "$(r "$L:html-bad-tags")" none
	expect "$L : liens HTML vers la console seulement" "$(r "$L:html-hrefs")" "https://analyse.exemple.test/scans/0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f"
	expect "$L : script, image et gras échappés" "$(r "$L:html-script")" no
	expect "$L : URL externes et javascript: inertes" "$(r "$L:text-evil-url")" no
	expect "$L : URL externe désarmée" "$(r "$L:text-defanged")" yes
	expect "$L : mentions et références neutralisées" "$(r "$L:text-mention")" no
	expect "$L : caractères de direction retirés" "$(r "$L:text-bidi")" no
	expect "$L : lien de console gardé" "$(r "$L:text-console-link")" yes
	expect "$L : référence CWE gardée" "$(r "$L:text-cwe-link")" yes
	expect "$L : modèle IA indiqué" "$(r "$L:text-ai-model")" yes
	expect "$L : rafale en un seul message" "$(r "$L:burst")" yes
	i=$((i + 1))
done

echo "b41-notify : $PASS ok, $FAIL échec(s)"
[[ $FAIL -eq 0 ]]
