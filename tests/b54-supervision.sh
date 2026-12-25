#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b54 — supervision (1.0, J10), sans root ni conteneur ni base. Le code de
# production (webui/server/metrics/format.ts, webui/server/notify/{render,
# syslog-format,native-render,outbound}.ts, chargé par node
# --experimental-transform-types) produit et envoie ; des RÉCEPTEURS
# INDÉPENDANTS écrits en Python vérifient :
#   - /metrics : format texte Prometheus 0.0.4 relu par un analyseur strict
#     (HELP, TYPE avant les échantillons, noms et étiquettes, échappements),
#     valeurs hostiles sans rupture de ligne ;
#   - syslog RFC 5424 reçu en UDP, en TCP et en TLS (certificat vérifié par
#     l'AC du canal) : grammaire de l'en-tête, PRI, données structurées
#     échappées (], ", \), BOM, cadrage par comptage d'octets, bornes ;
#   - faux Mattermost, Teams et Matrix en HTTPS : forme des messages, jeton
#     porteur Matrix, liens limités à la console, mentions neutralisées ;
#   - adresses interdites refusées sans qu'aucun octet ne parte (bouclage,
#     lien local, nom de l'appliance, HTTP en clair, identifiants dans l'URL).
# Dépendances : bash, node ≥ 22.7, python3, openssl.

# Les programmes JavaScript et Python sont volontairement entre apostrophes.
# shellcheck disable=SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SERVER="$ROOT/webui/server"
WORK=$(mktemp -d)
RECV_PID=
cleanup() {
	[[ -n "$RECV_PID" ]] && kill "$RECV_PID" 2> /dev/null || true
	rm -rf "$WORK"
}
trap cleanup EXIT
for t in node python3 openssl; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
node --experimental-transform-types -e '' > /dev/null 2>&1 || { echo "node ≥ 22.7 requis (--experimental-transform-types)" >&2; exit 2; }

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }

# Imports relatifs sans extension (convention de la console) : résolus vers .ts.
cat > "$WORK/resolve.mjs" << 'EOF'
export async function resolve(specifier, context, next) {
  if ((specifier.startsWith('./') || specifier.startsWith('../')) && !/\.[cm]?[jt]s$/.test(specifier)) {
    try {
      return await next(`${specifier}.ts`, context)
    }
    catch {
      // spécificateur laissé tel quel
    }
  }
  return next(specifier, context)
}
EOF
cat > "$WORK/register.mjs" << EOF
import { register } from 'node:module'
register('file://$WORK/resolve.mjs')
EOF

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
	-subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
	-keyout "$WORK/key.pem" -out "$WORK/cert.pem" > /dev/null 2>&1

# --- récepteurs indépendants : UDP, TCP, TLS (syslog) et HTTPS (Mattermost, Teams, Matrix) ---
python3 -I - "$WORK" << 'EOF' &
import json, os, socket, socketserver, ssl, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
work = sys.argv[1]
lock = threading.Lock()
def save(name, data):
    with lock, open(os.path.join(work, name), "ab") as f:
        f.write(data)
class Udp(socketserver.BaseRequestHandler):
    def handle(self):
        save("udp.bin", len(self.request[0]).to_bytes(4, "big") + self.request[0])
class Stream(socketserver.StreamRequestHandler):
    name = "tcp.bin"
    def handle(self):
        while True:
            b = self.request.recv(65536)
            if not b:
                return
            save(self.name, b)
class TlsStream(Stream):
    name = "tls.bin"
class Srv(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
class TlsSrv(Srv):
    def get_request(self):
        s, a = super().get_request()
        return ctx.wrap_socket(s, server_side=True), a
class Http(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def body(self):
        n = int(self.headers.get("content-length") or 0)
        data = self.rfile.read(n).decode("utf-8")
        save("http.jsonl", (json.dumps({"method": self.command, "path": self.path, "auth": self.headers.get("authorization"), "type": self.headers.get("content-type"), "body": data}) + "\n").encode())
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")
    do_POST = body
    do_PUT = body
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(work, "cert.pem"), os.path.join(work, "key.pem"))
# Un datagramme à la fois : un fil par datagramme les enregistrait parfois dans le désordre.
udp = socketserver.UDPServer(("127.0.0.1", 0), Udp)
tcp = Srv(("127.0.0.1", 0), Stream)
tls = TlsSrv(("127.0.0.1", 0), TlsStream)
https = ThreadingHTTPServer(("127.0.0.1", 0), Http)
https.socket = ctx.wrap_socket(https.socket, server_side=True)
for s in (udp, tcp, tls, https):
    threading.Thread(target=s.serve_forever, daemon=True).start()
with open(os.path.join(work, "ports.json.tmp"), "w") as f:
    json.dump({"udp": udp.server_address[1], "tcp": tcp.server_address[1], "tls": tls.server_address[1], "https": https.server_address[1]}, f)
os.rename(os.path.join(work, "ports.json.tmp"), os.path.join(work, "ports.json"))
threading.Event().wait()
EOF
RECV_PID=$!
for _ in $(seq 1 100); do [[ -f "$WORK/ports.json" ]] && break; sleep 0.1; done
[[ -f "$WORK/ports.json" ]] || { echo "récepteurs non démarrés" >&2; exit 1; }

# --- production et envois par le code de la console ---
if ! (cd "$WORK" && node --no-warnings --experimental-transform-types --import "$WORK/register.mjs" --input-type=module -e '
import { readFileSync, writeFileSync } from "node:fs"
const [server, work] = [process.argv[1], process.argv[2]]
const fmt = await import(server + "/metrics/format.ts")
const sf = await import(server + "/notify/syslog-format.ts")
const nr = await import(server + "/notify/native-render.ts")
const ob = await import(server + "/notify/outbound.ts")
const ports = JSON.parse(readFileSync(work + "/ports.json", "utf8"))
const ca = readFileSync(work + "/cert.pem", "utf8")
const open = { fqdn: "analyse.exemple.test", refuseAddress: () => false }
const strict = { fqdn: "analyse.exemple.test" }
const out = {}

// 1. Métriques : valeurs hostiles dans les étiquettes et l aide.
writeFileSync(work + "/metrics.txt", fmt.renderMetrics([
  { name: "scanoria_up", help: "The console answers", type: "gauge", samples: [{ value: 1 }] },
  { name: "scanoria_module_up", help: "Health\nwith \\ backslash", type: "gauge", samples: [
    { labels: { module: "trivy", type: "scanner" }, value: 1 },
    { labels: { module: "x\"} scanoria_fake 1\n#", type: "scanner" }, value: 0 },
  ] },
  { name: "scanoria_feed_age_seconds", help: "Feed age", type: "gauge", samples: [{ labels: { feed: "osv" }, value: Number.NaN }, { labels: { feed: "grype" }, value: 12.5 }] },
]))
out.metricsInvalid = (() => { try { fmt.renderMetrics([{ name: "process_up", help: "", type: "gauge", samples: [{ value: 1 }] }]); return false } catch { return true } })()

// 2. Syslog : alertes hostiles et ligne d audit, en UDP, TCP et TLS.
const consoleUrl = "https://analyse.exemple.test"
const hostile = {
  title: "Alerte\r\n<13>1 - faux - - - - injecté",
  project: { id: "5f0c3a4e-2b1d-4c6e-9f8a-7b6c5d4e3f2a", slug: "portail", name: "Portail] [x@1 a=\"b\"" },
  scan: { id: "0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f", number: 12, verdict: "failed" },
  items: [{ kind: "finding", label: "évil @channel https://evil.exemple.test/p \\ fin", severity: "critical" }],
  link: "/scans/0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f",
}
const ctx = { locale: "fr", consoleUrl, deliveryId: "11111111-2222-4333-8444-555555555555", hostname: "analyse.exemple.test", now: new Date("2026-11-30T08:15:30.123Z") }
const big = { ...hostile, items: Array.from({ length: 50 }, (_, i) => ({ kind: "finding", label: "é".repeat(300) + i })) }
out.syslog = {}
for (const transport of ["udp", "tcp", "tls"]) {
  const cfg = { transport, facility: "local3", severity: null }
  const frames = [...nr.syslogFrames("gate.blocked", [hostile, big], ctx, cfg),
    sf.formatSyslog({ facility: "authpriv", severity: "warning", timestamp: ctx.now, hostname: "analyse.exemple.test", procId: 42, msgId: "audit",
      sd: [{ id: sf.AUDIT_SD_ID, params: { id: "7", action: "auth.login", outcome: "failure", actor: "n\"admin]" } }], msg: "auth.login failure {}" },
      transport === "udp" ? sf.MAX_UDP_BYTES : sf.MAX_STREAM_BYTES)]
  const r = await ob.sendSyslogFrames({ host: "127.0.0.1", port: ports[transport], transport, ca_pem: transport === "tls" ? ca : null }, frames.map(f => Buffer.from(f, "utf8")), open, sf.octetFrame)
  out.syslog[transport] = { written: r.written, error: r.error ? r.error.code : null, sent: frames.length }
}
const noCa = await ob.sendSyslogFrames({ host: "127.0.0.1", port: ports.tls, transport: "tls", ca_pem: null }, [Buffer.from("x")], open, sf.octetFrame)
out.tlsWithoutCa = noCa.error ? noCa.error.code : null

// 3. Faux Mattermost, Teams et Matrix.
const base = `https://127.0.0.1:${ports.https}`
const rctx = { locale: "fr", consoleUrl }
await ob.sendHttps({ url: base + "/hooks/cle-mattermost", method: "POST", headers: {}, body: JSON.stringify(nr.mattermostPayload("gate.blocked", [hostile], rctx, { channel: "securite" })), ca_pem: ca }, open)
await ob.sendHttps({ url: base + "/workflows/cle-teams", method: "POST", headers: {}, body: JSON.stringify(nr.teamsPayload("gate.blocked", [hostile], rctx, { format: "adaptive-card" })), ca_pem: ca }, open)
await ob.sendHttps({ url: base + "/_matrix/client/v3/rooms/" + encodeURIComponent("!salon:exemple.test") + "/send/m.room.message/scanoria-" + ctx.deliveryId, method: "PUT", headers: { authorization: "Bearer jeton-de-test" }, body: JSON.stringify(nr.matrixPayload("gate.blocked", [hostile], rctx)), ca_pem: ca }, open)

// 4. Adresses interdites : refusées avant tout envoi.
const refused = {}
for (const url of ["http://chat.exemple.test/hooks/x", "https://user:mdp@chat.exemple.test/hooks/x", "https://localhost/hooks/x", "https://127.0.0.1/hooks/x",
  "https://[::1]/hooks/x", "https://169.254.169.254/latest", "https://analyse.exemple.test/x", "https://sonarqube.analyse.exemple.test/x"]) {
  try { ob.checkHttpsUrl(url, strict); refused[url] = null } catch (e) { refused[url] = e.code }
}
try { await ob.sendHttps({ url: base + "/hooks/jamais", method: "POST", headers: {}, body: "{}", ca_pem: ca }, strict); refused.loopbackSend = null } catch (e) { refused.loopbackSend = e.code }
const s = await ob.sendSyslogFrames({ host: "127.0.0.1", port: ports.udp, transport: "udp", ca_pem: null }, [Buffer.from("jamais")], strict, sf.octetFrame)
refused.syslogLoopback = s.error ? s.error.code : null
out.refused = refused
writeFileSync(work + "/out.json", JSON.stringify(out))
' "$SERVER" "$WORK"); then
	ko "production et envois par le code de la console"
fi
sleep 0.5

# --- vérification indépendante ---
python3 -I - "$WORK" << 'EOF' > "$WORK/verdicts.txt" || true
import json, os, re, sys
work = sys.argv[1]
out = json.load(open(os.path.join(work, "out.json")))
res = []
def check(name, cond):
    res.append(("ok  " if cond else "FAIL") + " " + name)

# 1. Prometheus 0.0.4
NAME = r"[a-zA-Z_:][a-zA-Z0-9_:]*"
LABEL = r'[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\[\\"n])*"'
SAMPLE = re.compile(r"^(%s)(?:\{(%s(?:,%s)*)\})? (NaN|[+-]Inf|-?[0-9]+(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?)$" % (NAME, LABEL, LABEL))
text = open(os.path.join(work, "metrics.txt"), encoding="utf-8").read()
typed, valid, samples = set(), text.endswith("\n"), []
for line in text[:-1].split("\n"):
    if line.startswith("# HELP "):
        valid &= re.match(r"^# HELP %s (?:[^\\\n]|\\[\\n])*$" % NAME, line) is not None
    elif line.startswith("# TYPE "):
        m = re.match(r"^# TYPE (%s) (gauge|counter|untyped|summary|histogram)$" % NAME, line)
        valid &= m is not None and m.group(1) not in typed
        if m: typed.add(m.group(1))
    else:
        m = SAMPLE.match(line)
        valid &= m is not None and m.group(1) in typed
        if m: samples.append(m)
check("métriques : format texte 0.0.4 valide (HELP, TYPE, échantillons)", valid)
check("métriques : étiquette hostile échappée, aucune série injectée", len(samples) == 5 and not any(s.group(1) == "scanoria_fake" for s in samples) and "\\\"} scanoria_fake 1\\n#" in text)
check("métriques : NaN écrit tel quel, aide échappée", "scanoria_feed_age_seconds{feed=\"osv\"} NaN" in text and "# HELP scanoria_module_up Health\\nwith \\\\ backslash" in text)
check("métriques : nom hors préfixe refusé", out["metricsInvalid"] is True)

# 2. Syslog RFC 5424
SDN = r"[\x21\x23-\x3C\x3E-\x5C\x5E-\x7E]{1,32}"
SDE = r"\[%s(?: %s=\"(?:[^\"\\\]]|\\[\"\\\]])*\")*\]" % (SDN, SDN)
FRAME = re.compile(r"^<(\d{1,3})>1 (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)|-) ([\x21-\x7E]{1,255}) ([\x21-\x7E]{1,48}) ([\x21-\x7E]{1,128}) ([\x21-\x7E]{1,32}) (-|(?:%s)+)(?: \ufeff(.*))?$" % SDE, re.S)
def unframe(b):
    out, i = [], 0
    while i < len(b):
        sp = b.index(b" ", i)
        n = int(b[i:sp])
        out.append(b[sp + 1:sp + 1 + n])
        i = sp + 1 + n
    return out
def udp_frames(b):
    out, i = [], 0
    while i < len(b):
        n = int.from_bytes(b[i:i + 4], "big")
        out.append(b[i + 4:i + 4 + n])
        i += 4 + n
    return out
for t in ("udp", "tcp", "tls"):
    path = os.path.join(work, t + ".bin")
    raw = open(path, "rb").read() if os.path.exists(path) else b""
    frames = udp_frames(raw) if t == "udp" else unframe(raw)
    s = out["syslog"][t]
    check("syslog %s : %d trames écrites et reçues" % (t, s["sent"]), s["written"] == s["sent"] and s["error"] is None and len(frames) == s["sent"])
    parsed = [FRAME.match(f.decode("utf-8")) for f in frames]
    check("syslog %s : grammaire RFC 5424 de chaque trame" % t, len(parsed) == 3 and all(parsed))
    if len(parsed) == 3 and all(parsed):
        a, b, au = parsed
        check("syslog %s : PRI local3.warning, APP-NAME scanoria, MSGID gate.blocked" % t, a.group(1) == str(19 * 8 + 4) and a.group(4) == "scanoria" and a.group(6) == "gate.blocked")
        check("syslog %s : message sur une ligne, aucune trame injectée" % t, "\n" not in a.group(8) and "\r" not in a.group(8) and "<13>1" in a.group(8) and len(frames) == 3)
        check("syslog %s : données structurées échappées (], \", \\)" % t, 'project="Portail (portail)"' in a.group(7) or "Portail\\] [x@1 a=\\\"b\\\"" in a.group(7))
        check("syslog %s : lien vers la console seulement, mention neutralisée" % t, 'url="https://analyse.exemple.test/scans/' in a.group(7) and "https://evil" not in a.group(8) and "@\u200bchannel" in a.group(8))
        limit = 2048 if t == "udp" else 8192
        check("syslog %s : trame bornée à %d octets, UTF-8 intact" % (t, limit), all(len(f) <= limit for f in frames) and frames[1].decode("utf-8"))
        check("syslog %s : ligne d'audit authpriv.warning, acteur échappé" % t, au.group(1) == str(10 * 8 + 4) and au.group(6) == "audit" and 'actor="n\\"admin\\]"' in au.group(7) and 'id="7"' in au.group(7))
check("syslog tls : certificat inconnu refusé", out["tlsWithoutCa"] == "E_SYSLOG_SEND")

# 3. Mattermost, Teams, Matrix
hits = [json.loads(l) for l in open(os.path.join(work, "http.jsonl"), encoding="utf-8")] if os.path.exists(os.path.join(work, "http.jsonl")) else []
by = {h["path"].split("/")[1]: h for h in hits}
check("faux serveurs : trois messages reçus, aucun envoi vers une adresse refusée", len(hits) == 3 and not any("jamais" in h["path"] for h in hits))
mm = json.loads(by.get("hooks", {}).get("body", "{}"))
links = re.findall(r"\]\((https?://[^)]+)\)", mm.get("text", ""))
check("Mattermost : texte, canal, nom, seul lien vers la console", mm.get("channel") == "securite" and mm.get("username") == "Scanoria" and links == ["https://analyse.exemple.test/scans/0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f"])
check("Mattermost : mention @channel neutralisée, URL externe inerte", "@\u200bchannel" in mm.get("text", "") and "https://evil" not in mm.get("text", ""))
tm = json.loads(by.get("workflows", {}).get("body", "{}"))
card = (tm.get("attachments") or [{}])[0]
content = card.get("content", {})
texts = " ".join(b.get("text", "") for b in content.get("body", []))
check("Teams : carte adaptative 1.4, action vers la console seulement", tm.get("type") == "message" and card.get("contentType") == "application/vnd.microsoft.card.adaptive" and content.get("version") == "1.4" and [a.get("url") for a in content.get("actions", [])] == ["https://analyse.exemple.test/scans/0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f"])
check("Teams : aucun lien Markdown construit, mention neutralisée", "](" not in texts and "https://evil" not in texts and "@\u200bchannel" in texts)
mx = by.get("_matrix", {})
msg = json.loads(mx.get("body", "{}"))
check("Matrix : PUT, jeton porteur, transaction stable, m.notice", mx.get("method") == "PUT" and mx.get("auth") == "Bearer jeton-de-test" and mx.get("path", "").endswith("/send/m.room.message/scanoria-11111111-2222-4333-8444-555555555555") and msg.get("msgtype") == "m.notice")
check("Matrix : HTML échappé, aucune mention, seul lien vers la console", msg.get("m.mentions") == {} and "<script" not in msg.get("formatted_body", "") and re.findall(r'href="([^"]+)"', msg.get("formatted_body", "")) == ["https://analyse.exemple.test/scans/0b6f9c2e-1d3a-4c5b-8e7f-9a0b1c2d3e4f"])

# 4. Adresses interdites
r = out["refused"]
check("adresses : HTTP et identifiants refusés", r["http://chat.exemple.test/hooks/x"] == "E_NOTIFY_ADDRESS" and r["https://user:mdp@chat.exemple.test/hooks/x"] == "E_NOTIFY_ADDRESS")
check("adresses : bouclage et lien local refusés", all(r[u] == "E_NOTIFY_ADDRESS_LOCAL" for u in ("https://localhost/hooks/x", "https://127.0.0.1/hooks/x", "https://[::1]/hooks/x", "https://169.254.169.254/latest")))
check("adresses : nom de l'appliance et de ses applications refusés", r["https://analyse.exemple.test/x"] == "E_NOTIFY_ADDRESS_APPLIANCE" and r["https://sonarqube.analyse.exemple.test/x"] == "E_NOTIFY_ADDRESS_APPLIANCE")
check("adresses : envoi HTTPS et syslog vers le bouclage refusés par défaut", r["loopbackSend"] == "E_NOTIFY_ADDRESS_LOCAL" and r["syslogLoopback"] == "E_NOTIFY_ADDRESS_LOCAL")
print("\n".join(res))
EOF

while IFS= read -r line; do
	case "$line" in
		"ok   "*) ok "${line#ok   }" ;;
		"FAIL "*) ko "${line#FAIL }" ;;
		*) [[ -n "$line" ]] && ko "$line" ;;
	esac
done < "$WORK/verdicts.txt"
[[ -s "$WORK/verdicts.txt" ]] || ko "vérification indépendante non exécutée"

printf '\n%d réussis, %d échoués\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
