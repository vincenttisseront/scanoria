#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Chiffrement et certificat d'une application en ligne (module sslyze, 1.6.11, T8).

SSLyze (AGPL-3.0) ouvre des connexions TLS vers la seule cible autorisée, deux à
la fois, sans requête HTTP : protocoles et chiffrements acceptés, failles TLS
connues, certificat présenté. Il lit ; il ne télécharge ni n'envoie rien
ailleurs (magasins d'autorités livrés avec l'outil). La renégociation répétée,
qui charge le serveur, n'est essayée que sur une recette.

Lecture (read_server) et jugement (judge) sont séparés : le jugement ne dépend
que d'un dictionnaire de faits. Un contrôle qui n'a pas abouti vaut None et
n'est jamais présenté comme bon.

Gravités ≤ medium, comme les autres contrôles de l'appliance sur une application
en ligne : aucun verdict ne change avec le gate par défaut.
Sortie : SARIF 2.1.0 et run.properties.scanoria.online.tls.
"""

import datetime
import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dast_run  # noqa: E402

VERSION = "1.0.0"
EXPIRING_DAYS = 30
MAX_NAMES, MAX_CIPHERS, MAX_CHAIN, MAX_TEXT = 30, 20, 6, 200
PROTOCOLS = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3")
OLD = PROTOCOLS[:4]
FLAWS = ("heartbleed", "ccs-injection", "robot", "compression", "renegotiation")
MIN_BITS = {"RSA": 2048, "DSA": 2048, "EC": 224}

RULES = {
    "no-https": ("medium", "CWE-319", "Application served without encryption",
                 "The declared address uses http: passwords, sessions and data travel in clear text. Serve the application over https."),
    "old-protocol": ("medium", "CWE-327", "Obsolete TLS or SSL version accepted",
                     "Versions older than TLS 1.2 are deprecated (RFC 7568, RFC 8996). Accept TLS 1.2 and TLS 1.3 only."),
    "weak-cipher": ("medium", "CWE-327", "Weak cipher suite accepted",
                    "The server accepts a cipher suite without encryption, without authentication, or based on RC4, DES, 3DES or export keys."),
    "heartbleed": ("medium", "CWE-126", "Heartbleed (CVE-2014-0160)",
                   "Anyone can read the memory of the server, keys and sessions included. Update OpenSSL at once, then renew the keys and the certificate."),
    "ccs-injection": ("medium", "CWE-326", "OpenSSL CCS injection (CVE-2014-0224)",
                      "An attacker between the client and the server can force weak keys. Update OpenSSL."),
    "robot": ("medium", "CWE-203", "ROBOT attack possible",
              "The server reveals whether an RSA message is well formed, which allows decrypting recorded sessions. Disable RSA key exchange or update the TLS component."),
    "compression": ("low", "CWE-310", "TLS compression enabled (CRIME)", "TLS compression can reveal secrets such as session cookies. Disable it."),
    "renegotiation": ("low", "CWE-400", "Client-initiated renegotiation accepted",
                      "A client can ask for many costly renegotiations on one connection and overload the server. Disable it."),
    "certificate-expired": ("medium", "CWE-298", "Certificate expired or not yet valid",
                            "Browsers and programs refuse this certificate, or users learn to ignore the warning. Renew it."),
    "certificate-expiring": ("low", "CWE-298", "Certificate about to expire", "Renew the certificate, or check that automatic renewal works."),
    "certificate-name": ("medium", "CWE-297", "Certificate does not cover the name of the application",
                         "The names in the certificate do not include the declared address."),
    "certificate-self-signed": ("low", "CWE-295", "Self-signed certificate",
                                "No authority vouches for this certificate: users cannot tell the application from an impostor."),
    "certificate-weak": ("medium", "CWE-326", "Certificate with a weak key or signature", "Use an RSA key of at least 2048 bits or an elliptic curve key, signed with SHA-256 or better."),
}


# --------------------------------------------------------------------------
# Lecture par SSLyze
# --------------------------------------------------------------------------

def _name(n):
    from cryptography.x509.oid import NameOID
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        found = n.get_attributes_for_oid(oid)
        if found:
            return dast_run.clean(str(found[0].value), MAX_TEXT)
    return ""


def _certificate(chain, trusted, sha1):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
    leaf = chain[0]
    names = []
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(v) for v in san.get_values_for_type(x509.DNSName)] + [str(v) for v in san.get_values_for_type(x509.IPAddress)]
    except (x509.ExtensionNotFound, ValueError):
        pass
    key = leaf.public_key()
    kind = "RSA" if isinstance(key, rsa.RSAPublicKey) else "EC" if isinstance(key, ec.EllipticCurvePublicKey) \
        else "DSA" if isinstance(key, dsa.DSAPublicKey) else type(key).__name__.replace("PublicKey", "").lstrip("_")
    algo = leaf.signature_hash_algorithm.name if leaf.signature_hash_algorithm else ""
    return {"subject": _name(leaf.subject), "issuer": _name(leaf.issuer), "names": [dast_run.clean(n, 253) for n in names[:MAX_NAMES]],
            "names_total": len(names), "not_before": leaf.not_valid_before_utc.isoformat(), "not_after": leaf.not_valid_after_utc.isoformat(),
            "key": kind, "bits": getattr(key, "key_size", None), "signature": algo, "sha1_chain": bool(sha1) or algo in ("sha1", "md5"),
            "self_signed": leaf.issuer == leaf.subject, "trusted": trusted,
            "chain": [{"subject": _name(c.subject), "not_after": c.not_valid_after_utc.isoformat(), "self_signed": c.issuer == c.subject}
                      for c in chain[1:MAX_CHAIN]]}


def read_server(host, port, recette, stopped=lambda: False):
    """Faits bruts, ou None si aucune connexion TLS n'a abouti. Trois lots : la garde peut arrêter entre deux."""
    from sslyze import (RobotScanResultEnum, ScanCommand, ScanCommandAttemptStatusEnum, Scanner, ServerNetworkLocation,
                        ServerScanRequest, ServerScanStatusEnum)
    suites = [ScanCommand.SSL_2_0_CIPHER_SUITES, ScanCommand.SSL_3_0_CIPHER_SUITES, ScanCommand.TLS_1_0_CIPHER_SUITES,
              ScanCommand.TLS_1_1_CIPHER_SUITES, ScanCommand.TLS_1_2_CIPHER_SUITES, ScanCommand.TLS_1_3_CIPHER_SUITES]
    flaws = {ScanCommand.HEARTBLEED, ScanCommand.OPENSSL_CCS_INJECTION, ScanCommand.ROBOT, ScanCommand.TLS_COMPRESSION}
    if recette:
        flaws.add(ScanCommand.SESSION_RENEGOTIATION)
    done = {}
    for batch in ({ScanCommand.CERTIFICATE_INFO, *suites[4:]}, set(suites[:4]), flaws):
        if stopped():
            break
        scanner = Scanner(per_server_concurrent_connections_limit=2, concurrent_server_scans_limit=1)
        scanner.queue_scans([ServerScanRequest(server_location=ServerNetworkLocation(hostname=host, port=port), scan_commands=batch)])
        r = next(iter(scanner.get_results()))
        if r.scan_status == ServerScanStatusEnum.COMPLETED and r.scan_result is not None:
            done.update((c, getattr(r.scan_result, c.value)) for c in batch)
    if not done:
        return None

    def got(command):
        a = done.get(command)
        return a.result if a is not None and a.status == ScanCommandAttemptStatusEnum.COMPLETED else None
    out = {"protocols": {}, "ciphers": [], "flaws": {}, "certificates": []}
    for name, command in zip(PROTOCOLS, suites):
        res = got(command)
        out["protocols"][name] = None if res is None else bool(res.accepted_cipher_suites)
        out["ciphers"] += [] if res is None else [[name, c.cipher_suite.name, bool(c.cipher_suite.is_anonymous)] for c in res.accepted_cipher_suites]

    def flaw(command, read):
        res = got(command)
        return None if res is None else read(res)
    out["flaws"] = {
        "heartbleed": flaw(ScanCommand.HEARTBLEED, lambda x: x.is_vulnerable_to_heartbleed),
        "ccs-injection": flaw(ScanCommand.OPENSSL_CCS_INJECTION, lambda x: x.is_vulnerable_to_ccs_injection),
        "robot": flaw(ScanCommand.ROBOT, lambda x: None if x.robot_result == RobotScanResultEnum.UNKNOWN_INCONSISTENT_RESULTS else
                      x.robot_result in (RobotScanResultEnum.VULNERABLE_WEAK_ORACLE, RobotScanResultEnum.VULNERABLE_STRONG_ORACLE)),
        "compression": flaw(ScanCommand.TLS_COMPRESSION, lambda x: x.supports_compression),
        "renegotiation": flaw(ScanCommand.SESSION_RENEGOTIATION, lambda x: x.is_vulnerable_to_client_renegotiation_dos) if recette else None}
    info = got(ScanCommand.CERTIFICATE_INFO)
    for d in info.certificate_deployments[:4] if info else []:
        chain = list(d.received_certificate_chain)
        if chain:
            trusted = any(p.was_validation_successful for p in d.path_validation_results if p.trust_store.name == "Mozilla")
            out["certificates"].append(_certificate(chain, trusted, d.verified_chain_has_sha1_signature))
    return out


# --------------------------------------------------------------------------
# Jugement
# --------------------------------------------------------------------------

def weak(name, anonymous):
    n = "_%s_" % name.upper().replace("-", "_")
    return anonymous or any("_%s_" % w in n for w in ("NULL", "RC4", "RC2", "DES", "3DES", "EXPORT", "EXPORT40", "ANON", "MD5"))


def covers(names, host):
    """Le certificat vaut-il pour ce nom ? Joker : un seul libellé, à gauche (RFC 6125)."""
    host = host.lower().rstrip(".")
    try:
        ip = str(ipaddress.ip_address(host))
        return ip in names
    except ValueError:
        pass
    for n in (x.lower().rstrip(".") for x in names):
        if n == host or (n.startswith("*.") and "." in host and host.split(".", 1)[1] == n[2:]):
            return True
    return False


def _date(v):
    return datetime.datetime.fromisoformat(v)


def judge(facts, host, now):
    """(relevé pour l'écran, [(règle, détail)])."""
    found = []
    old = [p for p in OLD if facts["protocols"].get(p)]
    if old:
        found.append(("old-protocol", ", ".join(old)))
    bad = sorted({c for _, c, anon in facts["ciphers"] if weak(c, anon)})
    if bad:
        found.append(("weak-cipher", ", ".join(bad[:5]) + (" (+%d)" % (len(bad) - 5) if len(bad) > 5 else "")))
    found += [(f, "") for f in FLAWS if facts["flaws"].get(f)]
    shown = None
    for c in facts["certificates"]:
        # La chaîne vaut jusqu'à sa plus proche échéance ; une racine reçue n'est pas utilisée par les clients.
        ends = [(c["not_after"], c["subject"])] + [(x["not_after"], x["subject"]) for x in c["chain"] if not x["self_signed"]]
        end, which = min(ends, key=lambda e: _date(e[0]))
        left = (_date(end) - now).days
        cert = {k: c[k] for k in ("subject", "issuer", "names", "names_total", "not_before", "key", "bits", "signature", "self_signed", "trusted")}
        cert.update(expires_at=end, expires_for=which, name_ok=covers(c["names"], host), chain=[x["subject"] for x in c["chain"]])
        if shown is None or _date(end) < _date(shown["expires_at"]):
            shown = cert
        if _date(end) <= now or _date(c["not_before"]) > now:
            found.append(("certificate-expired", "%s, valid from %s to %s" % (which, c["not_before"][:10], end[:10])))
        elif left <= EXPIRING_DAYS:
            found.append(("certificate-expiring", "%s, valid until %s" % (which, end[:10])))
        if not cert["name_ok"]:
            found.append(("certificate-name", host))
        if c["self_signed"]:
            found.append(("certificate-self-signed", c["subject"]))
        if c["sha1_chain"] or (c["bits"] or 9999) < MIN_BITS.get(c["key"], 0):
            found.append(("certificate-weak", "%s %s, %s" % (c["key"], c["bits"], c["signature"])))
    report = {"https": True, "protocols": [{"name": p, "accepted": facts["protocols"].get(p)} for p in PROTOCOLS],
              "weak_ciphers": bad[:MAX_CIPHERS], "flaws": [{"id": f, "found": facts["flaws"].get(f)} for f in FLAWS], "certificate": shown}
    return report, list(dict.fromkeys(found))


def to_sarif(found, url):
    used = {k for k, _ in found}
    rules = [{"id": "sslyze/" + k, "name": RULES[k][2], "shortDescription": {"text": RULES[k][2]}, "fullDescription": {"text": RULES[k][3]},
              "help": {"text": RULES[k][3]}, "properties": {"severity": RULES[k][0], "tags": ["dast", RULES[k][1]]}} for k in RULES if k in used]
    results, seen = [], set()
    for k, detail in found:
        if k in seen:
            continue   # deux certificats (RSA et EC) pour le même défaut : un seul résultat
        seen.add(k)
        text = RULES[k][2] + (": " + dast_run.clean(detail, 500) if detail else "")
        # Empreinte sans le détail : une nouvelle date d'expiration n'est pas un nouveau défaut.
        r = dast_run.result("sslyze/" + k, dast_run.LEVELS[RULES[k][0]], text, url, (k,))
        r["properties"]["severity"] = RULES[k][0]
        results.append(r)
    return dast_run.sarif("SSLyze", VERSION, "https://github.com/nabla-c0d3/sslyze", rules, results)


def run(out, read=read_server, now=None):
    url, host, port, _, auth = dast_run.target()
    g = dast_run.new_guard(url, auth)
    report, found, failed = None, [], False
    if g.preflight():
        g.start()
        if g.scheme == "https":
            facts = read(host, int(port), g.pace_kind == "recette", g.stopped.is_set)
            # Arrêt par la garde : le test est non concluant par lui-même.
            failed = facts is None and not g.stopped.is_set()
            if facts:
                report, found = judge(facts, host, now or datetime.datetime.now(datetime.timezone.utc))
        else:
            report, found = {"https": False}, [("no-https", "")]
        g.finish()
    if failed:
        sys.stderr.write("tls_check: no TLS connection could be completed\n")
        return dast_run.RC_TOOL
    doc = to_sarif(found, url)
    if report:
        doc["runs"][0]["properties"]["scanoria"]["online"] = {"tls": report}
    dast_run.write(out, dast_run.with_access(doc, g))
    return dast_run.RC_OK


def main(argv):
    out = dast_run.output_path(argv[0]) if len(argv) == 1 else None
    if out is None:
        sys.stderr.write("usage: tls_check.py --out=/out/<name>.sarif\n")
        return dast_run.RC_CONFIG
    try:
        return run(out)
    except dast_run.ConfigError as e:
        sys.stderr.write("tls_check: %s\n" % e)
        return dast_run.RC_CONFIG
    except Exception as e:  # noqa: BLE001 — réponse hostile ou erreur de l'outil : non concluant, jamais « sain »
        sys.stderr.write("tls_check: failed (%s)\n" % type(e).__name__)
        return dast_run.RC_TOOL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
