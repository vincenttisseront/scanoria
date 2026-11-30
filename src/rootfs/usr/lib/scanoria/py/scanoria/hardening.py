# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Durcissement de l'appliance (1.0, chantier E, contrat 59, docs/SECURITE.md).

  scanoria-hardening apply    pose les fichiers d'appoint et régénère nginx
  scanoria-hardening remove   retire les fichiers d'appoint (désinstallation)

Contrôles : ``checks(source=None)`` rend la liste des contrôles H01… de
docs/SECURITE.md au format de scanoria-selftest (``scanoria-selftest
--hardening``). Avec ``source`` (arbre src/rootfs), seuls les contrôles
statiques (unités, gabarits, fichiers de l'arbre) sont joués, sans root
(tests/b55-durcissement.sh).

``apply`` n'échoue jamais au point de bloquer un démarrage ou une mise à jour :
chaque étape est indépendante, journalisée, et son résultat est publié dans
/var/lib/scanoria/selftest/hardening.json (contrôle ``hardening.applied``).
Les fichiers d'appoint portent la marque ``managed-by: scanoria-hardening`` :
seuls ceux-là sont réécrits ou retirés.
"""

import fcntl
import json
import os
import re
import stat
import sys

from . import common

MARK = "managed-by: scanoria-hardening"
STATUS_FILE = common.VARLIB + "/selftest/hardening.json"
TEMPLATES = os.path.join(common.SHARE_DIR, "hardening")
# Racine de l'arbre qui porte ce code : « / » sur l'appliance, src/rootfs en test.
ROOTFS = os.path.normpath(os.path.join(common.LIB_DIR, "..", "..", ".."))

# (identifiant, gabarit, destination, condition d'installation)
DROPINS = (
    ("sshd", "sshd.conf", "/etc/ssh/sshd_config.d/50-scanoria.conf", "/etc/ssh/sshd_config.d"),
    ("sysctl", "sysctl.conf", "/etc/sysctl.d/99-scanoria.conf", "/etc/sysctl.d"),
    ("journald", "journald.conf", "/etc/systemd/journald.conf.d/60-scanoria.conf", "/etc/systemd"),
    ("apt", "apt-auto-upgrades.conf", "/etc/apt/apt.conf.d/52scanoria-auto-upgrades",
     "/usr/bin/unattended-upgrade"),
)

UNIT_DIR = "/usr/lib/systemd/system"
# Services sans privilège : jeu complet attendu (docs/SECURITE.md, H01).
UNPRIVILEGED_UNITS = ("scanoria-console.service", "scanoria-worker.service", "scanoria-ai.service")
UNPRIVILEGED_REQUIRED = {
    "NoNewPrivileges": "yes", "ProtectSystem": "strict", "ProtectHome": "yes",
    "PrivateTmp": "yes", "PrivateDevices": "yes", "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes", "ProtectKernelLogs": "yes", "ProtectControlGroups": "yes",
    "ProtectClock": "yes", "ProtectHostname": "yes", "ProtectProc": "invisible",
    "RestrictNamespaces": "yes", "RestrictRealtime": "yes", "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes", "RemoveIPC": "yes", "CapabilityBoundingSet": "",
    "AmbientCapabilities": "", "SystemCallArchitectures": "native", "UMask": "0077",
}
UNPRIVILEGED_PRESENT = ("User", "RestrictAddressFamilies", "SystemCallFilter", "IPAddressDeny")
# Services root : frontière de privilèges (helper, runner, minuteurs). Ils
# pilotent Podman, nftables, systemd et /etc : seul un socle sûr est exigé, les
# exceptions sont justifiées dans docs/SECURITE.md (H02).
ROOT_REQUIRED = {"PrivateTmp": "yes", "ProtectKernelLogs": "yes", "ProtectClock": "yes",
                 "RestrictRealtime": "yes"}
ROOT_EXEMPT = {
    # Pare-feu chargé avant le réseau (DefaultDependencies=no) : /tmp n'est pas
    # encore monté ; aucune entrée extérieure, une seule commande nft.
    "scanoria-firewall.service",
    # Assistant de premier démarrage sur la console texte : règle l'heure, le
    # réseau, les mots de passe ; une seule exécution, avant toute exposition.
    "scanoria-firstboot.service",
}
# Expositions maximales (systemd-analyze security, de 0 à 10) : relevées le
# 2026-11-30 (systemd 255), tolérance 0,3 (versions de systemd). Une unité
# absente de la table (services root ordinaires) doit rester sous 8,4.
EXPOSURE_MAX = {
    "scanoria-console.service": 1.4, "scanoria-worker.service": 1.4, "scanoria-ai.service": 1.4,
    "scanoria-runner.service": 7.4, "scanoria-firewall.service": 9.4, "scanoria-firstboot.service": 9.4,
}
EXPOSURE_DEFAULT_MAX = 8.4

NGINX_TEMPLATES = ("nginx/scanoria.conf.tmpl", "nginx/modules/tls.inc.tmpl",
                   "nginx/modules/feeds-mirror.conf.tmpl")
TLS_CIPHER_RE = re.compile(r"^ECDHE-(ECDSA|RSA)-(AES(128|256)-GCM-SHA(256|384)|CHACHA20-POLY1305)$")
HSTS_RE = re.compile(r'Strict-Transport-Security\s+"max-age=([0-9]+);\s*includeSubDomains"\s+always')

SSHD_EXPECTED = {
    "permitrootlogin": "no", "permitemptypasswords": "no", "x11forwarding": "no",
    "allowagentforwarding": "no", "allowtcpforwarding": "no", "permittunnel": "no",
    "permituserenvironment": "no", "gatewayports": "no",
}
SSHD_MAX = {"maxauthtries": 4, "logingracetime": 60}
WEAK_SSH = re.compile(r"(^|,)(3des|arcfour|blowfish|cast128|aes(128|192|256)-cbc|hmac-md5|hmac-sha1|"
                      r"diffie-hellman-group(1|14)-sha1|diffie-hellman-group-exchange-sha1)")

SECRET_FILES = (
    # (chemin, mode maximal, propriétaire attendu ou None)
    ("/var/lib/scanoria/console/secret.key", 0o600, "scanoria"),
    ("/etc/scanoria/pki/active/privkey.pem", 0o600, "root"),
    ("/etc/scanoria/pki/ca/ca.key", 0o600, "root"),
)
SECRET_DIRS = ("/etc/scanoria/keys", "/etc/scanoria/trusted-keys", "/etc/scanoria/pki")
NO_WORLD_WRITE = ("/opt/scanoria", "/etc/scanoria", "/var/lib/scanoria", "/usr/lib/scanoria",
                  "/usr/share/scanoria")
SYSTEM_ACCOUNTS = ("scanoria", "scanoria-ai", "scanoria-mirror")
NOLOGIN = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false")


class Report:
    def __init__(self):
        self.checks = []

    def add(self, cid, status, message, details=None):
        c = {"id": cid, "status": status, "message": message[:500]}
        if details:
            c["details"] = details
        self.checks.append(c)


# --------------------------------------------------------------------------
# Lecture des fichiers
# --------------------------------------------------------------------------

def _read(path, limit=1 << 20):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        try:
            return f.read(limit).decode("utf-8", "strict")
        except UnicodeDecodeError:
            return None


def parse_unit(text):
    """{section: {clé: [valeurs]}} d'une unité systemd (sans continuation de ligne)."""
    out, section = {}, None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            section = out.setdefault(line[1:-1], {})
            continue
        if section is None or "=" not in line:
            continue
        k, v = line.split("=", 1)
        section.setdefault(k.strip(), []).append(v.strip())
    return out


def _last(svc, key):
    v = svc.get(key)
    return v[-1] if v else None


def _units(root):
    d = os.path.join(root, UNIT_DIR.lstrip("/"))
    try:
        names = sorted(n for n in os.listdir(d) if n.startswith("scanoria-") and n.endswith(".service"))
    except OSError:
        return {}
    return {n: parse_unit(_read(os.path.join(d, n))) for n in names}


# --------------------------------------------------------------------------
# Contrôles statiques (arbre source ou appliance)
# --------------------------------------------------------------------------

def check_units_unprivileged(rep, units):
    bad = []
    for name in UNPRIVILEGED_UNITS:
        svc = units.get(name, {}).get("Service")
        if svc is None:
            bad.append(name + ": missing")
            continue
        for k, want in UNPRIVILEGED_REQUIRED.items():
            if _last(svc, k) != want:
                bad.append("%s: %s=%s" % (name, k, want))
        for k in UNPRIVILEGED_PRESENT:
            if not _last(svc, k):
                bad.append("%s: %s missing" % (name, k))
        if _last(svc, "User") in (None, "root", "0"):
            bad.append(name + ": runs as root")
        if "~@privileged" not in (svc.get("SystemCallFilter") or []):
            bad.append(name + ": SystemCallFilter=~@privileged")
    if bad:
        rep.add("hardening.units-unprivileged", "fail", "; ".join(bad[:8]), {"problems": bad})
    else:
        rep.add("hardening.units-unprivileged", "pass",
                "console, worker and AI services fully sandboxed (%d settings each)" % len(UNPRIVILEGED_REQUIRED))


def check_units_root(rep, units):
    bad = []
    for name, unit in units.items():
        svc = unit.get("Service", {})
        if name in UNPRIVILEGED_UNITS or name in ROOT_EXEMPT:
            continue
        umask = _last(svc, "UMask")
        if umask is None or not re.fullmatch(r"0?0[0-7][2367]", umask):
            bad.append("%s: UMask without world write protection" % name)
        if _last(svc, "ProtectHome") not in ("yes", "read-only"):
            bad.append("%s: ProtectHome" % name)
        for k, want in ROOT_REQUIRED.items():
            if _last(svc, k) != want:
                bad.append("%s: %s=%s" % (name, k, want))
    if bad:
        rep.add("hardening.units-root", "fail", "; ".join(bad[:8]), {"problems": bad})
    else:
        rep.add("hardening.units-root", "pass", "root services: private /tmp, protected home, kernel logs "
                "and clock, no realtime, restrictive umask (%d units)" % (len(units) - len(UNPRIVILEGED_UNITS)
                                                                          - len(ROOT_EXEMPT)))


TMPFILES_LINE = re.compile(r"^d\s+(\S+)\s+(0[0-7]{3})\s+(\S+)\s+(\S+)")


def check_tmpfiles(rep, root):
    text = _read(os.path.join(root, "usr/lib/tmpfiles.d/scanoria.conf"))
    if text is None:
        rep.add("hardening.state-dirs", "fail", "tmpfiles.d/scanoria.conf missing")
        return
    bad, n = [], 0
    for line in text.splitlines():
        m = TMPFILES_LINE.match(line)
        if not m:
            continue
        n += 1
        path, mode = m.group(1), int(m.group(2), 8)
        if mode & 0o007:
            bad.append("%s %s" % (path, m.group(2)))
        if path.startswith(("/etc/scanoria", "/var/lib/scanoria/requests/work", "/var/lib/scanoria/updates",
                            "/var/lib/scanoria/backups")) and m.group(3) != "root":
            bad.append("%s not owned by root" % path)
    if bad or n == 0:
        rep.add("hardening.state-dirs", "fail", "state directories open to other users: " + ", ".join(bad[:8]),
                {"problems": bad})
    else:
        rep.add("hardening.state-dirs", "pass", "%d state directories, none open to other users" % n)


def _nginx_texts(root):
    share = os.path.join(root, "usr/share/scanoria")
    return {t: _read(os.path.join(share, t)) for t in NGINX_TEMPLATES}


def check_nginx_tls(rep, root):
    bad = []
    for name, text in _nginx_texts(root).items():
        if text is None:
            bad.append(name + " missing")
            continue
        protos = re.findall(r"^\s*ssl_protocols\s+([^;]+);", text, re.M)
        ciphers = re.findall(r"^\s*ssl_ciphers\s+([^;]+);", text, re.M)
        if not protos or any(p.split() != ["TLSv1.2", "TLSv1.3"] for p in protos):
            bad.append(name + ": ssl_protocols TLSv1.2 TLSv1.3 only")
        if not ciphers or any(not all(TLS_CIPHER_RE.match(c) for c in cs.split(":")) for cs in ciphers):
            bad.append(name + ": ssl_ciphers ECDHE + AEAD only")
        if len(re.findall(r"^\s*ssl_session_tickets\s+off;", text, re.M)) != len(protos) \
                or re.search(r"^\s*ssl_session_tickets\s+on;", text, re.M):
            bad.append(name + ": ssl_session_tickets off")
    if bad:
        rep.add("hardening.nginx-tls", "fail", "; ".join(bad), {"problems": bad})
    else:
        rep.add("hardening.nginx-tls", "pass", "TLS 1.2+ with forward-secret AEAD suites only, no session tickets")


def check_nginx_headers(rep, root):
    texts = _nginx_texts(root)
    console, tls = texts.get(NGINX_TEMPLATES[0]) or "", texts.get(NGINX_TEMPLATES[1]) or ""
    bad = []
    for name, text in (("console", console), ("modules", tls)):
        m = HSTS_RE.search(text)
        if not m or int(m.group(1)) < 31536000:
            bad.append(name + ": HSTS max-age >= 1 year with includeSubDomains")
        for h in ("X-Content-Type-Options nosniff", "Referrer-Policy no-referrer",
                  "Cross-Origin-Opener-Policy same-origin"):
            if h not in text:
                bad.append("%s: %s" % (name, h))
    for h in ("X-Frame-Options DENY", "Permissions-Policy"):
        if h not in console:
            bad.append("console: " + h)
    for name, text in texts.items():
        servers = len(re.findall(r"^server\s*\{", text or "", re.M))
        if servers != len(re.findall(r"^\s*server_tokens\s+off;", text or "", re.M)):
            bad.append(name + ": server_tokens off in every server")
    if bad:
        rep.add("hardening.nginx-headers", "fail", "; ".join(bad), {"problems": bad})
    else:
        rep.add("hardening.nginx-headers", "pass", "HSTS, nosniff, frame, referrer and isolation headers set")


def check_nginx_limits(rep, root):
    console = _nginx_texts(root).get(NGINX_TEMPLATES[0]) or ""
    bad = []
    if not re.search(r"^limit_req_zone\s+\$scanoria_auth_key\s+zone=scanoria_auth:\S+\s+rate=[0-9]+r/m;", console, re.M):
        bad.append("limit_req_zone scanoria_auth (per address, per minute)")
    block = re.search(r"location \^~ /api/auth/ \{(.*?)\n\t\}", console, re.S)
    if not block or "limit_req zone=scanoria_auth" not in block.group(1):
        bad.append("location /api/auth/: limit_req zone=scanoria_auth")
    if not re.search(r"^\s*limit_req_status\s+429;", console, re.M):
        bad.append("limit_req_status 429")
    if not re.search(r"^\tclient_max_body_size\s+1m;", console, re.M):
        bad.append("client_max_body_size 1m by default")
    for k in ("client_header_timeout", "client_body_timeout", "send_timeout"):
        if not re.search(r"^\t%s\s+[0-9]+s;" % k, console, re.M):
            bad.append(k)
    if bad:
        rep.add("hardening.nginx-limits", "fail", "; ".join(bad), {"problems": bad})
    else:
        rep.add("hardening.nginx-limits", "pass", "login rate limited per address, request size and timeouts bounded")


def check_templates(rep, root):
    """Gabarits des fichiers d'appoint : présents, marqués, sans réglage affaibli."""
    share = os.path.join(root, "usr/share/scanoria/hardening")
    bad = []
    texts = {}
    for did, tmpl, _dest, _cond in DROPINS:
        text = _read(os.path.join(share, tmpl))
        texts[did] = text or ""
        if text is None or MARK not in text:
            bad.append(tmpl + " missing or not marked")
    sshd = _sshd_settings(texts["sshd"])
    for k, want in SSHD_EXPECTED.items():
        if sshd.get(k) != want:
            bad.append("sshd: %s %s" % (k, want))
    for k, mx in SSHD_MAX.items():
        if not sshd.get(k, "").isdigit() or int(sshd[k]) > mx:
            bad.append("sshd: %s <= %d" % (k, mx))
    for k in ("passwordauthentication", "port", "listenaddress", "allowusers", "allowgroups"):
        if k in sshd:
            bad.append("sshd: %s must not be changed (maintenance access)" % k)
    for k in ("kexalgorithms", "ciphers", "macs"):
        if not sshd.get(k) or WEAK_SSH.search(sshd[k]):
            bad.append("sshd: %s without weak algorithms" % k)
    sysctl = _sysctl_settings(texts["sysctl"])
    for k in ("kernel.kptr_restrict", "kernel.dmesg_restrict", "fs.protected_symlinks",
              "fs.protected_hardlinks", "fs.suid_dumpable", "net.ipv4.conf.all.accept_redirects",
              "net.ipv4.conf.all.send_redirects", "kernel.unprivileged_bpf_disabled"):
        if k not in sysctl:
            bad.append("sysctl: " + k)
    for k in sysctl:
        if k.startswith("net.ipv4.ip_forward") or ".rp_filter" in k or k.startswith("vm.max_map_count"):
            bad.append("sysctl: %s belongs to Podman or a module" % k)
    if "Storage=persistent" not in texts["journald"] or not re.search(r"^SystemMaxUse=", texts["journald"], re.M):
        bad.append("journald: persistent and bounded")
    if 'APT::Periodic::Unattended-Upgrade "1";' not in texts["apt"]:
        bad.append("apt: unattended security upgrades")
    if bad:
        rep.add("hardening.templates", "fail", "; ".join(bad[:8]), {"problems": bad})
    else:
        rep.add("hardening.templates", "pass", "SSH, kernel, journal and automatic update settings defined")


def check_accounts_static(rep, root):
    text = _read(os.path.join(root, "usr/lib/sysusers.d/scanoria.conf")) or ""
    bad, seen = [], set()
    for line in text.splitlines():
        parts = re.findall(r'"[^"]*"|\S+', line)
        if len(parts) >= 6 and parts[0] == "u":
            seen.add(parts[1])
            if parts[-1] not in NOLOGIN:
                bad.append("%s has a login shell" % parts[1])
            if parts[2] not in ("-",) and parts[2] == "0":
                bad.append("%s has uid 0" % parts[1])
    missing = [a for a in SYSTEM_ACCOUNTS if a not in seen]
    if bad or missing:
        rep.add("hardening.accounts", "fail", "; ".join(bad + ["%s not declared" % a for a in missing]))
    else:
        rep.add("hardening.accounts", "pass", "system accounts without login shell: " + ", ".join(sorted(seen)))


def _sshd_settings(text):
    out = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.lower().startswith("match "):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            out.setdefault(parts[0].lower(), parts[1].strip().lower())
    return out


def _sysctl_settings(text):
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*([a-z0-9_.]+)\s*=\s*(\S+)\s*$", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def static_checks(rep, root):
    units = _units(root)
    check_units_unprivileged(rep, units)
    check_units_root(rep, units)
    check_tmpfiles(rep, root)
    check_nginx_tls(rep, root)
    check_nginx_headers(rep, root)
    check_nginx_limits(rep, root)
    check_templates(rep, root)
    check_accounts_static(rep, root)


# --------------------------------------------------------------------------
# Contrôles sur l'appliance
# --------------------------------------------------------------------------

def check_exposure(rep):
    worst, bad, scores = None, [], {}
    for name in sorted(_units(ROOTFS)):
        r = common.run("systemd-analyze", ["security", "--no-pager", name], timeout=60)
        m = re.search(r"Overall exposure level for \S+: ([0-9]+\.[0-9])", r.text)
        if not m:
            continue
        score = float(m.group(1))
        scores[name] = score
        if score > EXPOSURE_MAX.get(name, EXPOSURE_DEFAULT_MAX) + 0.3:
            bad.append("%s %.1f" % (name, score))
        worst = score if worst is None else max(worst, score)
    if not scores:
        rep.add("hardening.exposure", "skip", "systemd-analyze security unavailable")
    elif bad:
        rep.add("hardening.exposure", "fail", "exposure above the documented level: " + ", ".join(bad),
                {"scores": scores})
    else:
        rep.add("hardening.exposure", "pass", "%d units within their documented exposure" % len(scores),
                {"scores": scores})


def _sshd(args, timeout):
    """sshd -t / -T. Le serveur SSH est activé par socket : tant qu'aucune session
    n'est ouverte, son répertoire de séparation de privilèges (/run/sshd, créé par
    ssh.service) n'existe pas et sshd refuse tout contrôle. Il est créé ici, comme
    le ferait systemd (root, 0755)."""
    os.makedirs(common.p("/run/sshd"), mode=0o755, exist_ok=True)
    r = common.run("sshd", args, timeout=timeout, stderr_tail=2048)
    why = (r.stderr or b"").decode("utf-8", "replace").strip().splitlines()
    return r, (": " + why[-1][:200]) if why else ""


def check_sshd_live(rep):
    if not os.path.exists(common.p("/usr/sbin/sshd")):
        rep.add("hardening.ssh", "skip", "SSH server not installed")
        return
    r, why = _sshd(["-T"], 30)
    eff = {}
    for line in r.text.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            eff[parts[0].lower()] = parts[1].strip().lower()
    if r.returncode != 0 or not eff:
        rep.add("hardening.ssh", "fail", "effective SSH configuration unreadable (sshd -T)" + why)
        return
    bad = ["%s=%s" % (k, eff.get(k)) for k, want in SSHD_EXPECTED.items() if eff.get(k) != want]
    bad += ["%s=%s" % (k, eff.get(k)) for k, mx in SSHD_MAX.items()
            if not eff.get(k, "").isdigit() or int(eff[k]) > mx]
    bad += ["%s has weak algorithms" % k for k in ("kexalgorithms", "ciphers", "macs") if WEAK_SSH.search(eff.get(k, ""))]
    if bad:
        rep.add("hardening.ssh", "fail", "SSH: " + ", ".join(bad[:8]), {"problems": bad})
    else:
        rep.add("hardening.ssh", "pass", "SSH: no root login, no forwarding, bounded attempts, strong algorithms")


def check_sysctl_live(rep):
    want = _sysctl_settings(_read(os.path.join(TEMPLATES, "sysctl.conf")))
    bad = []
    for k, v in sorted(want.items()):
        try:
            with open(common.p("/proc/sys/" + k.replace(".", "/")), encoding="ascii") as f:
                got = f.read().strip()
        except OSError:
            continue  # réglage absent de ce noyau
        if got.split() != v.split():
            bad.append("%s=%s (expected %s)" % (k, got, v))
    if not want:
        rep.add("hardening.sysctl", "fail", "kernel settings template missing")
    elif bad:
        rep.add("hardening.sysctl", "fail", "kernel: " + ", ".join(bad[:6]), {"problems": bad})
    else:
        rep.add("hardening.sysctl", "pass", "%d kernel settings applied" % len(want))


def check_accounts_live(rep):
    bad = []
    try:
        with open(common.p("/etc/passwd"), encoding="utf-8") as f:
            for line in f:
                parts = line.rstrip("\n").split(":")
                if len(parts) != 7:
                    continue
                if parts[2] == "0" and parts[0] != "root":
                    bad.append("%s has uid 0" % parts[0])
                if parts[0] in SYSTEM_ACCOUNTS and parts[6] not in NOLOGIN:
                    bad.append("%s has a login shell" % parts[0])
    except OSError:
        bad.append("/etc/passwd unreadable")
    try:
        with open(common.p("/etc/shadow"), encoding="utf-8") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) > 1 and parts[1] == "":
                    bad.append("%s has an empty password" % parts[0])
    except OSError:
        pass
    sudoers = [common.p("/etc/sudoers")]
    try:
        d = common.p("/etc/sudoers.d")
        sudoers += [os.path.join(d, n) for n in sorted(os.listdir(d))]
    except OSError:
        pass
    for path in sudoers:
        text = _read(path) or ""
        for line in text.splitlines():
            if not line.lstrip().startswith("#") and "NOPASSWD" in line:
                bad.append("%s grants sudo without password" % os.path.basename(path))
                break
    if bad:
        rep.add("hardening.accounts-live", "fail", "; ".join(bad[:8]), {"problems": bad})
    else:
        rep.add("hardening.accounts-live", "pass", "no extra uid 0, no empty password, sudo asks for a password, "
                "service accounts without shell")


def check_secrets(rep):
    bad = []
    for path, mx, owner in SECRET_FILES:
        try:
            st = os.lstat(common.p(path))
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & ~mx:
            bad.append("%s mode %o" % (path, stat.S_IMODE(st.st_mode)))
        elif owner and not common.TEST_ROOT:
            import pwd
            try:
                if pwd.getpwuid(st.st_uid).pw_name != owner:
                    bad.append(path + " owner")
            except KeyError:
                bad.append(path + " owner")
    for d in SECRET_DIRS:
        try:
            st = os.lstat(common.p(d))
        except FileNotFoundError:
            continue
        if stat.S_IMODE(st.st_mode) & 0o077:
            bad.append("%s mode %o" % (d, stat.S_IMODE(st.st_mode)))
    if bad:
        rep.add("hardening.secrets", "fail", "; ".join(bad), {"problems": bad})
    else:
        rep.add("hardening.secrets", "pass", "keys readable by their owner only")


def check_world_writable(rep):
    bad, seen = [], 0
    for top in NO_WORLD_WRITE:
        for dirpath, dirnames, filenames in os.walk(common.p(top)):
            for n in dirnames + filenames:
                seen += 1
                if seen > 200000:
                    break
                path = os.path.join(dirpath, n)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                if st.st_mode & 0o002 and not (stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX):
                    bad.append(path[len(common.TEST_ROOT):] if common.TEST_ROOT else path)
    if bad:
        rep.add("hardening.world-writable", "fail", "writable by anyone: " + ", ".join(bad[:5]),
                {"paths": bad[:50]})
    else:
        rep.add("hardening.world-writable", "pass", "no file writable by other users in the appliance paths")


def check_firewall_policy(rep):
    r = common.run("nft", ["list", "chain", "inet", "scanoria", "input"], timeout=30)
    if r.returncode != 0 or "policy drop" not in r.text:
        rep.add("hardening.firewall-input", "fail", "input chain of table inet scanoria missing or not drop by default")
        return
    rep.add("hardening.firewall-input", "pass", "inbound traffic dropped by default, administration from declared "
            "networks only")


def _helper_idle():
    """True si aucune demande du helper n'est en cours (verrou libre)."""
    try:
        fd = os.open(common.RUN + "/helper.lock", os.O_RDWR | os.O_NOFOLLOW)
    except OSError:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def _runner_busy():
    try:
        st = common.load_json_file(common.RUN + "/runner.json", 1 << 16)
        return int(st.get("busy") or 0)
    except (OSError, common.JsonError, AttributeError, TypeError, ValueError):
        return 0


def check_residual(rep):
    """Aucune règle DAST ni montage de sauvegarde ne survit à son analyse ou sa sauvegarde."""
    leftovers = []
    if _runner_busy() == 0:
        for s in ("allow4", "testbed4"):
            r = common.run("nft", ["-j", "list", "set", "inet", "scanoria_dast", s], timeout=30)
            if r.returncode != 0:
                continue  # table absente : aucune analyse DAST depuis le démarrage
            try:
                doc = json.loads(r.text)
            except ValueError:
                continue
            for item in doc.get("nftables", []):
                if (item.get("set") or {}).get("elem"):
                    leftovers.append("nft set scanoria_dast %s not empty" % s)
    if _helper_idle():
        try:
            with open(common.p("/proc/self/mounts"), encoding="utf-8") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) > 1 and parts[1].startswith("/run/scanoria/backup/"):
                        leftovers.append("backup share still mounted on " + parts[1])
        except OSError:
            pass
    if leftovers:
        rep.add("hardening.residual", "fail", "; ".join(leftovers[:5]), {"problems": leftovers})
    else:
        rep.add("hardening.residual", "pass", "no DAST rule or backup mount left once idle")


def check_http(rep, name):
    if not name:
        rep.add("hardening.http-headers", "skip", "appliance name not set")
        return
    args = ["--silent", "--max-time", "10", "--proto", "=https", "--head",
            "--resolve", "%s:443:127.0.0.1" % name]
    if os.path.isfile(common.ETC + "/pki/ca/ca.crt"):
        args += ["--cacert", common.ETC + "/pki/ca/ca.crt"]
    args.append("https://%s/" % name)
    r = common.run("curl", args, timeout=30)
    headers = {}
    for line in r.text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    csp = headers.get("content-security-policy", "")
    bad = []
    if "includesubdomains" not in headers.get("strict-transport-security", "").lower():
        bad.append("HSTS")
    m = re.search(r"script-src ([^;]*)", csp)
    if not m or "'unsafe-inline'" in m.group(1) or "'unsafe-eval'" in m.group(1):
        bad.append("Content-Security-Policy script-src")
    if "frame-ancestors 'none'" not in csp or "object-src 'none'" not in csp:
        bad.append("Content-Security-Policy frame-ancestors/object-src")
    if headers.get("x-content-type-options") != "nosniff":
        bad.append("nosniff")
    if "server" in headers and re.search(r"[0-9]", headers["server"]):
        bad.append("server version disclosed")
    if "x-powered-by" in headers:
        bad.append("X-Powered-By")
    if r.returncode != 0:
        rep.add("hardening.http-headers", "fail", "console page unreachable through nginx")
    elif bad:
        rep.add("hardening.http-headers", "fail", "console page: " + ", ".join(bad))
    else:
        rep.add("hardening.http-headers", "pass", "console page served with HSTS and a strict script policy")


def check_dropins_live(rep):
    """Mises à jour de sécurité automatiques et journal persistant (H12, H13)."""
    unattended = os.path.exists(common.p("/usr/bin/unattended-upgrade"))
    apt = common.p(DROPINS[3][2])
    if unattended and _managed(apt) and _read(apt) == _read(os.path.join(TEMPLATES, DROPINS[3][1])):
        rep.add("hardening.auto-updates", "pass", "security updates installed automatically (unattended-upgrades)")
    else:
        rep.add("hardening.auto-updates", "fail", "unattended-upgrades missing" if not unattended
                else "automatic security updates not configured (%s)" % DROPINS[3][2])
    journald = common.p(DROPINS[2][2])
    if _managed(journald) and os.path.isdir(common.p("/var/log/journal")):
        rep.add("hardening.journal", "pass", "persistent, bounded system journal")
    else:
        rep.add("hardening.journal", "fail", "system journal not persistent or not bounded (%s)" % DROPINS[2][2])


def check_applied(rep):
    """Dernière exécution de « scanoria-hardening apply » (avertissement seulement)."""
    try:
        st = common.load_json_file(STATUS_FILE, 1 << 20)
    except (OSError, common.JsonError):
        rep.add("hardening.applied", "warn", "hardening never applied (scanoria-hardening.service)")
        return
    items = st.get("items") if isinstance(st, dict) else None
    failed = [i.get("id") for i in items or [] if isinstance(i, dict) and i.get("status") == "fail"]
    if not isinstance(items, list):
        rep.add("hardening.applied", "warn", "hardening status unreadable")
    elif failed:
        rep.add("hardening.applied", "warn", "hardening step(s) failed: %s (journalctl -u scanoria-hardening)"
                % ", ".join(str(f) for f in failed), {"applied_at": st.get("applied_at"), "failed": failed})
    else:
        rep.add("hardening.applied", "pass", "hardening applied at %s" % st.get("applied_at"),
                {"applied_at": st.get("applied_at")})


def checks(source=None, name=None):
    """Contrôles H01… ; avec source (arbre src/rootfs), statiques seulement."""
    rep = Report()
    if source is not None:
        static_checks(rep, source)
        return rep.checks
    static_checks(rep, ROOTFS)
    check_exposure(rep)
    check_sshd_live(rep)
    check_sysctl_live(rep)
    check_accounts_live(rep)
    check_secrets(rep)
    check_world_writable(rep)
    check_firewall_policy(rep)
    check_residual(rep)
    check_dropins_live(rep)
    check_http(rep, name)
    check_applied(rep)
    return rep.checks


# --------------------------------------------------------------------------
# Application (scanoria-hardening.service)
# --------------------------------------------------------------------------

def _managed(path):
    text = _read(path, 1 << 16)
    return text is not None and MARK in text


def _install_dropin(did, tmpl, dest, cond):
    """Pose un fichier d'appoint ; (statut, message, changé)."""
    if not os.path.exists(common.p(cond)):
        return "skip", "%s not present" % cond, False
    data = _read(os.path.join(TEMPLATES, tmpl))
    if data is None or MARK not in data:
        return "fail", "template %s missing" % tmpl, False
    target = common.p(dest)
    if os.path.lexists(target) and not _managed(target):
        return "fail", "%s exists and is not managed by Scanoria: left untouched" % dest, False
    if _read(target) == data:
        return "pass", "%s up to date" % dest, False
    os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
    old = _read(target)
    common.atomic_write(target, data, 0o644, group_scanoria=False)
    if did == "sshd":
        r, why = _sshd(["-t"], 60)
        if r.returncode != 0:
            if old is not None:
                common.atomic_write(target, old, 0o644, group_scanoria=False)
            else:
                os.unlink(target)
            return "fail", "sshd -t refused the hardening file: previous configuration kept" + why, False
    return "pass", "%s written" % dest, True


def _reload(did):
    if did == "sshd":
        # Rechargement (SIGHUP) : les sessions ouvertes ne sont pas coupées.
        common.run("systemctl", ["try-reload-or-restart", "ssh.service"], timeout=120)
    elif did == "sysctl":
        r = common.run("sysctl", ["-q", "--load=/etc/sysctl.d/99-scanoria.conf"], timeout=60)
        if r.returncode != 0:
            return "warn", "some kernel settings are not supported by this kernel"
    elif did == "journald":
        common.run("systemctl", ["try-restart", "systemd-journald.service"], timeout=120)
    return None


def _nginx_resync():
    """Sites nginx régénérés si leur gabarit a changé (nginx -t, retour arrière)."""
    from . import helper, routing
    fqdn = routing.appliance_fqdn()
    if fqdn is None:
        return "skip", "appliance name not set"
    with open(os.path.join(common.SHARE_DIR, "nginx", "scanoria.conf.tmpl"), encoding="utf-8") as f:
        want = f.read().replace("@FQDN@", fqdn)
    if not os.path.exists("/proc/net/if_inet6"):
        want = "".join(ln for ln in want.splitlines(True) if "listen [::]" not in ln)
    changed = []
    with helper.Lock(60):
        if _read(common.p("/etc/nginx/sites-available/scanoria.conf")) != want:
            helper.nginx_apply(fqdn, 120)
            changed.append("console")
        rec = routing.recorded()
        if rec is not None and rec.get("fqdn") == fqdn:
            files = routing.render(fqdn, routing.validate(fqdn, rec["services"]))
            current = {n: _read(os.path.join(routing.SITES_DIR, n)) for n in files}
            if any(current[n] != data for n, data in files.items()):
                routing.apply(fqdn, rec["services"], 120)
                changed.append("modules")
    return "pass", ("nginx sites regenerated: " + ", ".join(changed)) if changed else "nginx sites up to date"


def apply():
    items = []
    for did, tmpl, dest, cond in DROPINS:
        try:
            st, msg, changed = _install_dropin(did, tmpl, dest, cond)
            if changed:
                extra = _reload(did)
                if extra:
                    st, msg = extra
        except (OSError, common.Fail) as e:
            st, msg = "fail", "%s: %s" % (dest, getattr(e, "message", None) or e)
        items.append({"id": did, "status": st, "message": msg[:300]})
    try:
        st, msg = _nginx_resync()
    except common.Fail as e:
        st, msg = "fail", "nginx: %s (previous sites kept)" % e.message
    except (OSError, KeyError, TypeError, ValueError) as e:
        st, msg = "fail", "nginx: %r" % (e,)
    items.append({"id": "nginx", "status": st, "message": msg[:300]})
    for i in items:
        common.log("hardening %s: %s %s" % (i["id"], i["status"], i["message"]))
    try:
        common.shared_dir(os.path.dirname(STATUS_FILE))
        common.write_json(STATUS_FILE, {"applied_at": common.iso(common.now()), "items": items})
    except OSError as e:
        common.log("hardening status not written: %r" % (e,))
    return items


def remove():
    """Retire les fichiers d'appoint marqués Scanoria (désinstallation propre)."""
    removed = []
    for did, _tmpl, dest, _cond in DROPINS:
        target = common.p(dest)
        if os.path.lexists(target) and _managed(target):
            os.unlink(target)
            removed.append(dest)
            _reload(did)
    try:
        os.unlink(STATUS_FILE)
    except FileNotFoundError:
        pass
    return removed


def main(argv):
    if argv == ["apply"]:
        if not common.TEST_ROOT and os.geteuid() != 0:
            sys.stderr.write("scanoria-hardening: root required\n")
            return 2
        try:
            apply()
        except Exception as e:  # noqa: BLE001 — jamais bloquant (démarrage, mise à jour)
            common.log("hardening: internal error %r" % (e,))
        return 0
    if argv == ["remove"]:
        if not common.TEST_ROOT and os.geteuid() != 0:
            sys.stderr.write("scanoria-hardening: root required\n")
            return 2
        for path in remove():
            sys.stdout.write("removed %s\n" % path)
        return 0
    sys.stderr.write("usage: scanoria-hardening apply|remove\n")
    return 2
