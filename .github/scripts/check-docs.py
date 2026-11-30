#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Contrôle automatique de la documentation (1.0, chantier E) :

  check-docs.py [RACINE_DU_DÉPÔT]

1. liens relatifs des fichiers Markdown versionnés : la cible existe, et
   l'ancre (#…) correspond à un titre du fichier visé (règle de GitHub) ;
2. exemples ``.scanoria.yml`` (blocs ``yaml`` qui commencent par
   ``version: 1`` dans docs/) valides contre docs/scanoria-config.schema.json ;
3. commandes ``scanoria-*`` citées (début de ligne d'un bloc de code, ou
   code en ligne avec argument) : un fichier de ce nom est versionné
   (sbin, client, SDK, unité systemd) ;
4. aucune infrastructure réelle : adresses IPv4 hors plages de
   documentation, privées ou locales, courriels hors domaines d'exemple ;
5. documents destinés aux utilisateurs (README.md, guides) : aucune mention
   de la distribution sous-jacente (CLAUDE.md § 3.1).

Bibliothèque standard ; PyYAML et jsonschema pour le point 2 (sinon : skip).
Code de sortie 0 si tout passe, 1 sinon (chaque problème est nommé).
"""

import ipaddress
import json
import os
import re
import subprocess
import sys
import unicodedata

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
SKIP_DIRS = ("webui/node_modules/", "webui/.nuxt/", "webui/.output/", "modules/", "catalog/tests/",
             "tests/fixtures/", "src/rootfs/usr/lib/scanoria/scan-tools/")
USER_DOCS = re.compile(r"^(README\.md|docs/(GUIDE-[A-Z-]+|[A-Z-]+-GUIDE)\.md)$")
DISTRO = re.compile(r"\b(ubuntu|debian|canonical|24\.04|noble)\b", re.I)
LINK = re.compile(r"(?<!!)\[(?:[^\]\\]|\\.)*\]\(([^()\s]+)(?:\s+\"[^\"]*\")?\)")
IPV4 = re.compile(r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?:/[0-9]{1,2})?(?![0-9.])")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b")
EMAIL_OK = re.compile(r"(^|\.)(exemple\.test|example\.(test|com|org|net)|users\.noreply\.github\.com|anthropic\.com)$")
INTERNAL_HOST = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(corp|lan|intra|internal|local)\b", re.I)

problems = []


def problem(path, line, msg):
    problems.append("%s:%d: %s" % (path, line, msg))


def md_files():
    out = subprocess.run(["git", "-c", "safe.directory=*", "-C", ROOT, "ls-files", "*.md"], capture_output=True, text=True, check=True).stdout
    return sorted(f for f in out.splitlines() if not f.startswith(SKIP_DIRS))


def slug(title):
    """Ancre d'un titre selon GitHub : minuscules, ponctuation retirée, espaces → -."""
    title = re.sub(r"<[^>]+>", "", title)
    title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title).strip().lower()
    out = []
    for ch in title:
        cat = unicodedata.category(ch)
        if ch in " -":
            out.append("-" if ch == " " else ch)
        elif ch == "_" or cat[0] in "LN" or cat == "Mn":
            out.append(ch)
    return "".join(out)


def strip_code(lines):
    """(numéro, ligne hors code, ligne brute, dans un bloc de code ?)"""
    fence = None
    for i, raw in enumerate(lines, 1):
        m = re.match(r"^\s*(```+|~~~+)", raw)
        if m:
            fence = None if fence and m.group(1)[0] == fence[0] else (fence or m.group(1))
            yield i, "", raw, True
            continue
        if fence:
            yield i, "", raw, True
        else:
            yield i, re.sub(r"`[^`]*`", "", raw), raw, False


_anchors = {}


def anchors(path):
    if path not in _anchors:
        seen, out = {}, set()
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except OSError:
            lines = []
        for _, _, raw, code in strip_code(lines):
            m = re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", raw) if not code else None
            if m:
                s = slug(m.group(2))
                n = seen.get(s, 0)
                seen[s] = n + 1
                out.add(s if n == 0 else "%s-%d" % (s, n))
        for m in re.finditer(r'<a\s+(?:name|id)="([^"]+)"', "\n".join(lines)):
            out.add(m.group(1))
        _anchors[path] = out
    return _anchors[path]


def check_links(rel, lines):
    base = os.path.dirname(os.path.join(ROOT, rel))
    for n, text, _, code in strip_code(lines):
        if code:
            continue
        for m in LINK.finditer(text):
            target = m.group(1)
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
                continue  # https:, mailto:…
            path, _, anchor = target.partition("#")
            full = os.path.normpath(os.path.join(base, path)) if path else os.path.join(ROOT, rel)
            if not full.startswith(ROOT + os.sep) and full != ROOT:
                continue  # lien de la forge (../../releases)
            if not os.path.exists(full):
                problem(rel, n, "broken link: %s" % target)
                continue
            if anchor and full.endswith(".md") and anchor.lower() not in anchors(full):
                problem(rel, n, "unknown anchor: %s" % target)


def known_commands():
    """Noms scanoria-* versionnés : commandes (sbin, client, SDK), unités, réseaux."""
    out = subprocess.run(["git", "-c", "safe.directory=*", "-C", ROOT, "ls-files"], capture_output=True, text=True, check=True).stdout
    names = set()
    for f in out.splitlines():
        base = os.path.basename(f)
        if base.startswith("scanoria-"):
            names.add(base.split(".")[0])
    return names


def check_commands(rel, lines, commands):
    for n, _, raw, code in strip_code(lines):
        candidates = []
        if code:
            m = re.match(r"^\s*(?:\$ |# |sudo )?(scanoria-[a-z][a-z0-9-]*)(?=\s|$)", raw)
            if m:
                candidates.append(m.group(1))
        else:
            # Code en ligne : seulement un appel avec argument (`scanoria-scan --wait`),
            # un nom seul pouvant désigner un service, un utilisateur ou un événement.
            candidates += re.findall(r"`(?:sudo )?(scanoria-[a-z][a-z0-9-]*) [^`]+`", raw)
        for c in candidates:
            if c not in commands:
                problem(rel, n, "unknown command: %s" % c)


def check_real_infra(rel, lines):
    for n, _, raw, _ in strip_code(lines):
        for m in IPV4.finditer(raw):
            try:
                ip = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue  # numéro de version
            doc = any(ip in ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
            if not (doc or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified
                    or ip.is_multicast or ip.is_reserved):
                problem(rel, n, "public IPv4 address: %s (use RFC 5737)" % m.group(1))
        for m in EMAIL.finditer(raw):
            if not EMAIL_OK.search(m.group(1).lower()):
                problem(rel, n, "real-looking e-mail domain: %s" % m.group(1))
        for m in INTERNAL_HOST.finditer(raw):
            problem(rel, n, "internal host name: %s (use exemple.test)" % m.group(0))


def check_distro(rel, lines):
    if not USER_DOCS.match(rel):
        return
    for n, _, raw, _ in strip_code(lines):
        m = DISTRO.search(raw)
        if m:
            problem(rel, n, "underlying distribution named in user documentation: %s" % m.group(0))


def check_examples(rel, lines, validator):
    if not rel.startswith("docs/"):
        return
    block, start, lang = None, 0, None
    for i, raw in enumerate(lines, 1):
        m = re.match(r"^\s*```+\s*([a-z]*)", raw)
        if m and block is None:
            block, start, lang = [], i, m.group(1)
            continue
        if m and block is not None:
            body = [ln for ln in block if ln.strip() and not ln.lstrip().startswith("#")]
            if lang in ("yaml", "yml") and body and body[0].strip() == "version: 1":
                if validator is None:
                    print("skip %s:%d: PyYAML or jsonschema missing, example not validated" % (rel, start))
                else:
                    validator(rel, start, "\n".join(block))
            block = None
            continue
        if block is not None:
            block.append(raw)


def make_validator():
    try:
        import jsonschema
        import yaml
    except ImportError:
        return None
    with open(os.path.join(ROOT, "docs", "scanoria-config.schema.json"), encoding="utf-8") as f:
        schema = json.load(f)
    cls = jsonschema.validators.validator_for(schema)
    v = cls(schema)

    def validate(rel, line, text):
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as e:
            problem(rel, line, "example is not valid YAML: %s" % str(e).splitlines()[0])
            return
        # Les dates YAML (2027-03-01) arrivent en datetime.date : texte ISO pour le schéma.
        doc = json.loads(json.dumps(doc, default=str))
        for err in sorted(v.iter_errors(doc), key=lambda e: list(e.path)):
            problem(rel, line, "example invalid against scanoria-config.schema.json: %s at %s"
                    % (err.message[:160], "/".join(str(p) for p in err.path) or "/"))
    return validate


def main():
    commands = known_commands()
    validator = make_validator()
    files = md_files()
    for rel in files:
        with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
            lines = f.read().splitlines()
        check_links(rel, lines)
        check_commands(rel, lines, commands)
        check_real_infra(rel, lines)
        check_distro(rel, lines)
        check_examples(rel, lines, validator)
    for p in problems:
        print("FAIL " + p)
    print("check-docs: %d file(s), %d problem(s)" % (len(files), len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
