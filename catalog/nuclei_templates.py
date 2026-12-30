#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Relève la dernière version de projectdiscovery/nuclei-templates (1.6.17, T10).

Une faille exploitée n'est vérifiable en ligne que si la base épinglée contient
son modèle : ce script évite que l'épinglage vieillisse. Il compare le manifeste
modules/nuclei-templates/module.yaml à la dernière étiquette stable, télécharge
l'archive de son commit et recalcule l'arbre Git avec le même code que le helper
(feeds.py). Rien n'est exécuté ni publié : une personne ou Claude relit la PR.

  nuclei_templates.py            affiche en JSON la version épinglée et la dernière ;
  nuclei_templates.py --write    réécrit le manifeste et docs/MODULES.md.
"""

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src/rootfs/usr/lib/scanoria/py"))
from scanoria import feeds  # noqa: E402

REPO = "projectdiscovery/nuclei-templates"
MANIFEST = "modules/nuclei-templates/module.yaml"
DOC = "docs/MODULES.md"
TAG_RE = re.compile(r"([0-9a-f]{40})\trefs/tags/v([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})(\^\{\})?\Z")


def latest(listing):
    """(version, commit) de la plus haute étiquette stable ; une étiquette annotée vaut le commit qu'elle désigne."""
    tags = {}
    for line in listing.splitlines():
        m = TAG_RE.match(line)
        if m:
            v = tuple(int(x) for x in m.group(2, 3, 4))
            if m.group(5) or v not in tags:
                tags[v] = m.group(1)
    if not tags:
        raise SystemExit("aucune étiquette stable lue sur %s" % REPO)
    v = max(tags)
    return "%d.%d.%d" % v, tags[v]


def pinned(text):
    """Version, commit et arbre du manifeste."""
    return {
        "version": re.search(r'(?m)^version: "([0-9.]+)"$', text).group(1),
        "commit": re.search(r"/tar\.gz/([0-9a-f]{40})\"", text).group(1),
        "tree": re.search(r'(?m)^    tree: "([0-9a-f]{40})"$', text).group(1),
    }


def rewrite(text, old, new, day):
    for key in ("commit", "tree"):
        text = text.replace(old[key], new[key])
    text = text.replace("v" + old["version"], "v" + new["version"])
    text = text.replace('version: "%s"' % old["version"], 'version: "%s"' % new["version"])
    text = re.sub(r"\(relevés le \d{4}-\d{2}-\d{2} par", "(relevés le %s par" % day, text)
    text = re.sub(r"Licence relevée le \d{4}-\d{2}-\d{2}", "Licence relevée le " + day, text)
    return re.sub(r'(?m)^(  verified_at: )"\d{4}-\d{2}-\d{2}"$', r'\1"%s"' % day, text)


def tree_of(commit):
    """Arbre Git recalculé de l'archive du commit, et texte de la licence."""
    work = tempfile.mkdtemp(prefix="nuclei-templates-")
    try:
        archive = os.path.join(work, "a.tar.gz")
        url = "https://codeload.github.com/%s/tar.gz/%s" % (REPO, commit)
        with urllib.request.urlopen(url, timeout=120) as r, open(archive, "wb") as f:  # nosec B310  # https:// écrit en dur
            data = r.read(feeds.MAX_TREE_ARCHIVE + 1)
            if len(data) > feeds.MAX_TREE_ARCHIVE:
                raise SystemExit("archive trop grosse")
            f.write(data)
        dest = os.path.join(work, "x")
        feeds.extract_tree(archive, dest)
        with open(os.path.join(dest, "LICENSE.md"), encoding="utf-8") as f:
            licence = f.read(4096)
        return feeds.git_tree_sha(dest), licence
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--write", action="store_true")
    a = p.parse_args()
    with open(os.path.join(ROOT, MANIFEST), encoding="utf-8") as f:
        text = f.read()
    old = pinned(text)
    listing = subprocess.run(["git", "ls-remote", "--tags", "https://github.com/%s.git" % REPO], check=True, capture_output=True, text=True, timeout=120).stdout
    version, commit = latest(listing)
    out = {"pinned": old, "latest": {"version": version, "commit": commit}, "outdated": commit != old["commit"]}
    if out["outdated"]:
        tree, licence = tree_of(commit)
        # Licence changée : à relire avant toute montée de version (CLAUDE.md § 5).
        if "MIT License" not in licence:
            raise SystemExit("LICENSE.md de v%s n'est plus reconnue comme MIT : à relire" % version)
        out["latest"]["tree"] = tree
        if a.write:
            with open(os.path.join(ROOT, MANIFEST), "w", encoding="utf-8") as f:
                f.write(rewrite(text, old, out["latest"], datetime.date.today().isoformat()))
            doc = os.path.join(ROOT, DOC)
            with open(doc, encoding="utf-8") as f:
                lines = f.read()
            with open(doc, "w", encoding="utf-8") as f:
                f.write(re.sub(r"(?m)^(\| `nuclei-templates` \| [^|]*\| [^|]*\| )[0-9.]+", r"\g<1>" + version, lines))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
