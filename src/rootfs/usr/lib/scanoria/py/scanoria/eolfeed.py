# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Fins de vie des produits (1.3.0, W8, docs/VEILLE.md) : feed « eol », format
« eol-json ».

Source : l'export complet de l'API v1 d'endoflife.date (« products/full »),
données sous licence MIT. Le document est lu, validé produit par produit et
normalisé en export.jsonl.gz, une ligne par produit :
  {"product", "label", "category", "purls", "cpes", "releases": [
      {"cycle", "label", "eol_from", "is_eol", "is_maintained", "lts", "latest"}]}
Seuls les produits qui portent un identifiant purl ou CPE sont gardés : la
console ne peut rattacher les autres à aucun composant. Un produit mal formé
est ignoré (compté) ; un document sans assez de produits valides est refusé
et la base précédente reste active. Rien n'est exécuté.
"""

import datetime
import gzip
import json
import re

MAX_DOC = 64 << 20
MAX_PRODUCTS = 5000
MIN_PRODUCTS = 50
MAX_RELEASES = 400
MAX_IDENTIFIERS = 60
PRODUCT_RE = re.compile(r"[a-z0-9][a-z0-9._+-]{0,99}\Z")
CYCLE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+ -]{0,63}\Z")
PURL_RE = re.compile(r"pkg:[a-z][a-z0-9.+-]{0,31}/[^\s\x00-\x1f\x7f]{1,480}\Z")
CPE_RE = re.compile(r"cpe:(2\.3:|/)[^\s\x00-\x1f\x7f]{1,480}\Z")
DAY_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
TEXT_RE = re.compile(r"[^\x00-\x1f\x7f]{1,200}\Z")


class Invalid(Exception):
    pass


def _day(v):
    """Date « AAAA-MM-JJ » valide, ou None."""
    if not isinstance(v, str) or not DAY_RE.match(v):
        return None
    try:
        datetime.date.fromisoformat(v)
    except ValueError:
        return None
    return v


def _text(v, default=None):
    return v.strip() if isinstance(v, str) and TEXT_RE.match(v.strip() or "\x00") else default


def _bool(v):
    return v if isinstance(v, bool) else None


def release_of(r):
    if not isinstance(r, dict):
        raise Invalid("release is not an object")
    cycle = r.get("name")
    if not isinstance(cycle, str) or not CYCLE_RE.match(cycle):
        raise Invalid("release has no valid cycle")
    eol = r.get("eolFrom")
    eol_from = _day(eol)
    if eol is not None and eol_from is None:
        raise Invalid("release %s: invalid eolFrom" % cycle)
    latest = r.get("latest")
    latest_name = latest.get("name") if isinstance(latest, dict) else None
    return {"cycle": cycle, "label": _text(r.get("label"), cycle), "eol_from": eol_from,
            "is_eol": _bool(r.get("isEol")), "is_maintained": _bool(r.get("isMaintained")),
            "lts": bool(r.get("isLts")) if isinstance(r.get("isLts"), bool) else False,
            "latest": latest_name if isinstance(latest_name, str) and CYCLE_RE.match(latest_name) else None}


def product_of(p):
    if not isinstance(p, dict):
        raise Invalid("product is not an object")
    name = p.get("name")
    if not isinstance(name, str) or not PRODUCT_RE.match(name):
        raise Invalid("product has an invalid name")
    purls, cpes = [], []
    idents = p.get("identifiers") or []
    if not isinstance(idents, list):
        raise Invalid("%s: identifiers is not a list" % name)
    for ident in idents[:MAX_IDENTIFIERS]:
        if not isinstance(ident, dict) or not isinstance(ident.get("id"), str):
            continue
        kind, value = ident.get("type"), ident["id"].strip()
        if kind == "purl" and PURL_RE.match(value) and value not in purls:
            purls.append(value)
        elif kind == "cpe" and CPE_RE.match(value) and value not in cpes:
            cpes.append(value)
    rels = p.get("releases")
    if not isinstance(rels, list) or not rels or len(rels) > MAX_RELEASES:
        raise Invalid("%s: unexpected release list" % name)
    releases = [release_of(r) for r in rels]
    category = p.get("category")
    return {"product": name, "label": _text(p.get("label"), name),
            "category": category if isinstance(category, str) and PRODUCT_RE.match(category) else None,
            "purls": sorted(purls), "cpes": sorted(cpes), "releases": releases}


def parse_eol(doc, out):
    """Document « products/full » (déjà lu en JSON) → out (jsonl.gz) ; retourne les détails."""
    if not isinstance(doc, dict) or not isinstance(doc.get("result"), list):
        raise Invalid("document has no product list")
    products = doc["result"]
    if len(products) > MAX_PRODUCTS:
        raise Invalid("too many products (%d)" % len(products))
    kept, skipped, seen = [], 0, set()
    for p in products:
        try:
            prod = product_of(p)
        except Invalid:
            skipped += 1
            continue
        if prod["product"] in seen:
            skipped += 1
            continue
        seen.add(prod["product"])
        if prod["purls"] or prod["cpes"]:
            kept.append(prod)
    if len(seen) < MIN_PRODUCTS:
        raise Invalid("only %d valid products, document refused" % len(seen))
    with gzip.GzipFile(out, "wb", mtime=0) as w:
        for prod in sorted(kept, key=lambda x: x["product"]):
            w.write((json.dumps(prod, separators=(",", ":"), ensure_ascii=True, sort_keys=True) + "\n").encode("ascii"))
    generated = doc.get("generated_at")
    return {"rows": len(kept), "products": len(seen), "skipped": skipped,
            "upstream_updated_at": generated if isinstance(generated, str) and len(generated) <= 40 else None}
