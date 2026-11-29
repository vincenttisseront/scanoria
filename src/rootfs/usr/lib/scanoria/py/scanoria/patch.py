# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Correctif proposé par IA (I4, contrat 46) : contrôle et application d'un diff.

Le runner (root) applique le diff d'une analyse « verify » sur la copie de
travail du commit analysé, avant de rejouer le seul module concerné. Rien de
la tâche n'est cru sur parole (principe 4) : les bornes du contrat 46 sont
revalidées ici, comme dans la console (webui/server/remediation/diff.ts, même
algorithme, mêmes jeux d'essai dans tests/fixtures/patch-cases.json).

Bornes :
- diff unifié texte, 64 Kio au plus, 5 fichiers et 50 blocs au plus ;
- modification de fichiers EXISTANTS seulement : ni création, ni suppression,
  ni renommage, ni changement de mode, ni lien symbolique, ni sous-module, ni
  binaire ;
- chemins relatifs sûrs (ni absolu, ni « .. », ni « \\ », ni .git), jamais un
  fichier d'exceptions d'un outil (.gitleaksignore, .trivyignore…) ;
- fichier de CI, de verrouillage ou de configuration d'un outil seulement si
  c'est le fichier du résultat ;
- aucune ligne ajoutée ne porte une exception en ligne (« nosec »,
  « nosemgrep »…) : un correctif qui cache le résultat est rejeté ;
- un fichier ne peut pas être vidé.

L'application ne suit aucun lien (O_NOFOLLOW à chaque niveau), lit au plus
1 Mio par fichier, n'accepte que de l'UTF-8 sans octet nul, et exige que les
lignes de contexte et retirées concordent exactement (décalage cherché au plus
près de la ligne annoncée, jamais de correspondance approximative).
"""

import os
import re
import stat

MAX_DIFF_BYTES = 64 * 1024
MAX_FILES = 5
MAX_HUNKS = 50
MAX_FILE_BYTES = 1 << 20

E_PATCH = "E_PATCH_INVALID"
E_PATCH_APPLY = "E_PATCH_APPLY"

FORBIDDEN_HEADERS = ("new file mode", "deleted file mode", "old mode", "new mode", "similarity index",
                     "dissimilarity index", "rename from", "rename to", "copy from", "copy to",
                     "GIT binary patch", "Binary files", "literal ", "delta ")

# Fichiers de CI : modifiables seulement si le résultat y est (correctif de workflow).
CI_RE = re.compile(r"(^|/)\.github/workflows/[^/]+\Z|(^|/)\.github/actions/.+\Z|(^|/)action\.ya?ml\Z|(^|/)\.forgejo/workflows/[^/]+\Z|(^|/)\.gitea/workflows/[^/]+\Z"
                   r"|(^|/)\.gitlab-ci\.ya?ml\Z|(^|/)Jenkinsfile\Z|(^|/)\.woodpecker(\.ya?ml|/[^/]+)\Z"
                   r"|(^|/)\.drone\.ya?ml\Z|(^|/)\.circleci/[^/]+\Z|(^|/)azure-pipelines\.ya?ml\Z|(^|/)\.tekton/[^/]+\Z")
LOCK_RE = re.compile(r"(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock"
                     r"|Pipfile\.lock|uv\.lock|pdm\.lock|requirements[^/]*\.lock|Gemfile\.lock|Cargo\.lock|go\.sum"
                     r"|composer\.lock|packages\.lock\.json|gradle\.lockfile|mix\.lock|pubspec\.lock|Package\.resolved"
                     r"|flake\.lock|\.terraform\.lock\.hcl)\Z")
# Exceptions des outils et métadonnées Git : jamais touchées par un correctif.
EXCEPTION_FILE_RE = re.compile(r"(^|/)(\.gitleaksignore|\.trivyignore(\.yaml)?|\.semgrepignore|\.opengrepignore"
                               r"|\.scanoria\.ya?ml|\.snyk|CODEOWNERS|\.gitattributes|\.gitmodules|\.gitignore"
                               r"|\.eslintignore|\.kics/.*|\.semgrep/.*)\Z")
# Configuration des outils : modifiable seulement si le résultat y est.
TOOL_CONFIG_RE = re.compile(r"(^|/)(\.gitleaks\.toml|trivy\.ya?ml|\.semgrep\.ya?ml|\.checkov\.ya?ml|\.bandit"
                            r"|bandit\.ya?ml|\.hadolint\.ya?ml|\.shellcheckrc|osv-scanner\.toml|sonar-project\.properties"
                            r"|kics\.config|\.kics\.ya?ml|\.zizmor\.ya?ml|zizmor\.ya?ml|\.grype\.ya?ml|\.opengrep\.ya?ml"
                            r"|\.pre-commit-config\.ya?ml|setup\.cfg|tox\.ini|\.flake8|pyproject\.toml|\.eslintrc[^/]*"
                            r"|\.yamllint[^/]*|\.tflint\.hcl)\Z")
# Exceptions en ligne des outils (et marques courantes) : interdites dans les lignes ajoutées.
SUPPRESS_RE = re.compile(r"nosec|nosemgrep|noqa|nolint|NOSONAR|gitleaks:allow|trivy:ignore|checkov:skip|kics-scan"
                         r"|hadolint\s+ignore|shellcheck\s+disable|tfsec:ignore|bandit:\s*skip|eslint-disable"
                         r"|@SuppressWarnings|noinspection|lgtm\[|codeql\[|semgrep:\s*ignore|zizmor:\s*ignore"
                         r"|scanoria[:-]ignore|pragma:\s*allowlist|detect-secrets|type:\s*ignore", re.I)

# Caractères de contrôle et de direction (bidi), invisibles à la relecture : interdits dans les lignes ajoutées.
CONTROL_RE = re.compile("[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
# Fichier de CI corrigé : rien qui télécharge ou exécute du code, lise un secret
# ou appelle une action non épinglée par empreinte (la PR brouillon déclenche la CI).
CI_DANGER_RE = re.compile(r"\b(curl|wget|ncat|socat|nc)\b|\|\s*(ba|z|da)?sh\b|\bsecrets\s*[.\[]|\bGITHUB_TOKEN\b"
                          r"|\bbase64\s+(-d|--decode)\b|\beval\b|\bpip3?\s+install\b|\bnpm\s+(i|install|exec)\b|\bnpx\b", re.I)
USES_RE = re.compile(r"^[ \t]*(?:-[ \t]*)?uses[ \t]*:[ \t]*['\"]?([^'\"\s#]+)")
PINNED_RE = re.compile(r"^(\./.*|[^@\s]+@[0-9a-f]{40})\Z")

HUNK_RE = re.compile(r"@@ -([0-9]{1,7})(?:,([0-9]{1,7}))? \+([0-9]{1,7})(?:,([0-9]{1,7}))? @@")
NO_EOL = "\\ No newline at end of file"


class PatchError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = str(message)[:500]


def _bad(message):
    raise PatchError(E_PATCH, message)


def safe_path(p):
    """Chemin relatif sûr du dépôt, ou PatchError."""
    if not isinstance(p, str) or not p or len(p) > 1024:
        _bad("invalid path")
    if p.startswith("/") or "\\" in p or "//" in p or any(ord(c) < 32 or ord(c) == 127 for c in p):
        _bad("unsafe path")
    parts = p.split("/")
    if any(x in ("", ".", "..") for x in parts):
        _bad("unsafe path")
    if any(x.lower() == ".git" for x in parts):
        _bad("path inside .git")
    return p


def _strip_prefix(s, prefix):
    if not s.startswith(prefix):
        _bad("unexpected file header")
    rest = s[len(prefix):]
    # git peut citer un nom (« "a/x y" ») : refusé, les noms cités sont rares et piégeux.
    if rest.startswith('"'):
        _bad("quoted path")
    # Une date éventuelle (diff -u) suit une tabulation.
    rest = rest.split("\t", 1)[0]
    return rest


def parse(diff):
    """[{path, hunks: [{old_start, old_lines: [...], new_lines: [...], old_eol, new_eol}]}]."""
    if not isinstance(diff, str):
        _bad("diff is not text")
    if len(diff.encode("utf-8")) > MAX_DIFF_BYTES:
        _bad("diff too large")
    if "\x00" in diff:
        _bad("binary diff")
    lines = diff.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    files, cur, i, hunks = [], None, 0, 0
    while i < len(lines):
        ln = lines[i]
        if any(ln.startswith(h) for h in FORBIDDEN_HEADERS):
            _bad("unsupported change (%s)" % ln.split(" ", 2)[0][:20])
        if ln.startswith("diff --git ") or ln.startswith("index ") or ln.startswith("diff "):
            if ln.startswith("index ") and re.search(r" (120000|160000)\Z", ln):
                _bad("symbolic link or submodule")
            i += 1
            continue
        if ln.startswith("--- "):
            if i + 1 >= len(lines) or not lines[i + 1].startswith("+++ "):
                _bad("missing +++ header")
            old = ln[4:]
            new = lines[i + 1][4:]
            if old.split("\t", 1)[0] == "/dev/null" or new.split("\t", 1)[0] == "/dev/null":
                _bad("file creation or deletion")
            a = _strip_prefix(old, "a/") if old.startswith("a/") else _strip_prefix(old, "")
            b = _strip_prefix(new, "b/") if new.startswith("b/") else _strip_prefix(new, "")
            if a != b:
                _bad("rename")
            path = safe_path(b)
            if any(f["path"] == path for f in files):
                _bad("file listed twice")
            cur = {"path": path, "hunks": [], "added": []}
            files.append(cur)
            if len(files) > MAX_FILES:
                _bad("too many files")
            i += 2
            continue
        m = HUNK_RE.match(ln)
        if m:
            if cur is None:
                _bad("hunk before file header")
            hunks += 1
            if hunks > MAX_HUNKS:
                _bad("too many hunks")
            o_start, o_n = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
            n_n = int(m.group(4) if m.group(4) is not None else 1)
            h = {"old_start": o_start, "old_lines": [], "new_lines": [], "old_eol": True, "new_eol": True}
            i += 1
            last = None
            while i < len(lines) and (len(h["old_lines"]) < o_n or len(h["new_lines"]) < n_n or lines[i] == NO_EOL):
                b = lines[i]
                if b == NO_EOL:
                    if last in (" ", "-"):
                        h["old_eol"] = False
                    if last in (" ", "+"):
                        h["new_eol"] = False
                    i += 1
                    continue
                tag, body = (b[:1], b[1:]) if b else (" ", "")
                if tag == " ":
                    h["old_lines"].append(body)
                    h["new_lines"].append(body)
                elif tag == "-":
                    h["old_lines"].append(body)
                elif tag == "+":
                    if SUPPRESS_RE.search(body):
                        _bad("added line carries an inline suppression")
                    if CONTROL_RE.search(body.rstrip("\r")):
                        _bad("added line carries a control or bidirectional character")
                    h["new_lines"].append(body)
                    cur["added"].append(body)
                else:
                    _bad("malformed hunk line")
                last = tag
                i += 1
            if len(h["old_lines"]) != o_n or len(h["new_lines"]) != n_n:
                _bad("hunk line counts do not match its header")
            if not h["old_lines"] and o_start == 0 and not h["new_lines"]:
                _bad("empty hunk")
            if h["old_lines"] == h["new_lines"] and h["old_eol"] == h["new_eol"]:
                _bad("hunk changes nothing")
            cur["hunks"].append(h)
            continue
        if ln.strip() == "":
            i += 1
            continue
        _bad("unexpected line outside a hunk")
    if not files or any(not f["hunks"] for f in files):
        _bad("diff modifies nothing")
    return files


def check(diff, target_path):
    """Bornes du contrat 46 ; rend la liste des fichiers parsés."""
    files = parse(diff)
    target = target_path if isinstance(target_path, str) else None
    for f in files:
        p = f["path"]
        if EXCEPTION_FILE_RE.search(p):
            _bad("exception or Git metadata file %s cannot be changed" % p)
        if (CI_RE.search(p) or LOCK_RE.search(p) or TOOL_CONFIG_RE.search(p)) and p != target:
            _bad("CI, lock or tool configuration file %s is outside the fix" % p)
        if CI_RE.search(p):
            for body in f["added"]:
                if CI_DANGER_RE.search(body):
                    _bad("added CI line downloads or runs code, or reads a secret")
                m = USES_RE.match(body)
                if m and not PINNED_RE.match(m.group(1)):
                    _bad("added CI step uses an action not pinned by commit")
    return files


def _split(text):
    """(lignes, fin de ligne finale)."""
    if text == "":
        return [], True
    eol = text.endswith("\n")
    lines = text.split("\n")
    if eol:
        lines.pop()
    return lines, eol


def apply_text(text, hunks):
    """Nouveau contenu d'un fichier ; PatchError si un bloc ne s'applique pas exactement."""
    lines, eol = _split(text)
    out, pos = [], 0
    for h in hunks:
        old, new = h["old_lines"], h["new_lines"]
        want = max(0, h["old_start"] - 1) if old else h["old_start"]
        found = None
        # Au plus près de la ligne annoncée, jamais avant la fin du bloc précédent.
        for d in range(0, len(lines) + 1):
            for cand in ((want - d, want + d) if d else (want,)):
                if cand < pos or cand + len(old) > len(lines):
                    continue
                if lines[cand:cand + len(old)] == old:
                    found = cand
                    break
            if found is not None:
                break
        if found is None:
            raise PatchError(E_PATCH_APPLY, "a hunk does not apply to the analysed commit")
        touches_end = found + len(old) == len(lines)
        if not h["old_eol"] and not (touches_end and not eol):
            raise PatchError(E_PATCH_APPLY, "end of file does not match the hunk")
        out.extend(lines[pos:found])
        out.extend(new)
        pos = found + len(old)
        if touches_end:
            eol = h["new_eol"]
    out.extend(lines[pos:])
    if not out:
        _bad("the fix empties the file")
    return "\n".join(out) + ("\n" if eol else "")


def _open_file(root, rel, flags):
    """Descripteur de root/rel sans suivre aucun lien ; le fichier doit exister."""
    parts = rel.split("/")
    dfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        return os.open(parts[-1], flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY, dir_fd=dfd)
    finally:
        os.close(dfd)


def _read(root, rel):
    try:
        fd = _open_file(root, rel, os.O_RDONLY)
    except OSError:
        raise PatchError(E_PATCH_APPLY, "file %s is missing or is a link" % rel)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise PatchError(E_PATCH_APPLY, "file %s is not a regular file" % rel)
        if st.st_size > MAX_FILE_BYTES:
            raise PatchError(E_PATCH_APPLY, "file %s is too large" % rel)
        os.set_blocking(f.fileno(), True)
        data = f.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES or b"\x00" in data:
        raise PatchError(E_PATCH_APPLY, "file %s is binary or too large" % rel)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise PatchError(E_PATCH_APPLY, "file %s is not UTF-8 text" % rel)


def _write(root, rel, text):
    fd = _open_file(root, rel, os.O_WRONLY | os.O_TRUNC)
    with os.fdopen(fd, "wb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise PatchError(E_PATCH_APPLY, "file %s is not a regular file" % rel)
        os.set_blocking(f.fileno(), True)
        f.write(text.encode("utf-8"))


def apply(root, diff, target_path):
    """Contrôle puis applique le diff sur l'arbre root ; rend les chemins modifiés.

    Tout est calculé avant la moindre écriture : un bloc qui ne s'applique pas
    ne laisse aucun fichier à moitié modifié."""
    files = check(diff, target_path)
    staged = [(f["path"], apply_text(_read(root, f["path"]), f["hunks"])) for f in files]
    for rel, text in staged:
        _write(root, rel, text)
    return [rel for rel, _ in staged]
