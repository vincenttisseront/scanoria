# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Source « image » d'une analyse (H10, 0.10, chantier B).

La console (service sans privilège) récupère l'image découverte dans un
registre, PAR EMPREINTE, et la dépose en archive OCI (oci-layout, index.json,
blobs/sha256/…) dans images/<stage_id>/image.tar, fichier privé de l'utilisateur
scanoria. Le runner ne tire rien et n'exécute jamais l'image : il ouvre ce
fichier par descripteurs (aucun lien suivi), vérifie que c'est une archive tar
régulière dont index.json désigne bien l'empreinte de la tâche, puis la copie
en lecture seule dans le répertoire de travail (/src/image.tar). Les scanners
la lisent hors ligne (scan.image_command : « oci-archive:/src/image.tar »).
"""

import os
import re
import stat
import tarfile

from . import common
from .fetch import SourceError, _open_dir

IMAGES = "images"
FILE = "image.tar"
# Une image plus grosse n'est pas analysée (la console borne à 4 Gio par défaut).
MAX_IMAGE = 8 << 30
MAX_INDEX = 1 << 20
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
CHUNK = 1 << 20
SOURCE_DIGEST_ANNOTATION = "io.scanoria.image.digest"


def _open_image(stage_id):
    if not common.UUID4_RE.match(stage_id or ""):
        raise SourceError("E_IMAGE_SOURCE_MISSING", "input", "invalid image stage id")
    top = d = None
    try:
        try:
            top = _open_dir(os.path.join(common.VARLIB, IMAGES))
            d = _open_dir(stage_id, dir_fd=top)
            fd = os.open(FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC, dir_fd=d)
        except OSError:
            raise SourceError("E_IMAGE_SOURCE_MISSING", "input", "staged image not found")
    finally:
        for x in (d, top):
            if x is not None:
                os.close(x)
    f = os.fdopen(fd, "rb")
    st = os.fstat(f.fileno())
    ok = stat.S_ISREG(st.st_mode) and 0 < st.st_size <= MAX_IMAGE and st.st_nlink == 1
    if ok and not common.TEST_ROOT:
        ok = st.st_uid == common.scanoria_ids()[0] and not stat.S_IMODE(st.st_mode) & 0o022
    if not ok:
        f.close()
        raise SourceError("E_IMAGE_SOURCE_INVALID", "input",
                          "staged image is not a regular private file of scanoria or is too large")
    os.set_blocking(f.fileno(), True)
    return f


def check_layout(f, digest):
    """Archive OCI : index.json lisible et désignant `digest` ; aucun chemin absolu ni « .. »."""
    try:
        with tarfile.open(fileobj=f, mode="r:") as t:
            index = None
            seen = 0
            for info in t:
                seen += 1
                if seen > 100000:
                    raise SourceError("E_IMAGE_SOURCE_INVALID", "input", "too many entries in the image archive")
                name = info.name
                if name.startswith("/") or ".." in name.split("/"):
                    raise SourceError("E_IMAGE_SOURCE_INVALID", "input", "unsafe path in the image archive")
                if not (info.isfile() or info.isdir()):
                    raise SourceError("E_IMAGE_SOURCE_INVALID", "input", "unexpected entry type in the image archive")
                if name.lstrip("./") == "index.json" and info.isfile():
                    if info.size > MAX_INDEX:
                        raise SourceError("E_IMAGE_SOURCE_INVALID", "input", "image index too large")
                    index = t.extractfile(info).read(MAX_INDEX + 1)
    except tarfile.TarError:
        raise SourceError("E_IMAGE_SOURCE_INVALID", "input", "staged image is not a tar archive")
    if index is None:
        raise SourceError("E_IMAGE_SOURCE_INVALID", "input", "staged image has no OCI index")
    try:
        doc = common.loads_strict(index)
    except (common.JsonError, ValueError):
        raise SourceError("E_IMAGE_SOURCE_INVALID", "input", "invalid OCI index")
    manifests = doc.get("manifests") if isinstance(doc, dict) else None
    digests = []
    for m in manifests or []:
        if isinstance(m, dict):
            digests.append(m.get("digest"))
            # Index multi-architecture : la console garde la plateforme de l'appliance
            # et note l'empreinte demandée (celle de l'index) en annotation.
            ann = m.get("annotations")
            if isinstance(ann, dict):
                digests.append(ann.get(SOURCE_DIGEST_ANNOTATION))
    if len(manifests or []) != 1 or digest not in digests:
        raise SourceError("E_IMAGE_DIGEST", "input", "the staged image does not match the digest of the task")
    return len(digests)


def stage(src, ws):
    """Copie l'image de la tâche dans ws/src/image.tar ; retourne (fichiers, octets, écartés)."""
    digest = src.get("digest")
    if not isinstance(digest, str) or not DIGEST_RE.match(digest):
        raise SourceError("E_IMAGE_DIGEST", "input", "invalid image digest")
    f = _open_image(src.get("stage_id"))
    with f:
        # Copie d'abord, contrôle ensuite sur la copie : le dépôt de la console
        # ne peut plus changer entre la vérification et l'analyse.
        dest = os.path.join(ws, "src")
        os.makedirs(dest, mode=0o700, exist_ok=True)
        out_fd = os.open(os.path.join(dest, FILE), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        size = 0
        with os.fdopen(out_fd, "wb") as out:
            for block in iter(lambda: f.read(CHUNK), b""):
                size += len(block)
                if size > MAX_IMAGE:
                    raise SourceError("E_IMAGE_SOURCE_INVALID", "input", "staged image grew while being copied")
                out.write(block)
    try:
        with open(os.path.join(dest, FILE), "rb") as copy:
            check_layout(copy, digest)
    except BaseException:
        os.unlink(os.path.join(dest, FILE))
        raise
    from . import testbed
    testbed._give_to_container(dest)
    return 1, size, []

