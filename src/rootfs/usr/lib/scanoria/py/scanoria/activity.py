# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Journal d'activité d'une analyse (1.1.8) : results/<tâche>/activity.jsonl.

Le runner y ajoute, au fil de l'eau, une ligne JSON par étape : prise de la
tâche, bases épinglées, attente de ressources, récupération de la source,
détection, préparation et lancement de chaque module (image, commande du
manifeste, limites), lignes de sortie des conteneurs, fin, durée, code de
sortie, erreur et sa raison, relances. La console le relit en direct (fenêtre
« Activité en direct ») puis le garde avec les journaux des modules.

Garanties :
  - aucun secret : chaque texte passe par fetch.redact() avec les valeurs
    secrètes connues de l'analyse (jeton de la forge et ses encodages, jetons
    du relais IA, des services, des forges de remédiation) ; la console
    repasse son masquage commun à la lecture ;
  - jamais l'argv de podman (variables d'environnement) : seulement la
    commande déclarée par le manifeste du module, qui ne porte rien de secret ;
  - taille bornée (MAX_BYTES) : au-delà, une seule ligne « journal tronqué »
    puis plus rien ; les lignes de sortie sont coupées à MAX_TEXT ;
  - une ligne = un seul write() en O_APPEND, terminée par « \\n » : la console
    ignore une dernière ligne incomplète ;
  - une erreur d'écriture ne fait jamais échouer l'analyse.
"""

import json
import os
import re
import threading

from . import common

FILE = "activity.jsonl"
MAX_BYTES = 4 * 1024 * 1024
# Réserve gardée pour les étapes importantes (fin d'un module, erreurs, fin de tâche)
# quand les sorties des outils ont rempli le journal.
RESERVE_BYTES = 256 * 1024
# Fin de ligne gardée en réserve quand une ligne sans fin est publiée par morceaux :
# un secret à cheval sur la coupure n'est jamais publié à moitié.
KEEP_TAIL = 4096
MAX_TEXT = 2000
MAX_STR = 500
MAX_LINES_PER_FLUSH = 400
LEVELS = ("debug", "info", "warn", "error")
EV_RE = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
# Séquences ANSI (couleurs, déplacements du curseur) des sorties des outils.
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")


def _redact(text, secrets):
    for v in secrets or ():
        if v:
            text = text.replace(v, "***")
    return text


def clean_line(text, secrets=()):
    """Ligne affichable : ANSI et caractères de contrôle retirés, masquée, bornée."""
    text = ANSI_RE.sub("", text)
    # Barres de progression (« \\r ») : seul le dernier état de la ligne compte.
    if "\r" in text:
        parts = [p for p in text.split("\r") if p.strip()]
        text = parts[-1] if parts else ""
    text = _redact(CTRL_RE.sub("", text), secrets)
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT] + " […]"
    return text


class Journal:
    """Journal d'une tâche ; sûr entre threads (modules en parallèle, V5)."""

    def __init__(self, rdir, secrets=()):
        self.path = os.path.join(rdir, FILE) if rdir else None
        self.secrets = sorted({s for s in (secrets or ()) if isinstance(s, str) and s}, key=len, reverse=True)
        self.lock = threading.Lock()
        self.seq = 0
        self.size = 0
        self.full = False
        self.outputs_cut = False
        self.fd = None
        if self.path:
            try:
                self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
                if not common.TEST_ROOT:
                    os.fchown(self.fd, 0, common.scanoria_ids()[1])
                self.size = os.fstat(self.fd).st_size
            except Exception as e:  # noqa: BLE001 — compte absent, lien, disque : l'analyse continue
                common.log("runner: activity journal unavailable: %r" % e)
                if self.fd is not None:
                    try:
                        os.close(self.fd)
                    except OSError:
                        pass
                self.fd = None

    def add_secrets(self, values):
        """Secrets connus en cours de route (jeton du relais, d'un service) : masqués ensuite."""
        with self.lock:
            self.secrets = sorted(set(self.secrets) | {v for v in values or () if isinstance(v, str) and v},
                                  key=len, reverse=True)

    def _value(self, v):
        if isinstance(v, bool) or v is None:
            return v
        if isinstance(v, int):
            return v
        if isinstance(v, float):
            return round(v, 3)
        if isinstance(v, (list, tuple)):
            return [self._value(x) for x in list(v)[:64]]
        s = clean_line(str(v), self.secrets)
        return s[:MAX_STR]

    def _write(self, rec):
        if self.fd is None or self.full:
            return
        important = rec.get("lvl") in ("warn", "error") or rec.get("ev") in ("module.end", "job.end", "source.done")
        line = (json.dumps(dict(rec, seq=self.seq + 1), ensure_ascii=False, sort_keys=True,
                           separators=(",", ":")) + "\n").encode("utf-8")
        if not important and self.size + len(line) > MAX_BYTES - RESERVE_BYTES:
            if not self.outputs_cut:
                self.outputs_cut = True
                self._write({"ts": rec["ts"], "lvl": "warn", "ev": "journal.outputs_cut",
                             "data": {"max_bytes": MAX_BYTES - RESERVE_BYTES}})
            return
        self.seq += 1
        rec["seq"] = self.seq
        if self.size + len(line) > MAX_BYTES:
            self.full = True
            line = (json.dumps({"seq": self.seq, "ts": rec["ts"], "lvl": "warn", "ev": "journal.truncated",
                                "data": {"max_bytes": MAX_BYTES}}, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            os.write(self.fd, line)
            self.size += len(line)
        except OSError as e:
            common.log("runner: activity not written: %r" % e)
            self.full = True

    def emit(self, ev, level="info", mod=None, **data):
        """Étape de l'analyse : code (ev), niveau, module éventuel, données simples."""
        if not EV_RE.match(ev) or level not in LEVELS:
            return
        rec = {"ts": common.iso_ms(), "lvl": level, "ev": ev}
        if mod:
            rec["mod"] = str(mod)[:64]
        clean = {k: v for k, v in data.items() if KEY_RE.match(k) and v is not None}
        try:
            with self.lock:
                if clean:
                    rec["data"] = {k: self._value(v) for k, v in clean.items()}
                self._write(rec)
        except Exception as e:  # noqa: BLE001 — le journal ne fait jamais échouer l'analyse
            common.log("runner: activity event dropped: %r" % e)

    def output(self, mod, lines, stream="out"):
        """Lignes de sortie d'un conteneur (module, ou « source » pour git)."""
        try:
            with self.lock:
                ts = common.iso_ms()
                for raw in list(lines)[:MAX_LINES_PER_FLUSH]:
                    text = clean_line(raw, self.secrets)
                    if not text.strip():
                        continue
                    rec = {"ts": ts, "lvl": "debug", "ev": stream, "text": text}
                    if mod:
                        rec["mod"] = str(mod)[:64]
                    self._write(rec)
                if len(lines) > MAX_LINES_PER_FLUSH:
                    self._write({"ts": ts, "lvl": "debug", "ev": "out.skipped",
                                 **({"mod": str(mod)[:64]} if mod else {}),
                                 "data": {"lines": len(lines) - MAX_LINES_PER_FLUSH}})
        except Exception as e:  # noqa: BLE001
            common.log("runner: activity output dropped: %r" % e)

    def close(self):
        with self.lock:
            if self.fd is not None:
                try:
                    os.close(self.fd)
                except OSError:
                    pass
                self.fd = None


class LineSplitter:
    """Découpe un flux d'octets en lignes complètes ; la ligne en cours reste en réserve
    (un secret à moitié écrit n'est jamais publié), puis est rendue à la fin."""

    def __init__(self, sink):
        self.sink = sink
        self.buf = b""

    def feed(self, data, final=False):
        self.buf += data
        if final:
            lines, self.buf = self.buf.split(b"\n"), b""
        else:
            nl = self.buf.rfind(b"\n")
            if nl < 0:
                if len(self.buf) > 64 * 1024:
                    # Ligne sans fin : publiée par morceaux bornés, la fin gardée en réserve.
                    lines, self.buf = [self.buf[:-KEEP_TAIL]], self.buf[-KEEP_TAIL:]
                else:
                    return
            else:
                lines, self.buf = self.buf[:nl].split(b"\n"), self.buf[nl + 1:]
        out = [ln.decode("utf-8", "replace") for ln in lines]
        if out:
            self.sink(out)


class Null:
    """Journal absent (tests, re-corrélation) : mêmes méthodes, rien d'écrit."""

    def emit(self, *a, **k):
        pass

    def output(self, *a, **k):
        pass

    def add_secrets(self, *a, **k):
        pass

    def close(self):
        pass
