-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Vincent Tisseront
--
-- 1.3.8 : paquets obsolètes. Dernière version stable du paquet de chaque
-- dépendance directe, lue par le helper dans la même demande package-dates
-- que les signaux des registres (W9, paramètre « latest ») et relue tous les
-- 7 jours. Gardée par purl (une ligne par version utilisée, comme
-- package_signals) ; latest_version NULL : le registre n'a rien rendu, ou la
-- dernière version publiée est une préversion. answered faux : demande
-- inachevée (hors ligne, délai, 429), purl redemandé un jour plus tard et
-- jamais compté comme « regardé ». Sert aux résultats « scanoria-outdated »
-- de chaque analyse (jamais bloquants).
CREATE TABLE package_latest (
    purl            text        PRIMARY KEY CHECK (purl ~ '^pkg:' AND length(purl) <= 1024),
    latest_version  text        CHECK (latest_version IS NULL OR length(latest_version) BETWEEN 1 AND 128),
    latest_at       timestamptz,
    answered        boolean     NOT NULL DEFAULT true,
    checked_at      timestamptz NOT NULL
);
