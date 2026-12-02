<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Banc d'essai de hadolint (piégé volontairement)

Dockerfile inerte, jamais construit (`app/Dockerfile`) : image `latest`, `apt-get install` sans version ni `-y`, `WORKDIR` relatif, `CMD` hors notation JSON.
