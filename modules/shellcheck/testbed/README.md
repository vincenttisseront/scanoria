<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Banc d'essai de shellcheck (piégé volontairement)

Scripts shell inertes, jamais lancés (`scripts/`) : variable non citée, `cd` sans contrôle d'échec, boucle sur `ls`, et script sans extension (`#!/usr/bin/env sh`) qui utilise `==`, non POSIX.
