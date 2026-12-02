#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
# Banc d'essai de ShellCheck : script inerte, jamais lancé, piégé volontairement.
TARGET=$1
cd /srv/app
rm -rf $TARGET/cache
for f in $(ls *.tar); do
  echo "archive : $f"
done
