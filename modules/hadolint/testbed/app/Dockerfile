# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
# Banc d'essai de hadolint : Dockerfile inerte, jamais construit, piégé volontairement.
FROM debian:latest
RUN apt-get update && apt-get install curl
WORKDIR app
CMD node server.js
