FROM python:3.13-slim AS build
RUN echo "jamais construit : banc d'essai"

FROM build AS test

FROM scratch AS empty

FROM docker.io/library/alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000 AS pinned

FROM nginx:latest
COPY --from=build /app /usr/share/nginx/html
