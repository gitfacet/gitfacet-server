# Image de gitfacet-server : passerelle Rust (server/) + josh-proxy durci, dans une seule image.
# Construite depuis la racine de ce dépôt :
#   docker build -t gitfacet-server .
# Image publiée : ghcr.io/gitfacet/gitfacet-server (signature et provenance : voir README.md).
# Deux modes, choisis par entrypoint.sh :
#   - tout-en-un (défaut) : josh-proxy et la passerelle dans le même conteneur ;
#   - composé : GITACL_JOSH_URL pointe vers un josh-proxy externe, seule la passerelle tourne.
# Versions épinglées : versions.env (mêmes valeurs que les ARG ci-dessous).

ARG RUST_TAG=1.91.1-alpine3.22
ARG RUST_DIGEST=sha256:8efbfb788786eeb127adc581394349c5fb567712156e0f8c2e499acadbc23756
ARG JOSH_TAG=r26.08.28
ARG JOSH_DIGEST=sha256:3c4fa03fffcd1578d613660889bf1ea8f59388a38b8301b1fba82f786d6b5a4b

# --- Construction : binaire musl statique-compatible avec l'Alpine de l'image josh. ---
FROM rust:${RUST_TAG}@${RUST_DIGEST} AS build
# Étape de construction seulement (jamais dans l'image finale) : en-têtes musl pour ring.
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY server/ ./
RUN cargo build --release --locked -p git-acl-gateway

# --- Exécution : image josh-proxy officielle (Alpine 3.22, git 2.50 dans /opt/git-install/bin,
# déjà dans PATH ; utilisateur non-root git, UID/GID 2001). On n'utilise pas son superviseur
# s6 (/init, lancé en root) : entrypoint.sh démarre josh-proxy directement en tant que git. ---
FROM joshproject/josh-proxy:${JOSH_TAG}@${JOSH_DIGEST}

COPY --from=build --chmod=0755 /src/target/release/git-acl-gateway /usr/local/bin/git-acl-gateway
COPY --chmod=0755 entrypoint.sh /usr/local/bin/entrypoint.sh
# Paquets Alpine de l'image josh mis à niveau (failles corrigées depuis sa publication, porte
# security-image) ; puis aucun binaire ne doit pouvoir changer d'identité (SEC-23) ; dossiers de
# travail privés.
RUN apk upgrade --no-cache \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
 && install -d -o 2001 -g 2001 -m 0700 /tmp/git-acl /tmp/josh-data

LABEL org.opencontainers.image.title="gitfacet-server" \
      org.opencontainers.image.description="Passerelle GitFacet + josh-proxy durci"

# Utilisateur non-root git de l'image josh, en numérique (contrôlable sans /etc/passwd).
USER 2001:2001
WORKDIR /home/git
# RUST_LOG vaut pour la passerelle et pour josh-proxy (qui, sans elle, journalise tout en TRACE).
ENV HOME=/home/git \
    GITACL_STATE_DIR=/tmp/git-acl \
    RUST_LOG=info \
    NO_COLOR=1
EXPOSE 8080
# Vivant seulement (/healthz) : un josh en panne ne doit pas faire redémarrer en boucle.
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${PORT:-8080}/healthz" || exit 1
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
