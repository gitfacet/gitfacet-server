#!/usr/bin/env bash
# Test de bout en bout : passerelle git-acl + josh-proxy durci + etdej/git-acl-demo (public).
#
# Depuis server/ :
#   ./tests/e2e.sh
# Si JOSH_URL (défaut http://127.0.0.1:8000) ne répond pas, le script lance josh-proxy durci
# dans Docker (même image que tests/e2e/) et l'arrête à la fin. Pour utiliser un josh-proxy
# déjà lancé, il doit l'être avec les trois réglages uploadpack.* à false (voir README.md) :
# sinon la passerelle refuse de démarrer.
set -euo pipefail

JOSH_URL=${JOSH_URL:-http://127.0.0.1:8000}
JOSH_IMAGE=${JOSH_IMAGE:-joshproject/josh-proxy:r26.08.28@sha256:3c4fa03fffcd1578d613660889bf1ea8f59388a38b8301b1fba82f786d6b5a4b}
PORT=${PORT:-18080}
REPO=etdej/git-acl-demo
HERE=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
JOSH_CTR=
GW_PID=
cleanup() {
  if [ -n "$GW_PID" ]; then kill "$GW_PID" 2>/dev/null || true; wait "$GW_PID" 2>/dev/null || true; fi
  [ -n "$JOSH_CTR" ] && docker rm -f "$JOSH_CTR" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

josh_up() { curl -fsS -o /dev/null "$JOSH_URL/$REPO.git/info/refs?service=git-upload-pack"; }
if ! josh_up 2>/dev/null; then
  echo "josh-proxy absent sur $JOSH_URL : lancement de josh-proxy durci dans Docker"
  JOSH_PORT=${JOSH_URL##*:}
  JOSH_CTR=$(docker run -d --rm -p "127.0.0.1:$JOSH_PORT:8000" \
    -e JOSH_REMOTE=https://github.com -e JOSH_HTTP_PORT=8000 \
    -e GIT_CONFIG_COUNT=3 \
    -e GIT_CONFIG_KEY_0=uploadpack.allowAnySHA1InWant -e GIT_CONFIG_VALUE_0=false \
    -e GIT_CONFIG_KEY_1=uploadpack.allowReachableSHA1InWant -e GIT_CONFIG_VALUE_1=false \
    -e GIT_CONFIG_KEY_2=uploadpack.allowTipSHA1InWant -e GIT_CONFIG_VALUE_2=false \
    "$JOSH_IMAGE")
  for _ in $(seq 120); do josh_up 2>/dev/null && break; sleep 0.5; done
  josh_up || { echo "josh-proxy injoignable sur $JOSH_URL"; exit 1; }
fi

(cd "$HERE" && cargo build -q -p git-acl-gateway)
IDENTITY_PROVIDER=dev GITACL_LISTEN=127.0.0.1:$PORT GITACL_JOSH_URL=$JOSH_URL GITACL_REPO=$REPO \
  GITACL_STATE_DIR=$WORK/state RUST_LOG=${RUST_LOG:-warn} \
  "$HERE/target/debug/git-acl-gateway" &
GW_PID=$!
for _ in $(seq 100); do curl -fs -o /dev/null "http://127.0.0.1:$PORT/ready" && break; sleep 0.2; done

BASE=http://127.0.0.1:$PORT/$REPO.git
FAIL=0
ok()   { echo "  ok   $*"; }
ko()   { echo "  FAIL $*"; FAIL=1; }

[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/ready")" = 200 ] \
  && ok "passerelle prête (josh vérifié durci, règles valides)" || ko "passerelle pas prête"

# check <user> "<chemins visibles>" "<chemins cachés>"
check() {
  local user=$1 want=$2 hidden=$3 dir=$WORK/$1
  echo "== $user"
  if ! GIT_TERMINAL_PROMPT=0 git clone -q "http://$user:x@127.0.0.1:$PORT/$REPO.git" "$dir" 2>"$WORK/err"; then
    ko "clone : $(cat "$WORK/err")"; return
  fi
  local files history
  files=$(git -C "$dir" ls-files)
  history=$(git -C "$dir" log --all --format= --name-only)
  for p in $want; do grep -qx "$p" <<<"$files" && ok "voit $p" || ko "devrait voir $p"; done
  for p in $hidden; do
    grep -q "^$p" <<<"$files" && ko "voit $p (caché)" || ok "ne voit pas $p"
    grep -q "^$p" <<<"$history" && ko "$p présent dans l'historique" || true
  done
}

check etienne "direction/strategie-2027.md users/bob/notes.md rh/confidentiel/enquete-interne.md" ""
check alice   "dev/stack.md users/alice/notes.md direction/annonce-reorg.md rh/politique-rh.md" \
              "direction/strategie-2027.md direction/.permissions rh/grille-salaires.md rh/confidentiel/ users/bob/"
check bob     "dev/stack.md users/bob/notes.md rh/politique-rh.md" \
              "direction/ rh/grille-salaires.md rh/confidentiel/ users/alice/"
check carole  "rh/grille-salaires.md rh/confidentiel/enquete-interne.md" \
              "direction/ users/"
check claire  "rh/politique-rh.md rh/.permissions company-brain/SKILL.md" \
              "direction/ rh/grille-salaires.md rh/confidentiel/ users/"
check julien  "direction/annonce-reorg.md dev/stack.md" \
              "direction/strategie-2027.md direction/.permissions rh/grille-salaires.md rh/confidentiel/ users/"

echo "== références annoncées"
for v in 0 2; do
  refs=$(GIT_TERMINAL_PROMPT=0 git -c protocol.version=$v ls-remote --symref "http://alice:x@127.0.0.1:$PORT/$REPO.git" | awk '$1 == "ref:" { print $2 "->" $3; next } { print $2 }' | tr '\n' ' ')
  [ "$refs" = "refs/heads/main->HEAD HEAD refs/heads/main " ] && ok "protocole v$v : HEAD → main et main seulement" || ko "protocole v$v : $refs"
done
[ "$(git -C "$WORK/alice" rev-parse --abbrev-ref HEAD)" = main ] && ok "branche extraite : main" || ko "branche extraite"

echo "== refus"
code() { curl -s -o /dev/null -w "%{http_code}" "$@"; }
[ "$(code "$BASE/info/refs?service=git-upload-pack")" = 401 ] && ok "sans auth → 401" || ko "sans auth"
[ "$(code -u mallory:x "$BASE/info/refs?service=git-upload-pack")" = 403 ] && ok "inconnu → 403" || ko "inconnu"
[ "$(code -u claire:x "$BASE/info/refs?service=git-receive-pack")" = 403 ] && ok "push → 403" || ko "push"
[ "$(code -u claire:x "http://127.0.0.1:$PORT/$REPO.git:/.git/info/refs?service=git-upload-pack")" = 404 ] \
  && ok "filtre forgé → 404" || ko "filtre forgé"
(cd "$WORK/claire" && echo x >> rh/politique-rh.md && git commit -qam test && \
  ! GIT_TERMINAL_PROMPT=0 git push -q origin HEAD 2>/dev/null) && ok "git push refusé" || ko "git push accepté"

echo "== fetch incrémental"
GIT_TERMINAL_PROMPT=0 git -C "$WORK/bob" fetch -q && ok "fetch" || ko "fetch"
GIT_TERMINAL_PROMPT=0 git -C "$WORK/bob" -c protocol.version=0 fetch -q && ok "fetch (protocole v0)" || ko "fetch v0"

exit $FAIL
