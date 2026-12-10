#!/usr/bin/env bash
# Remplace le navigateur pour `gfct auth login` (variable BROWSER) : suit la connexion du faux
# fournisseur d'identité jusqu'à l'écoute locale de gfct.
#
# Usage (par gfct) : fake-browser.sh <adresse d'autorisation>
#   FAKE_BROWSER_USER : identité à connecter (alice, bob, etienne), passée en login_hint
#   FAKE_BROWSER_CA   : autorité du faux fournisseur (fichier PEM)
set -euo pipefail

url="${1:?usage : fake-browser.sh <adresse>}"
: "${FAKE_BROWSER_USER:?FAKE_BROWSER_USER manquant}"
: "${FAKE_BROWSER_CA:?FAKE_BROWSER_CA manquant}"

curl -sS -L --cacert "$FAKE_BROWSER_CA" --max-redirs 5 -o /dev/null \
  "${url}&login_hint=${FAKE_BROWSER_USER}"
