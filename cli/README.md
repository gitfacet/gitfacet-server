# `gfct` — CLI GitFacet

Connexion OIDC à une passerelle GitFacet et configuration de `git` pour son adresse, à la
manière de `gh auth login`.

```bash
cargo install --path cli        # installe le binaire `gfct`
gfct auth login --url https://git.acme.test
git clone https://git.acme.test/acme/brain.git
```

## `gfct auth login --url <passerelle>`

1. **Découverte (RFC 9728)** : `GET <passerelle>/.well-known/oauth-protected-resource` donne
   l'émetteur OIDC (`authorization_servers`) et le client OAuth de la CLI
   (`gitfacet_cli_client_id`, variable `OIDC_CLI_CLIENT_ID` de la passerelle). Si la
   passerelle ne les annonce pas : `--issuer` et `--client-id`.
2. **Connexion** : code d'autorisation + PKCE (S256), `state` et `nonce`, dans le navigateur
   (`$BROWSER` s'il est défini ; `--no-browser` pour seulement afficher l'adresse). Retour
   sur `http://127.0.0.1:<port>/callback` (`--callback-port`, aléatoire par défaut).
   Scopes `openid email profile offline_access` ; avec Google, `openid email` +
   `access_type=offline`.
3. **Enregistrement** : jeton d'identité et jeton de renouvellement dans
   `~/.config/gitfacet/hosts.json` (droits 0600 ; `$GF_CONFIG_DIR` ou `$XDG_CONFIG_HOME`
   pour changer), rattachés à la seule origine `https://hôte[:port]`.
4. **git** (sauf `--skip-git-config`) : dans `~/.gitconfig`, pour cette seule adresse,
   ```
   [credential "https://git.acme.test"]
       helper =
       helper = !'/chemin/vers/gfct' auth git-credential
   ```
   La première ligne vide les assistants hérités (trousseau…), comme `gh`. Le jeton n'est
   jamais écrit dans la configuration de git.

`--url` accepte aussi un hôte seul (`git.acme.test`, https implicite) ou l'adresse d'un dépôt
(le chemin est ignoré). `http` n'est accepté que sur la boucle locale (`localhost`,
`127.0.0.1`).

## Assistant d'identifiants (`gfct auth git-credential`, appelé par git)

- `get` : rend le jeton seulement si protocole, hôte et port sont exactement ceux d'une
  passerelle enregistrée ; le renouvelle s'il expire dans moins de 2 min. Sans jeton de
  renouvellement valide : rien, et un message invite à relancer `gfct auth login`.
- `erase` (après un `401`) : efface le jeton d'identité refusé. git ne l'appelle pas sur
  un `503` : le jeton est gardé.

## Client OAuth à déclarer chez le fournisseur

Client **public** (pas de secret), PKCE, URI de retour en boucle locale
`http://127.0.0.1/callback` (port quelconque), renouvellement autorisé. Son identifiant
doit figurer dans `OIDC_AUDIENCES` de la passerelle, puisque le jeton d'identité porte
`aud = client_id`. Google : client « application de bureau », dont le secret (non
confidentiel) se publie par `OIDC_CLI_CLIENT_SECRET` ou se passe par `--client-secret`.
