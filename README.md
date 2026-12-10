# gitfacet-server

**Un seul dépôt Git d'entreprise, et chacun ne voit que les dossiers auxquels il a droit.**
gitfacet-server est une passerelle placée devant votre dépôt GitHub : chaque personne clone,
tire et pousse avec le vrai `git`, mais reçoit une version filtrée du dépôt (fichiers,
historique et messages de commit compris), calculée à partir de fichiers de droits rangés dans
le dépôt lui-même.

Ce dépôt contient tout ce qu'il faut pour l'héberger soi-même : le serveur, la CLI `gfct` et
l'image Docker. Licence MIT.

## Comment ça marche

```text
git (alice) ──HTTPS──▶ passerelle ──adresse épinglée @H + filtre──▶ josh-proxy durci ──▶ dépôt amont (GitHub)
                         │
                         ├─ identité : qui est-ce ? (OpenID Connect)
                         ├─ droits   : .org/ et **/.permissions lus au commit H
                         └─ vue      : filtre propre à alice, historique coupé à ses octrois
```

1. **Les droits vivent dans le dépôt.** `.org/admins.yaml` (super-admins),
   `.org/groups/<nom>.yaml` (groupes) et un `.permissions` par dossier (`read`, `write`,
   `admin`).
2. **Une vue par personne.** [josh-proxy](https://github.com/josh-project/josh) calcule une
   chaîne de commits Git valides qui ne contient que ce que la personne peut lire. La passerelle
   lit la tête `H` et les règles à ce même commit : un commit qui ferme un dossier n'est jamais
   servi avec les anciennes règles.
3. **Push contrôlé.** Un push est accepté ou refusé en entier, selon les droits d'écriture de
   son auteur ; un refus ne révèle jamais un chemin caché.

Détail du comportement et de toutes les variables : [`server/README.md`](server/README.md).

## Démarrage rapide avec Docker

L'image est publique : `ghcr.io/gitfacet/gitfacet-server`. Elle contient la passerelle et
josh-proxy durci, tourne sans privilège (utilisateur 2001) et écoute sur le port 8080.

Essai local, sans fournisseur d'identité (le nom d'utilisateur de l'adresse sert d'identité,
**sans aucune vérification** : jamais sur un réseau partagé) :

```bash
docker run --rm -p 127.0.0.1:8080:8080 \
  -e IDENTITY_PROVIDER=dev -e GITACL_DEV_ALLOW_REMOTE=1 \
  -e GITHUB_REPO=etdej/git-acl-demo \
  ghcr.io/gitfacet/gitfacet-server:latest

git clone http://claire:x@127.0.0.1:8080/etdej/git-acl-demo.git
```

Déploiement réel, avec Docker Compose :

```bash
cp git-acl.example.env git-acl.local.env    # puis remplir (fichier ignoré par Git)
GITACL_IMAGE=ghcr.io/gitfacet/gitfacet-server:latest docker compose up
```

Réglages à fournir dans `git-acl.local.env` :

| Variable | Rôle |
|---|---|
| `GITHUB_REPO` | Dépôt protégé, sous la forme `propriétaire/dépôt`. |
| `GITHUB_TOKEN` | Jeton de service ayant accès à ce dépôt (lecture, et écriture pour le push). |
| `OIDC_ISSUER` | Adresse de votre fournisseur d'identité OpenID Connect (Google, Clerk, Keycloak…). |
| `OIDC_AUDIENCES` ou `OIDC_CLI_CLIENT_ID` | Destinataires admis pour les jetons d'identité. |
| `ORG_DOMAIN` ou `OIDC_ORG_ID` | Qui est accepté : un domaine d'adresses email, ou une organisation. |
| `PUBLIC_URL` | Adresse publique de la passerelle, en https. |

`docker-compose.yml` applique le durcissement recommandé : système de fichiers en lecture
seule, aucune capacité, aucun gain de privilège, `/tmp` en mémoire et non exécutable.

Sur Railway : `railway.toml` construit le `Dockerfile` de la racine ; les mêmes variables se
règlent dans le service.

## Se connecter avec `gfct`

```bash
cargo install --path cli
gfct auth login --url https://git.exemple.test
git clone https://git.exemple.test/acme/company-brain.git
```

`gfct` ouvre la connexion d'entreprise dans le navigateur, garde le jeton sur le poste
(lisible par son seul propriétaire) et configure `git` pour l'utiliser sur cette seule adresse.
Détails : [`cli/README.md`](cli/README.md).

## Construire depuis les sources

```bash
docker build -t gitfacet-server .               # image complète
(cd server && cargo test --locked)              # serveur
(cd cli && cargo test --locked)                 # CLI
```

Les versions de Rust et de josh-proxy sont épinglées par empreinte dans `versions.env`.

## Vérifier l'image : signature et provenance

Chaque image publiée est construite par l'intégration continue de ce dépôt, depuis un commit de
`main` ou une étiquette `vX.Y.Z`, et porte une attestation de provenance signée (Sigstore). Pour
vérifier qu'une image vient bien de ce dépôt, avec la CLI GitHub :

```bash
gh attestation verify oci://ghcr.io/gitfacet/gitfacet-server:latest \
  --repo gitfacet/gitfacet-server
```

Le commit construit est écrit dans l'image :

```bash
docker pull ghcr.io/gitfacet/gitfacet-server:latest
docker inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' \
  ghcr.io/gitfacet/gitfacet-server:latest
```

L'inventaire des composants (SBOM) et la provenance de construction sont joints à l'image :

```bash
docker buildx imagetools inspect ghcr.io/gitfacet/gitfacet-server:latest --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/gitfacet/gitfacet-server:latest --format '{{ json .Provenance }}'
```

En production, épingler l'image par son empreinte (`ghcr.io/gitfacet/gitfacet-server@sha256:…`)
plutôt que par `latest`. Si une copie est publiée sur Docker Hub, elle porte la même empreinte.

## Contenu du dépôt

| Chemin | Contenu |
|---|---|
| [`server/`](server/README.md) | Passerelle Rust : `crates/acl` (droits), `crates/core`, `crates/gateway` (binaire `git-acl-gateway`) et les modules d'identité, d'accès à l'amont et de lecture des règles. |
| [`cli/`](cli/README.md) | CLI `gfct` : connexion et assistant d'identifiants de `git`. |
| `Dockerfile`, `entrypoint.sh`, `versions.env` | Image : passerelle + josh-proxy durci. |
| `docker-compose.yml`, `git-acl.example.env`, `railway.toml` | Exemples de déploiement. |
| `tests/` | Faux fournisseur d'identité utilisé par les tests de la CLI. |
| `deny.toml` | Politique des dépendances (licences, avis de sécurité). |
| `PUBLIC_MANIFEST.json` | Empreinte de l'arbre publié (`oss_tree_sha256`), commit de l'arbre de développement dont il est tiré (`source_commit`) et versions épinglées. |

## Sécurité

Pour signaler une faille : [`SECURITY.md`](SECURITY.md) (signalement privé, jamais de ticket
public).

## Licence

[MIT](LICENSE).
