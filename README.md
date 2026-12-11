# gitfacet-server

**One company Git repository, and everyone sees only the folders they are authorized to access.**
gitfacet-server is a gateway placed in front of your GitHub repository: everyone clones, pulls,
and pushes with standard `git`, receiving a filtered view of the repository (files, history,
and commit messages included), computed from permission files stored inside the repository
itself.

This repository contains everything needed to self-host: the server, the `gfct` CLI, and the
Docker image. MIT License.

## How it works

```text
git (alice) ──HTTPS──▶ gateway ──pinned @H + filter──▶ hardened josh-proxy ──▶ upstream repo (GitHub)
                         │
                         ├─ identity: who is it? (OpenID Connect)
                         ├─ rules   : .org/ and **/.permissions read at commit H
                         └─ view    : alice's own filter, history trimmed to her grants
```

1. **Permissions live in the repo.** `.org/users.yaml` (required directory of people; `admin: true` marks the super-admins),
   `.org/groups/<name>.yaml` (groups), and one `.permissions` per folder (`read`, `write`,
   `admin`).
2. **One view per person.** [josh-proxy](https://github.com/josh-project/josh) computes a valid
   Git commit chain containing only what the person can read. The gateway reads HEAD `H` and
   the rules at that exact commit: a commit closing a folder is never served with old rules.
3. **Controlled push.** A push is accepted or rejected atomically according to its author's
   write permissions; a refusal never leaks a hidden path.

Full behavior and variable reference: [`server/README.md`](server/README.md).

## Quick start with Docker

The image is public: `ghcr.io/gitfacet/gitfacet-server`. It includes the gateway and hardened
josh-proxy, runs unprivileged (user 2001), and listens on port 8080.

Local trial without an identity provider (the URL username is used as identity **with no
verification**: never on a shared network):

```bash
docker run --rm -p 127.0.0.1:8080:8080 \
  -e IDENTITY_PROVIDER=dev -e GITACL_DEV_ALLOW_REMOTE=1 \
  -e GITHUB_REPO=etdej/git-acl-demo \
  ghcr.io/gitfacet/gitfacet-server:latest

git clone http://claire:x@127.0.0.1:8080/etdej/git-acl-demo.git
```

Real deployment with Docker Compose:

```bash
cp git-acl.example.env git-acl.local.env    # fill in (git-ignored)
GITACL_IMAGE=ghcr.io/gitfacet/gitfacet-server:latest docker compose up
```

Settings to provide in `git-acl.local.env`:

| Variable | Role |
|---|---|
| `GITHUB_REPO` | Protected repository, in `owner/repo` form. |
| `GITHUB_TOKEN` | Service token with access to that repository (read, plus write for push). |
| `OIDC_ISSUER` | URL of your OpenID Connect identity provider (Google, Clerk, Keycloak...). |
| `OIDC_AUDIENCES` or `OIDC_CLI_CLIENT_ID` | Allowed audiences for ID tokens. |
| `ORG_DOMAIN` or `OIDC_ORG_ID` | Who is accepted: an email domain or an organization ID. |
| `PUBLIC_URL` | Public https URL of the gateway. |

`docker-compose.yml` applies recommended hardening: read-only root filesystem, all capabilities
dropped, no new privileges, non-executable in-memory `/tmp`.

On Railway: `railway.toml` builds the root `Dockerfile`; set the same variables in the service.

## Sign in with `gfct`

```bash
cargo install --path cli
gfct auth login --url https://git.example.test
git clone https://git.example.test/acme/company-brain.git
```

`gfct` opens corporate sign-in in the browser, stores the token locally (readable only by its
owner), and configures `git` to use it for that origin only.
Details: [`cli/README.md`](cli/README.md).

## Build from source

```bash
docker build -t gitfacet-server .               # full image
(cd server && cargo test --locked)              # server
(cd cli && cargo test --locked)                 # CLI
```

Rust and josh-proxy versions are pinned by digest in `versions.env`.

## Verify the image: signature and provenance

Every published image is built by this repository's CI from a commit on `main` or a `vX.Y.Z`
tag, and carries a signed provenance attestation (Sigstore). To verify an image with the GitHub
CLI:

```bash
gh attestation verify oci://ghcr.io/gitfacet/gitfacet-server:latest \
  --repo gitfacet/gitfacet-server
```

The built commit is recorded in the image:

```bash
docker pull ghcr.io/gitfacet/gitfacet-server:latest
docker inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' \
  ghcr.io/gitfacet/gitfacet-server:latest
```

The Software Bill of Materials (SBOM) and build provenance are attached to the image:

```bash
docker buildx imagetools inspect ghcr.io/gitfacet/gitfacet-server:latest --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/gitfacet/gitfacet-server:latest --format '{{ json .Provenance }}'
```

In production, pin the image by digest (`ghcr.io/gitfacet/gitfacet-server@sha256:...`) rather
than `latest`. If a mirror is published on Docker Hub, it shares the same digest.

## Repository contents

| Path | Contents |
|---|---|
| [`server/`](server/README.md) | Rust gateway: `crates/acl` (permissions), `crates/core`, `crates/gateway` (`git-acl-gateway` binary), and modules for identity, upstream access, and rule loading. |
| [`cli/`](cli/README.md) | `gfct` CLI: sign-in and Git credential helper. |
| `Dockerfile`, `entrypoint.sh`, `versions.env` | Image: gateway + hardened josh-proxy. |
| `docker-compose.yml`, `git-acl.example.env`, `railway.toml` | Deployment examples. |
| `tests/` | Mock identity provider used by CLI integration tests. |
| `deny.toml` | Dependency policy (licenses, security advisories). |
| `PUBLIC_MANIFEST.json` | Hash of the published tree (`oss_tree_sha256`), source development commit (`source_commit`), and pinned versions. |

## Security

To report a vulnerability: [`SECURITY.md`](SECURITY.md) (private report, never a public issue).

## License

[MIT](LICENSE).
