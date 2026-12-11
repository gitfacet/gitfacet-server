# git-acl — server (Rust)

The strict repository member directory and optional OIDC organization filters are defined by [ADR-013](../docs/adr/ADR-013-strict-member-directory.md).

Git Smart HTTP gateway in front of [`josh-proxy`](https://josh-project.dev). For every fetch or push request, it identifies the user, reads the tip commit H of the served branch, compiles their permissions **at commit H** (`.permissions` + `.org/`) into a Josh filter, and forwards the request to `josh-proxy` pinned at that same H. Design and limits: [`docs/plan-passerelle-fetch.md`](../docs/plan-passerelle-fetch.md).

```text
git client ──► git-acl-gateway ──(URL @H + filter)──► hardened josh-proxy (127.0.0.1) ──► GitHub
```

| Crate | Role |
|---|---|
| `crates/acl` | Strict parsing, role resolution, `Acl::compile(user)` → Josh filter, push rules (`push_policy`), time-scoped permissions (`periods`). Pure, no I/O. |
| `crates/core` | `gitacl-core`: module types and interfaces, rule cache (`AclStore`), josh pack maintenance (`maintenance`), safe `git` execution (`gitcmd`), secret redaction. No HTTP or JWT dependencies. |
| `crates/gateway` | `gitacl_gateway` library (HTTP pipeline, proxy, ref advertisement rewriting, controlled push, `StaticJosh`) and `git-acl-gateway` binary, the only place that selects modules. |
| `modules/*` | Pluggable modules: `tenant-single`, `identity-dev`, `identity-oidc`, `upstream-github`, `upstream-local-git`, `policy-josh`. See [`docs/architecture-modules.md`](../docs/architecture-modules.md). |

Cargo features of `git-acl-gateway` (all enabled by default): an image without `identity-dev` is built with `--no-default-features --features tenant-single,policy-josh,identity-oidc,upstream-github`. Selecting a missing module via environment variable aborts startup ("module not included in this image").

## Running locally

josh-proxy **must be hardened**: without these three Git settings set to `false`, it serves any hidden object to anyone who knows its SHA. The gateway verifies this at startup and refuses to start (exit code 2) in front of an unhardened josh.

```bash
GIT_CONFIG_COUNT=3 \
GIT_CONFIG_KEY_0=uploadpack.allowAnySHA1InWant      GIT_CONFIG_VALUE_0=false \
GIT_CONFIG_KEY_1=uploadpack.allowReachableSHA1InWant GIT_CONFIG_VALUE_1=false \
GIT_CONFIG_KEY_2=uploadpack.allowTipSHA1InWant       GIT_CONFIG_VALUE_2=false \
  josh-proxy --remote=https://github.com --local=/tmp/josh-cache --port 8000
```

Or with the official image (same version as the `tests/e2e/` test suite):

```bash
docker run --rm -p 127.0.0.1:8000:8000 \
  -e JOSH_REMOTE=https://github.com -e JOSH_HTTP_PORT=8000 \
  -e GIT_CONFIG_COUNT=3 \
  -e GIT_CONFIG_KEY_0=uploadpack.allowAnySHA1InWant      -e GIT_CONFIG_VALUE_0=false \
  -e GIT_CONFIG_KEY_1=uploadpack.allowReachableSHA1InWant -e GIT_CONFIG_VALUE_1=false \
  -e GIT_CONFIG_KEY_2=uploadpack.allowTipSHA1InWant       -e GIT_CONFIG_VALUE_2=false \
  joshproject/josh-proxy:r26.08.28
```

```bash
IDENTITY_PROVIDER=dev GITACL_REPO=etdej/git-acl-demo cargo run -p git-acl-gateway
```

```bash
git clone http://claire:x@127.0.0.1:8080/etdej/git-acl-demo.git
```

With Clerk (OIDC): see "Identity" below; the token is obtained on the `/git-token` page of your provider's web UI and pasted as the password.

## Configuration

| Variable | Default | Role |
|---|---|---|
| `GITACL_REPO` | `GITHUB_REPO` | Repository on Josh's upstream, e.g. `etdej/git-acl-demo`. Only this path is served. `GITHUB_REPO` is accepted as a fallback, including as a URL (`https://github.com/o/r.git`, `git@github.com:o/r.git`). One of the two is required. |
| `GITACL_JOSH_URL` | `http://127.0.0.1:8000` | Hardened josh-proxy. **Must only be reachable by the gateway.** |
| `GITACL_LISTEN` | `0.0.0.0:$PORT`, else `0.0.0.0:8080` | Listen address (`PORT` is provided by Railway). |
| `GITACL_BRANCH` | `main` | Only served branch; it carries the permission rules. |
| `GITACL_STATE_DIR` | `$TMPDIR/git-acl` | Private state directory (rules, push working repos). Created or tightened to 0700; rejected if it is a symlink or owned by another account. |
| `UPSTREAM_BACKEND` | `github` | Upstream access: `github` (service token) or `local-git` (local Git server for test suites, no GitHub defaults). |
| `GITACL_UPSTREAM_TOKEN` / `GITACL_UPSTREAM_USER` | `GITHUB_TOKEN` / `x-access-token` | Credentials sent to Josh for a private upstream (read and write). Never on the command line of `git` processes: passed via environment. In `local-git`: no fallback to `GITHUB_TOKEN` and no default user; a token without a user is rejected at startup. |
| `GITACL_MAX_FILE_BYTES` | `104857600` (100 MiB) | Maximum size of a pushed file (`file-too-large`). |
| `GITACL_MAX_PUSH_BYTES` | `268435456` (256 MiB) | Maximum size of a push request, counted while reading (`413` as soon as exceeded). Without write access, the body is rejected past 4 MiB. |
| `GITACL_MAX_CONCURRENT_PUSHES` | `2` | Pushes processed concurrently; beyond this, `503` with `Retry-After: 5`. |
| `GITACL_MAX_CONNECTIONS` | `256` | Maximum concurrent in-flight requests. |
| `GITACL_PUSHES_PER_MINUTE` | `6` | Pushes per identity per minute; beyond this, push rejected (code `rate-limit`). Inactive in `dev`. |
| `GITACL_GIT_TIMEOUT_SECS` | `120` | Maximum duration of a `git` command spawned by the gateway (terminated past this). |
| `GITACL_UPSTREAM_TIMEOUT_SECS` | `60` | Maximum inactivity of a josh call (read aborted past this). |
| `GITACL_DEV_ALLOW_REMOTE` | — | `1`: allows `IDENTITY_PROVIDER=dev` on a non-loopback address (containerized test suites only). |
| `GITACL_JOSH_DIR` | set by `entrypoint.sh` | Josh's local directory (`--local`) in all-in-one mode: the gateway counts and repacks its packfiles there (see "Josh maintenance"); `/ready` returns `503` at or above the hard threshold. Legacy name `GITACL_JOSH_LOCAL_DIR` is still read. Absent (josh in another container): no maintenance, warning logged at startup. |
| `GITACL_REPACK_SOFT_PACKS` | `20` | Number of packfiles in josh's internal repo that triggers a repack. |
| `GITACL_REPACK_HARD_PACKS` | `28` | Hard threshold: every new operation waits for the repack to finish (at most 30 s, then `503` with `Retry-After: 5`). |
| `GITACL_REPACK_TIMEOUT_SECS` | `120` | Maximum duration of a repack (terminated past this, `ALERT maintenance` log line, next retry at least 30 s later). |
| `IDENTITY_PROVIDER` | `oidc` | `oidc` or `dev`. No fallback from one to the other. |
| `OIDC_ISSUER` | — (required in `oidc`) | Issuer over https. Clerk: Frontend API URL (`https://<instance>.clerk.accounts.dev` or `https://clerk.<domain>`). Google: `https://accounts.google.com`. |
| `OIDC_AUDIENCES` | — | Allowed values for `aud`, comma-separated (e.g. the gateway's public URL). `OIDC_AUDIENCES` or `OIDC_CLI_CLIENT_ID` is required in `oidc`. |
| `ORG_DOMAIN` | — | Optional verified email domain and Google Workspace `hd` defense-in-depth filter. `.org/users.yaml` remains the strict repository membership allowlist. |
| `OIDC_ORG_ID` | — | Optional Clerk organization defense-in-depth filter. |
| `OIDC_CLI_CLIENT_ID` | — | Public OAuth client for the `gfct` CLI (PKCE, callback on `http://127.0.0.1:<port>/callback`), advertised by `/.well-known/oauth-protected-resource`. Automatically added to accepted `aud` values: tokens obtained by the CLI carry this client as audience. |
| `OIDC_CLI_CLIENT_SECRET` | — | Only for a "desktop application" client whose secret is non-confidential (Google). **Published verbatim** on discovery. |
| `OIDC_USER_CLAIM` | `email` | Token claim providing the name used in permission files: `email` (local part before `@` of the verified address) or another claim name, e.g. `preferred_username` (lowercased). The result must match the identifier format, otherwise `401`. Email checks are only mandatory with `email` or when `ORG_DOMAIN` is set. |
| `OIDC_MAX_LIFETIME_SECS` | `3600` (1 h) | Maximum token lifetime (`exp - iat`) accepted for an ID token, in seconds (`> 0`). |
| `PUBLIC_URL` | — (required in `oidc`) | Public gateway URL advertised by CLI discovery (`resource` field). Never derived from the `Host` header. |

`GITACL_ACL_TTL_SECS` no longer exists: rules do not age out; they are read at the served commit. If still set, the gateway ignores it and logs a warning.

### Telemetry (optional)

Export of performance telemetry with OpenTelemetry (OTLP over HTTP) is disabled unless
`OTEL_EXPORTER_OTLP_ENDPOINT` is set; `OTEL_EXPORTER_OTLP_HEADERS` carries a hosted service's
API key (secret), `OTEL_TRACES_SAMPLER_ARG` the fraction of requests traced and
`OTEL_EXPORTER_OTLP_COMPRESSION` `gzip` or `none`. An invalid value disables telemetry with one
startup log line and never stops the gateway. Exported data is
limited to durations, byte counts, fixed-value labels, status classes, and the workspace id and
`owner/name` of the resolved repository: never file content, paths, refs, commit messages,
request URLs, credentials or user names. The full list, the overhead and a comparison of hosted
services are in [`docs/observability.md`](../docs/observability.md).

## Behavior

- **`oidc` identity:** the password in `Authorization: Basic` is an OpenID Connect ID token (RS256 JWT). The gateway reads `{OIDC_ISSUER}/.well-known/openid-configuration` (the advertised issuer must match, otherwise startup aborts), caches keys from `jwks_uri`, and reloads them when an unknown `kid` arrives (at most once every 30 s). An identity has two fields: the name used in permission files (`OIDC_USER_CLAIM`) and a stable identifier, the `sub` claim (non-empty, at most 255 bytes, no control characters). Checks: RS256 only, signature, single expected `aud`, `iss`, `exp` (± 60 s), `iat` not in the future, `nbf` (not yet valid), lifetime ≤ `OIDC_MAX_LIFETIME_SECS` (`3600` s / 1 h by default), `email` present and `email_verified`, `hd` = `ORG_DOMAIN` when `ORG_DOMAIN` is configured, email ending in `@ORG_DOMAIN` when configured, identifier `^[a-z0-9][a-z0-9._-]*$` without `agent-` prefix, `org_id` if `OIDC_ORG_ID` is set. Rejected token: `401`; unreachable issuer: `503` without `WWW-Authenticate`, so `git` does not erase the saved token.
- **Directory `.org/users.yaml` (required, [ADR-011](../docs/adr/ADR-011-annuaire-identites-oidc.md), [ADR-012](../docs/adr/ADR-012-annuaire-obligatoire-super-admins.md)):** binds each name in the rules to its OIDC identity (`iss`, `sub`), with email only serving for initial linking, and marks super-admins with `admin: true` (there is no `.org/admins.yaml` any more). The resolved name is the entry whose (`iss`, `sub`) matches; otherwise the entry without `sub` whose verified email matches (the log prints the `sub` to add); otherwise the request is rejected with the same opaque `403`, whether the derived name is declared for another person or absent from the directory ([ADR-013](../docs/adr/ADR-013-strict-member-directory.md)). Every name cited by the rules must be declared and at least one entry must have `admin: true`, otherwise the push is rejected. Without the file (or with `version: 1`), the rules are invalid and the gateway returns `503`.

  ```yaml
  version: 2
  users:
    etienne:
      admin: true
      iss: https://living-terrapin-9026.clerk.accounts.dev
      sub: user_3NEw3KXA9sHcDcnpr3aBU6AQy2l
    claire:
      email: claire@acme.test   # pending binding
  ```
- **Clerk:** a JWT template named `git-acl` (`git-acl-staging` on the instance staging uses; the frontend no longer reads it: the two-tenant end-to-end test, `tests/e2e/run-saas-tenants.sh`, mints its tokens from it and takes its name from `CLERK_GIT_JWT_TEMPLATE`), lifetime 3600 s, with claims `{"aud": "<OIDC_AUDIENCES>", "email": "{{user.primary_email_address}}", "email_verified": "{{user.email_verified}}", "org_id": "{{org.id}}"}`. Clerk signs this token with RS256 using the keys published on its OIDC discovery endpoint.
- **CLI discovery (RFC 9728):** in `oidc` mode, `GET /.well-known/oauth-protected-resource` returns `resource`, `authorization_servers` (`[OIDC_ISSUER]`) and, if configured, `gitfacet_cli_client_id` / `gitfacet_cli_client_secret`. `gfct auth login --url <gateway>` uses it (see [`cli/README.md`](../cli/README.md)). In `dev` mode: `404`.
- **`dev` identity:** the username from `Authorization: Basic`, **without verification**. Any `OIDC_*`/`ORG_DOMAIN` variable present aborts startup, as does listening outside loopback without `GITACL_DEV_ALLOW_REMOTE=1`. Never in production.
- **One commit per request.** For each Git request, the gateway reads the tip H of `GITACL_BRANCH` once (via Josh's GraphQL endpoint `/~/graphql`), fetches the permission files at commit H (`…/<repo>.git@<H>:[::**/.permissions,::.org/].git`), computes the filter, and forwards to `…/<repo>.git@<H><filter>.git`. Served content and applied permissions always come from the same commit. A commit's rules never change: they are cached in memory by commit (at most 256), with no TTL.
- **Single advertised branch.** Josh advertises `HEAD` and `refs/heads/_<H>`; the gateway rewrites the advertisement to `HEAD` (pointing to `refs/heads/<branch>`) and `refs/heads/<branch>`, nothing else (no other branch, no tag). The gateway always speaks protocol v0 to Josh and to the client (it does not forward `Git-Protocol`); a v2 client (git's default) falls back to v0. A v2 request (`command=…`) returns `400`.
- **Clone while the branch advances.** The gateway remembers for 5 minutes, per identity, which commit H it advertised for each view SHA. The subsequent object request is served at that H, with that H's rules: the clone succeeds and receives H's view. A request whose SHA was not advertised to this identity is only served if it is exactly the current tip's view for this identity; otherwise `403` ("unadvertised object") and a retry succeeds.
- **Check order.** Repository path (`404` if malformed), then identity (`401`, identical bytes regardless of path), then served repo (`404` "repository not found or access denied"), then josh (`503`), then permissions. An anonymous client therefore receives `401` even for a repository that is not served: it learns nothing about its existence.
- `info/refs?service=git-upload-pack` and `git-upload-pack` are forwarded (`gzip` request body accepted). Any URL that already contains a filter or commit returns `404`.
- **Push (`git-receive-pack`), controlled by the gateway.** The advertisement exposes the single served branch at the identity's view SHA for commit H. The push is accepted or rejected as a whole: only `refs/heads/<branch>`, no deletions or push options (`branch`); old SHA = view at H (`fast-forward`); linear history (`merge`); then, commit by commit, write rights, hidden paths, permission files, `.org/`, sizes (`GITACL_MAX_FILE_BYTES`, `GITACL_MAX_PUSH_BYTES`), and moves. Accepted commits are replayed by the gateway on top of H's full tree (preserving author, dates, and message, first parent H) and pushed via Josh's unfiltered URL pinned at H: upstream only accepts fast-forwards, so nothing is written if `main` moved in the meantime (`upstream`, "run git pull --rebase and push again"). Other upstream write failures are classified (#23), still under code `upstream`: service token lacking write permission ("the gateway does not have permission to write to the upstream repository: contact the administrator…", log `ALERT upstream configuration`), upstream rule (protected branch, required status check: "…contact the administrator"), other cause ("the upstream repository did not accept the push: try again, then contact the administrator if the failure persists"). Upstream text is never forwarded; it only appears at `debug` level with credentials redacted. An upstream refusal (`401`/`403` from josh) during a read returns `502`. A refusal is shown on the client as `remote: git-acl: denied: <path>: <code>: <explanation>`, followed by `! [remote rejected] main -> main (denied by git-acl)`; Josh's or upstream's message and the service token remain in logs. The push working repo is private (`GITACL_STATE_DIR/pushes/`, mode 0700) and removed on completion; `git` runs there without global configuration, credentials passed via environment, never as arguments.
- User with no permissions at commit H: `403`. **Invalid permission files at commit H: `503` for everyone**, with no fallback to older rules and the reason in the log; service recovers automatically as soon as a commit fixes them.
- **Hardened josh-proxy, verified.** At startup, and on every ref advertisement, the gateway rejects a Josh that advertises `allow-tip-sha1-in-want` or `allow-reachable-sha1-in-want`: abort at startup, `503` thereafter. No object request is forwarded before this check.
- `GET /ready`: `200` when Josh is verified hardened, the identity provider is ready, and the current tip's rules are valid; `503` otherwise. A success is cached for 5 s (as long as the tip does not change), a failure never; at most one check at a time. `GET /healthz`: `200` as soon as the process responds, without calling josh.
- **Limits.** URL (path + query) over 8 KiB: `414`. Josh errors are never returned to the client (generic message); logs only record the status code.
- **Josh maintenance (#16).** josh-proxy r26.08.28 can no longer read its internal repo beyond 32 packfiles ("The slotmap turned out to be too small with 32 entries": reads `503`, pushes `upstream`); every clone adds one, every push even more. With `GITACL_JOSH_DIR`, the gateway counts packfiles at the end of every operation and, starting at 20, repacks them live using the phase-0 verified command (`git repack -d -n -l --cruft --no-write-bitmap-index`, with the mirror declared as an alternate object store; never `repack -a -d` without `--cruft`). In-flight pushes finish before the repack, subsequent ones wait for it; reads are only blocked starting at 28. One "josh pack repack" log line per repack (packs before, after, duration). External josh (`GITACL_JOSH_DIR` unset): run it with `--gc` and repack its packfiles yourself.
- All responses include `Cache-Control: no-store, private` and `Vary: Authorization`.

## Tests

```bash
cargo test
```

```bash
./tests/e2e.sh
```

`e2e.sh` starts hardened josh-proxy in Docker (or uses the one at `JOSH_URL` if already running), clones `etdej/git-acl-demo` (GitHub, public) as each user, and verifies the tree, history, advertised refs, and denials.
