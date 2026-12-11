# `gfct` — GitFacet CLI

OIDC login to a GitFacet gateway and scoped `git` credential configuration, similar to `gh auth login`.

```bash
cargo install --path cli        # installs the `gfct` binary
gfct auth login --url https://git.acme.test
git clone https://git.acme.test/acme/brain.git
```

## `gfct auth login --url <gateway>`

1. **Discovery (RFC 9728):** `GET <gateway>/.well-known/oauth-protected-resource` returns the OIDC issuer (`authorization_servers`) and the CLI OAuth client (`gitfacet_cli_client_id`, gateway env var `OIDC_CLI_CLIENT_ID`). If the gateway does not advertise them: pass `--issuer` and `--client-id`.
2. **Sign-in:** authorization code + PKCE (S256), `state`, and `nonce` in the browser (`$BROWSER` if set; `--no-browser` to print the URL only). Loopback callback on `http://127.0.0.1:<port>/callback` (`--callback-port`, ephemeral by default). Scopes: `openid email profile offline_access`; for Google, `openid email` + `access_type=offline`.
3. **Storage:** identity token and refresh token stored in `~/.config/gitfacet/hosts.json` (mode `0600`, dir `0700`; override with `$GF_CONFIG_DIR` or `$XDG_CONFIG_HOME`), keyed strictly by origin `https://host[:port]`.
4. **`git` config** (unless `--skip-git-config`): in `~/.gitconfig`, for that origin only:
   ```
   [credential "https://git.acme.test"]
       helper =
       helper = !'/path/to/gfct' auth git-credential
   ```
   The first empty line clears inherited helpers (keychain, etc.), just like `gh`. Tokens are never written to git config.

`--url` also accepts a bare hostname (`git.acme.test`, implicit HTTPS) or a repository URL (path ignored). Plain `http` is accepted only on loopback (`localhost`, `127.0.0.1`).

## Credential Helper (`gfct auth git-credential`, invoked by git)

- `get`: returns the token only if protocol, host, and port exactly match a stored gateway; refreshes automatically if expiring within 2 minutes. Without a valid refresh token, prints nothing to stdout and prompts to re-run `gfct auth login`.
- `erase` (after HTTP `401`): clears the rejected identity token. `git` does not call `erase` on `503`, preserving the token during outages.

## OAuth Client Configuration at the Provider

Register a **public** client (no confidential secret), with PKCE enabled, loopback redirect URI `http://127.0.0.1/callback` (any port), and refresh enabled. Its client ID must appear in the gateway's `OIDC_AUDIENCES` (or `OIDC_CLI_CLIENT_ID`), as the identity token carries `aud = client_id`. For Google desktop clients, the non-confidential client secret can be published via `OIDC_CLI_CLIENT_SECRET` or passed with `--client-secret`.
