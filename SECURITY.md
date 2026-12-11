# Security Policy

## Reporting a vulnerability

Do not open a public issue. Use GitHub's private vulnerability reporting: open the **Security**
tab of this repository, then click **Report a vulnerability**. The report is visible only to
maintainers.

When possible, include: the image version or digest, relevant configuration (without secrets),
reproduction steps, and the observed effect.

We acknowledge reports within 5 business days and keep the reporter informed until a fix is
released. Please allow time to fix the issue before public disclosure.

## Supported versions

Security fixes are published on the `main` branch and in `ghcr.io/gitfacet/gitfacet-server:latest`.
Older tagged versions do not receive backports: please upgrade.

## Scope

- Reading or writing a file, history, or commit message without authorization (bypassing
  permission files).
- Identity bypass (improperly accepted token, impersonation).
- Leaking a gateway secret (upstream token, user tokens).
- `gfct` CLI vulnerability (token sent to the wrong host, token file readable by another user).
- Release pipeline vulnerability in this repository (published image does not match source code).

`IDENTITY_PROVIDER=dev` authenticates nobody by design: this mode is for local development only
and must never be exposed.

## Verifying what you install

Every published image carries a signed provenance attestation tied to this repository and the
built commit. The verification command is in `README.md`.
