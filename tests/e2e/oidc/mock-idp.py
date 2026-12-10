#!/usr/bin/env python3
"""Faux fournisseur OIDC local pour les bancs E2E (stdlib Python + openssl).

- run-oidc-e2e.sh : renouvellement `valid-refresh-token` → `valid-refresh-token-2` (inchangé).
- run-cd-live-github.sh : connexion réelle de `gfct auth login` par code d'autorisation + PKCE
  (`GET /authorize` approuve immédiatement l'identité `login_hint`, sinon `MOCK_IDP_USER`,
  sinon `alice`), échange `authorization_code` et renouvellement `rt-<identité>`.
"""

import base64
import hashlib
import secrets
import http.server
import json
import os
import pathlib
import signal
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _read_tlv(buf: bytes, pos: int):
    tag = buf[pos]
    pos += 1
    first = buf[pos]
    pos += 1
    if first & 0x80:
        nbytes = first & 0x7F
        length = int.from_bytes(buf[pos : pos + nbytes], "big")
        pos += nbytes
    else:
        length = first
    return tag, buf[pos : pos + length], pos + length


def rsa_jwk_from_pem(signing_pem: pathlib.Path, kid: str) -> dict:
    der = subprocess.check_output(
        ["openssl", "rsa", "-in", str(signing_pem), "-pubout", "-outform", "DER"],
        stderr=subprocess.DEVNULL,
    )
    _, spki_body, _ = _read_tlv(der, 0)
    _, _, pos = _read_tlv(spki_body, 0)  # AlgorithmIdentifier
    _, bitstring, _ = _read_tlv(spki_body, pos)
    rsa_der = bitstring[1:]  # skip unused-bits byte
    _, rsa_body, _ = _read_tlv(rsa_der, 0)
    _, n_bytes, pos2 = _read_tlv(rsa_body, 0)
    _, e_bytes, _ = _read_tlv(rsa_body, pos2)
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": b64url(n_bytes.lstrip(b"\x00") or b"\x00"),
        "e": b64url(e_bytes.lstrip(b"\x00") or b"\x00"),
    }


def sign_jwt(signing_pem: pathlib.Path, claims: dict, kid: str = "k1") -> str:
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}, separators=(",", ":")).encode())
    payload = b64url(json.dumps(claims, separators=(",", ":")).encode())
    msg = f"{header}.{payload}".encode("ascii")
    sig = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", str(signing_pem)],
        input=msg,
        stderr=subprocess.DEVNULL,
    )
    return f"{header}.{payload}.{b64url(sig)}"


# Identités connues : nom → (sub, email), convention de run-oidc-e2e.sh.
IDENTITIES = {
    name: {"sub": f"user_{name}", "email": f"{name}@externe.example"}
    for name in ("alice", "bob", "etienne")
}
CODE_TTL_SECS = 60
ID_TOKEN_TTL_SECS = 3600


def pkce_s256(verifier: str) -> str:
    return b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def init_pki(work: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path, dict]:
    work.mkdir(parents=True, exist_ok=True)
    ca_cnf = work / "ca.cnf"
    ca_cnf.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "prompt = no\n"
        "x509_extensions = v3_ca\n"
        "[dn]\n"
        "CN = git-acl test CA\n"
        "[v3_ca]\n"
        "basicConstraints = critical, CA:TRUE\n"
        "keyUsage = critical, keyCertSign, cRLSign\n"
        "subjectKeyIdentifier = hash\n"
    )
    ca_key = work / "ca.key"
    ca_crt = work / "ca.crt"
    subprocess.check_call(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-config",
            str(ca_cnf),
            "-extensions",
            "v3_ca",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_crt),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    srv_cnf = work / "srv.cnf"
    srv_cnf.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = 127.0.0.1\n"
        "[v3_srv]\n"
        "basicConstraints = critical, CA:FALSE\n"
        "keyUsage = critical, digitalSignature, keyEncipherment\n"
        "extendedKeyUsage = serverAuth\n"
        "subjectAltName = IP:127.0.0.1,DNS:localhost\n"
    )
    tls_key = work / "tls.key"
    tls_csr = work / "tls.csr"
    tls_crt = work / "tls.crt"
    subprocess.check_call(
        [
            "openssl",
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-config",
            str(srv_cnf),
            "-keyout",
            str(tls_key),
            "-out",
            str(tls_csr),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.check_call(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(tls_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            str(srv_cnf),
            "-extensions",
            "v3_srv",
            "-out",
            str(tls_crt),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    signing_pem = work / "signing.pem"
    subprocess.check_call(
        ["openssl", "genrsa", "-out", str(signing_pem), "2048"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    jwk = rsa_jwk_from_pem(signing_pem, "k1")
    (work / "jwks.json").write_text(json.dumps({"keys": [jwk]}))
    return ca_crt, tls_key, tls_crt, signing_pem, jwk


def serve(work: pathlib.Path, ready_file: pathlib.Path):
    ca_crt, tls_key, tls_crt, signing_pem, jwk = init_pki(work)
    state = {"issuer": "", "token_endpoint": ""}
    # Codes d'autorisation à usage unique : code → paramètres mémorisés.
    codes: dict = {}
    codes_lock = threading.Lock()

    def identity_token(name: str, client_id: str, nonce=None) -> str:
        ident = IDENTITIES[name]
        now = int(time.time())
        claims = {
            "iss": state["issuer"],
            "sub": ident["sub"],
            "aud": client_id,
            "email": ident["email"],
            "email_verified": True,
            "iat": now,
            "exp": now + ID_TOKEN_TTL_SECS,
        }
        if nonce:
            claims["nonce"] = nonce
        return sign_jwt(signing_pem, claims)

    def token_body(name: str, client_id: str, nonce=None) -> dict:
        return {
            "id_token": identity_token(name, client_id, nonce),
            "access_token": f"at-{secrets.token_urlsafe(16)}",
            "refresh_token": f"rt-{name}",
            "token_type": "Bearer",
            "expires_in": ID_TOKEN_TTL_SECS,
        }

    class OidcHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _json(self, status: int, body: dict):
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authorize(self, query: str):
            q = {k: v[0] for k, v in urllib.parse.parse_qs(query, keep_blank_values=True).items()}
            required = ("response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method")
            missing = [k for k in required if not q.get(k)]
            if missing:
                self._json(400, {"error": "invalid_request", "error_description": f"manquant : {','.join(missing)}"})
                return
            if q["response_type"] != "code" or q["code_challenge_method"] != "S256":
                self._json(400, {"error": "invalid_request", "error_description": "code + S256 exigés"})
                return
            if not q["redirect_uri"].startswith("http://127.0.0.1:"):
                self._json(400, {"error": "invalid_request", "error_description": "redirect_uri hors boucle locale"})
                return
            name = q.get("login_hint") or os.environ.get("MOCK_IDP_USER") or "alice"
            if name not in IDENTITIES:
                self._json(400, {"error": "invalid_request", "error_description": "identité inconnue"})
                return
            code = secrets.token_urlsafe(24)
            with codes_lock:
                codes[code] = {
                    "client_id": q["client_id"],
                    "redirect_uri": q["redirect_uri"],
                    "code_challenge": q["code_challenge"],
                    "nonce": q.get("nonce") or None,
                    "identity": name,
                    "expires": time.time() + CODE_TTL_SECS,
                }
            sep = "&" if "?" in q["redirect_uri"] else "?"
            location = q["redirect_uri"] + sep + urllib.parse.urlencode({"code": code, "state": q["state"]})
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/authorize":
                self._authorize(parsed.query)
            elif self.path == "/.well-known/openid-configuration":
                iss = state["issuer"]
                self._json(
                    200,
                    {
                        "issuer": iss,
                        "jwks_uri": f"{iss}/jwks.json",
                        "authorization_endpoint": f"{iss}/authorize",
                        "token_endpoint": state["token_endpoint"],
                        "response_types_supported": ["code"],
                        "id_token_signing_alg_values_supported": ["RS256"],
                    },
                )
            elif self.path == "/jwks.json":
                self._json(200, {"keys": [jwk]})
            else:
                self._json(404, {"error": "not_found"})

    class TokenHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _json(self, status: int, body: dict):
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            if self.path != "/oauth/token":
                self._json(404, {"error": "not_found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            form = urllib.parse.parse_qs(raw)
            grant = form.get("grant_type", [""])[0]
            if grant == "authorization_code":
                self._authorization_code({k: v[0] for k, v in form.items()})
                return
            refresh = form.get("refresh_token", [""])[0]
            if grant == "refresh_token" and refresh.startswith("rt-") and refresh[3:] in IDENTITIES:
                client_id = form.get("client_id", [""])[0]
                if not client_id:
                    self._json(400, {"error": "invalid_request"})
                    return
                self._json(200, token_body(refresh[3:], client_id))
                return
            if form.get("grant_type") != ["refresh_token"] or form.get("refresh_token") != [
                "valid-refresh-token"
            ]:
                self._json(400, {"error": "invalid_grant"})
                return
            now = int(time.time())
            tok = sign_jwt(
                signing_pem,
                {
                    "iss": state["issuer"],
                    "sub": "user_alice",
                    "aud": "gfct-cli-test",
                    "email": "alice@externe.example",
                    "email_verified": True,
                    "iat": now,
                    "exp": now + 86400,
                },
            )
            self._json(
                200,
                {
                    "id_token": tok,
                    "refresh_token": "valid-refresh-token-2",
                    "token_type": "Bearer",
                    "expires_in": 86400,
                },
            )

        def _authorization_code(self, form: dict):
            code = form.get("code", "")
            with codes_lock:
                entry = codes.pop(code, None)  # usage unique, même en cas d'échec
            if (
                entry is None
                or entry["expires"] < time.time()
                or form.get("client_id") != entry["client_id"]
                or form.get("redirect_uri") != entry["redirect_uri"]
                or not form.get("code_verifier")
                or not secrets.compare_digest(pkce_s256(form["code_verifier"]), entry["code_challenge"])
            ):
                self._json(400, {"error": "invalid_grant"})
                return
            self._json(200, token_body(entry["identity"], entry["client_id"], entry["nonce"]))

    oidc_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OidcHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(tls_crt), keyfile=str(tls_key))
    oidc_srv.socket = ctx.wrap_socket(oidc_srv.socket, server_side=True)

    tok_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TokenHandler)

    https_port = oidc_srv.server_address[1]
    http_port = tok_srv.server_address[1]
    state["issuer"] = f"https://127.0.0.1:{https_port}"
    state["token_endpoint"] = f"http://127.0.0.1:{http_port}/oauth/token"

    threading.Thread(target=oidc_srv.serve_forever, daemon=True).start()
    threading.Thread(target=tok_srv.serve_forever, daemon=True).start()

    ready_tmp = ready_file.with_suffix(".tmp")
    ready_tmp.write_text(
        json.dumps(
            {
                "https_port": https_port,
                "http_port": http_port,
                "issuer": state["issuer"],
                "token_endpoint": state["token_endpoint"],
                "ca_cert": str(ca_crt),
                "signing_pem": str(signing_pem),
            }
        )
    )
    os.replace(ready_tmp, ready_file)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()
    oidc_srv.shutdown()
    tok_srv.shutdown()


def main():
    cmd = sys.argv[1]
    if cmd == "serve":
        serve(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))
    elif cmd == "sign":
        work = pathlib.Path(sys.argv[2])
        claims = json.loads(sys.argv[3])
        print(sign_jwt(work / "signing.pem", claims))
    else:
        raise SystemExit(f"unknown command: {cmd}")


if __name__ == "__main__":
    main()
