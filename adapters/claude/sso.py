"""OIDC login for ws_worker: browser sign-in with PKCE, then refresh tokens.

Configuration (environment, or adapters/claude/.env; see .env.example):
  OIDC_ISSUER        issuer URL, e.g. https://idp.example.com/realms/EXAMPLE
  OIDC_CLIENT_ID     public client that allows the loopback redirect below
  OIDC_SCOPE         requested scopes (default "openid")
  OIDC_REDIRECT_URI  default http://127.0.0.1:8400/callback

The refresh token is stored in the user's profile (token_path()). Delete that file to
sign out.
"""

import base64
import hashlib
import json
import os
import secrets
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
from dotenv import load_dotenv

# Explicit path: the worker may be started from any directory.
load_dotenv(Path(__file__).with_name(".env"))

LOGIN_TIMEOUT_S = 300
EXPIRY_MARGIN_S = 60


class LoginRequired(Exception):
    """No usable refresh token: the user has to run `ws_worker.py login` again."""


def config() -> dict:
    issuer = os.environ.get("OIDC_ISSUER", "").rstrip("/")
    client_id = os.environ.get("OIDC_CLIENT_ID", "")
    if not issuer or not client_id or "<" in issuer + client_id:
        raise SystemExit("set OIDC_ISSUER and OIDC_CLIENT_ID in adapters/claude/.env (see .env.example)")
    return {
        "issuer": issuer,
        "client_id": client_id,
        "scope": os.environ.get("OIDC_SCOPE", "openid"),
        "redirect_uri": os.environ.get("OIDC_REDIRECT_URI", "http://127.0.0.1:8400/callback"),
    }


def token_path() -> Path:
    base = os.environ.get("APPDATA") or os.path.expanduser("~/.config")
    return Path(base) / "solidworks-worker" / "token.json"


def _endpoints(issuer: str) -> dict:
    r = httpx.get(f"{issuer}/.well-known/openid-configuration", timeout=15)
    r.raise_for_status()
    return r.json()


def _claims(jwt: str) -> dict:
    try:
        payload = jwt.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return {}


def _save(cfg: dict, tokens: dict) -> None:
    path = token_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "issuer": cfg["issuer"],
        "client_id": cfg["client_id"],
        "refresh_token": tokens["refresh_token"],
        "access_token": tokens["access_token"],
        "expires_at": time.time() + tokens.get("expires_in", 300),
    }))


def login() -> str:
    """Sign in through the browser and store the tokens. Returns the user name."""
    cfg = config()
    eps = _endpoints(cfg["issuer"])
    redirect = urlparse(cfg["redirect_uri"])
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(32)
    result: dict = {}

    class Callback(BaseHTTPRequestHandler):
        def do_GET(self):
            url = urlparse(self.path)
            if url.path != redirect.path:
                self.send_error(404)
                return
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            if q.get("state") != state:
                result["error"] = "state mismatch"
            elif "error" in q:
                result["error"] = q["error"]
            else:
                result["code"] = q.get("code")
            ok = "code" in result
            self.send_response(200 if ok else 400)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            msg = "Signed in. You can close this tab." if ok else f"Sign-in failed: {result.get('error')}"
            self.wfile.write(f"<!doctype html><p style='font:16px system-ui'>{msg}</p>".encode())

        def log_message(self, *args):
            pass

    server = HTTPServer((redirect.hostname, redirect.port or 80), Callback)
    server.timeout = LOGIN_TIMEOUT_S
    url = eps["authorization_endpoint"] + "?" + urlencode({
        "response_type": "code", "client_id": cfg["client_id"], "redirect_uri": cfg["redirect_uri"],
        "scope": cfg["scope"], "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256",
    })
    print(f"Opening the browser to sign in. If it does not open, visit:\n{url}")
    webbrowser.open(url)
    deadline = time.time() + LOGIN_TIMEOUT_S
    while not result and time.time() < deadline:
        server.handle_request()
    server.server_close()
    if "code" not in result:
        raise SystemExit(f"sign-in failed: {result.get('error', 'timed out')}")

    r = httpx.post(eps["token_endpoint"], timeout=15, data={
        "grant_type": "authorization_code", "client_id": cfg["client_id"], "code": result["code"],
        "redirect_uri": cfg["redirect_uri"], "code_verifier": verifier,
    })
    r.raise_for_status()
    tokens = r.json()
    if "refresh_token" not in tokens:
        raise SystemExit("the identity provider returned no refresh token; check OIDC_SCOPE")
    _save(cfg, tokens)
    c = _claims(tokens.get("id_token") or tokens["access_token"])
    return c.get("preferred_username") or c.get("email") or c.get("sub", "?")


async def access_token() -> str:
    """A valid access token, refreshed (and the rotated refresh token stored) when needed."""
    try:
        stored = json.loads(token_path().read_text())
    except (OSError, ValueError):
        raise LoginRequired("not signed in")
    if stored.get("expires_at", 0) - EXPIRY_MARGIN_S > time.time():
        return stored["access_token"]

    cfg = {"issuer": stored["issuer"], "client_id": stored["client_id"]}
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.get(f"{cfg['issuer']}/.well-known/openid-configuration")
        r.raise_for_status()
        r = await client.post(r.json()["token_endpoint"], data={
            "grant_type": "refresh_token", "client_id": cfg["client_id"],
            "refresh_token": stored["refresh_token"],
        })
    if r.status_code in (400, 401):
        # invalid_grant: the SSO session ended or the token was revoked.
        raise LoginRequired(f"refresh rejected: {r.text[:200]}")
    r.raise_for_status()
    tokens = r.json()
    tokens.setdefault("refresh_token", stored["refresh_token"])
    _save(cfg, tokens)
    return tokens["access_token"]
