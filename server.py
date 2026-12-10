#!/usr/bin/env python3
"""Small same-origin StoryKeep server using Meta's official OAuth flow."""

from __future__ import annotations

import http.cookies
import json
import os
import re
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent


def load_env_file() -> None:
    env_file = ROOT / ".env"
    if not env_file.is_file():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


load_env_file()

PORT = int(os.environ.get("PORT", "3000"))
APP_ID = os.environ.get("META_APP_ID", "").strip()
APP_SECRET = os.environ.get("META_APP_SECRET", "").strip()
CONFIG_ID = os.environ.get("META_CONFIG_ID", "").strip()
REDIRECT_URI = os.environ.get(
    "META_REDIRECT_URI", f"http://localhost:{PORT}/auth/callback"
).strip()
GRAPH_VERSION = os.environ.get("META_GRAPH_VERSION", "v27.0").strip()
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0").lower() in {"1", "true", "yes"}
SESSION_TTL = 8 * 60 * 60
OAUTH_TTL = 10 * 60
MAX_BODY_SIZE = 16 * 1024

SESSIONS: dict[str, dict] = {}
OAUTH_STATES: dict[str, float] = {}


class MetaAPIError(Exception):
    pass


def oauth_is_configured() -> bool:
    parsed_uri = urlparse(REDIRECT_URI)
    local_http = parsed_uri.hostname in {"localhost", "127.0.0.1"} and parsed_uri.scheme == "http"
    valid_redirect = bool(parsed_uri.hostname) and (
        parsed_uri.scheme == "https" or local_http
    )
    return bool(
        APP_ID
        and APP_SECRET
        and CONFIG_ID
        and re.fullmatch(r"v\d+\.\d+", GRAPH_VERSION)
        and valid_redirect
    )


def meta_request(url: str, data: dict | None = None) -> dict:
    encoded = urlencode(data).encode("utf-8") if data is not None else None
    request = Request(
        url,
        data=encoded,
        headers={"Accept": "application/json", "User-Agent": "StoryKeep/1.0"},
    )
    try:
        with urlopen(request, timeout=20) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        try:
            body = json.loads(error.read().decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            body = {}
        meta_error = body.get("error", {})
        code = meta_error.get("code", "unknown") if isinstance(meta_error, dict) else "unknown"
        raise MetaAPIError(f"Meta rejected the request (code {code}).") from None
    except (URLError, TimeoutError, OSError):
        raise MetaAPIError("Could not connect to Meta. Try again shortly.") from None
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise MetaAPIError("Meta returned an invalid response.") from None

    if not isinstance(result, dict):
        raise MetaAPIError("Meta returned an invalid response.")
    if isinstance(result.get("error"), dict):
        code = result["error"].get("code", "unknown")
        raise MetaAPIError(f"Meta rejected the request (code {code}).")
    return result


def graph_get(path: str, params: dict) -> dict:
    url = f"https://graph.facebook.com/{GRAPH_VERSION}/{path.lstrip('/')}"
    return meta_request(url + "?" + urlencode(params))


def safe_media_url(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    return value


def clean_expired() -> None:
    now = time.time()
    for key, session in list(SESSIONS.items()):
        if session["expires_at"] <= now:
            SESSIONS.pop(key, None)
    for state, expiry in list(OAUTH_STATES.items()):
        if expiry <= now:
            OAUTH_STATES.pop(state, None)


class StoryKeepHandler(BaseHTTPRequestHandler):
    server_version = "StoryKeep/1.0"

    def log_message(self, format: str, *args) -> None:
        path = urlparse(self.path).path
        print(f"{self.address_string()} {self.command} {path}")

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' https: data:; "
            "media-src 'self' https: blob:; connect-src 'self'; "
            "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
            "frame-ancestors 'none'; base-uri 'self'; "
            "form-action 'self' https://www.facebook.com",
        )
        super().end_headers()

    def send_json(
        self, status: int, payload: dict, cookies: list[str] | None = None
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for value in cookies or []:
            self.send_header("Set-Cookie", value)
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, location: str, cookies: list[str] | None = None) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        for value in cookies or []:
            self.send_header("Set-Cookie", value)
        self.end_headers()

    def cookie(self, name: str) -> str | None:
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return None
        morsel = jar.get(name)
        return morsel.value if morsel else None

    def set_cookie(self, name: str, value: str, max_age: int) -> str:
        secure = "; Secure" if COOKIE_SECURE else ""
        return (
            f"{name}={value}; Path=/; HttpOnly; SameSite=Lax; "
            f"Max-Age={max_age}{secure}"
        )

    def clear_cookie(self, name: str) -> str:
        secure = "; Secure" if COOKIE_SECURE else ""
        return f"{name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}"

    def current_session(self) -> tuple[str | None, dict | None]:
        clean_expired()
        sid = self.cookie("storykeep_session")
        if not sid:
            return None, None
        return sid, SESSIONS.get(sid)

    def read_json_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid request body.") from None
        if length < 0 or length > MAX_BODY_SIZE:
            raise ValueError("Request body is too large.")
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Invalid JSON request body.") from None
        if not isinstance(payload, dict):
            raise ValueError("Invalid request body.")
        return payload

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in {"/", "/index.html"}:
            self.serve_index()
        elif parsed.path == "/storysaver.html":
            self.redirect("/")
        elif parsed.path == "/api/session":
            self.api_session()
        elif parsed.path == "/api/stories":
            self.api_stories()
        elif parsed.path == "/auth/login":
            self.auth_login()
        elif parsed.path == "/auth/callback":
            self.auth_callback(parse_qs(parsed.query))
        else:
            self.send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/api/logout":
            self.send_json(404, {"error": "Not found."})
            return
        try:
            payload = self.read_json_body()
        except ValueError as error:
            self.send_json(400, {"error": str(error)})
            return
        sid, session = self.current_session()
        if not sid or not session:
            self.send_json(401, {"error": "You are not connected."})
            return
        if not secrets.compare_digest(str(payload.get("csrfToken", "")), session["csrf_token"]):
            self.send_json(403, {"error": "Request verification failed. Reload and try again."})
            return
        SESSIONS.pop(sid, None)
        self.send_json(
            200,
            {"ok": True},
            [self.clear_cookie("storykeep_session")],
        )

    def serve_index(self) -> None:
        body = (ROOT / "index.html").read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def api_session(self) -> None:
        _, session = self.current_session()
        if not session:
            self.send_json(200, {"authenticated": False, "oauthConfigured": oauth_is_configured()})
            return
        self.send_json(
            200,
            {
                "authenticated": True,
                "oauthConfigured": oauth_is_configured(),
                "csrfToken": session["csrf_token"],
                "user": session["user"],
            },
        )

    def auth_login(self) -> None:
        if not oauth_is_configured():
            self.send_json(
                503,
                {
                    "error": (
                        "Meta login is not configured. Set META_APP_ID, "
                        "META_APP_SECRET, META_CONFIG_ID, and META_REDIRECT_URI."
                    )
                },
            )
            return
        clean_expired()
        state = secrets.token_urlsafe(32)
        OAUTH_STATES[state] = time.time() + OAUTH_TTL
        params = {
            "client_id": APP_ID,
            "config_id": CONFIG_ID,
            "redirect_uri": REDIRECT_URI,
            "response_type": "code",
            "override_default_response_type": "true",
            "state": state,
        }
        location = (
            f"https://www.facebook.com/{GRAPH_VERSION}/dialog/oauth?"
            + urlencode(params)
        )
        self.redirect(
            location,
            [self.set_cookie("storykeep_oauth_state", state, OAUTH_TTL)],
        )

    def auth_callback(self, query: dict[str, list[str]]) -> None:
        query_state = query.get("state", [""])[0]
        cookie_state = self.cookie("storykeep_oauth_state") or ""
        state_expiry = OAUTH_STATES.pop(query_state, 0)
        clear_state = self.clear_cookie("storykeep_oauth_state")
        if (
            not query_state
            or not cookie_state
            or not secrets.compare_digest(query_state, cookie_state)
            or state_expiry <= time.time()
        ):
            self.redirect("/?error=state", [clear_state])
            return
        if query.get("error"):
            self.redirect("/?error=cancelled", [clear_state])
            return
        code = query.get("code", [""])[0]
        if not code or not oauth_is_configured():
            self.redirect("/?error=connection", [clear_state])
            return

        try:
            token_data = meta_request(
                f"https://graph.facebook.com/{GRAPH_VERSION}/oauth/access_token",
                {
                    "client_id": APP_ID,
                    "client_secret": APP_SECRET,
                    "redirect_uri": REDIRECT_URI,
                    "code": code,
                },
            )
            access_token = token_data.get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise MetaAPIError("Meta did not return an access token.")
            account_data = graph_get(
                "me/accounts",
                {
                    "fields": "id,name,instagram_business_account{id,username}",
                    "access_token": access_token,
                },
            )
            accounts = account_data.get("data", [])
            connected = [
                page for page in accounts
                if isinstance(page, dict)
                and isinstance(page.get("instagram_business_account"), dict)
                and page["instagram_business_account"].get("id")
            ]
            if not connected:
                self.redirect("/?error=no_account", [clear_state])
                return

            page = connected[0]
            instagram = page["instagram_business_account"]
            instagram_id = str(instagram["id"])
            if not re.fullmatch(r"\d+", instagram_id):
                raise MetaAPIError("Meta returned an invalid Instagram account ID.")
            username = instagram.get("username") or page.get("name") or "Instagram account"
            sid = secrets.token_urlsafe(32)
            SESSIONS[sid] = {
                "access_token": access_token,
                "instagram_id": instagram_id,
                "user": {"username": username},
                "csrf_token": secrets.token_urlsafe(32),
                "expires_at": time.time() + min(
                    int(token_data.get("expires_in", SESSION_TTL)),
                    SESSION_TTL,
                ),
            }
        except (MetaAPIError, ValueError, TypeError):
            self.redirect("/?error=connection", [clear_state])
            return

        self.redirect(
            "/?connected=1",
            [clear_state, self.set_cookie("storykeep_session", sid, SESSION_TTL)],
        )

    def api_stories(self) -> None:
        _, session = self.current_session()
        if not session:
            self.send_json(401, {"error": "Reconnect your Meta account to continue."})
            return
        try:
            response = graph_get(
                f"{session['instagram_id']}/stories",
                {
                    "fields": "id,media_type,media_url,timestamp,permalink",
                    "access_token": session["access_token"],
                },
            )
        except MetaAPIError:
            self.send_json(
                502,
                {
                    "error": (
                        "Meta could not load stories. Check the app permissions, "
                        "account connection, and token status."
                    )
                },
            )
            return

        stories = []
        for item in response.get("data", []):
            if not isinstance(item, dict):
                continue
            media_type = str(item.get("media_type", "")).upper()
            stories.append(
                {
                    "id": str(item.get("id", "")),
                    "type": "video" if media_type == "VIDEO" else "image",
                    "url": safe_media_url(item.get("media_url")),
                    "timestamp": item.get("timestamp"),
                    "permalink": safe_media_url(item.get("permalink")),
                }
            )
        self.send_json(200, {"stories": stories})


def main() -> None:
    if PORT < 1 or PORT > 65535:
        raise SystemExit("PORT must be between 1 and 65535.")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), StoryKeepHandler)
    print(f"StoryKeep is serving on http://localhost:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping StoryKeep.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
