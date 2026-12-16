# SPDX-License-Identifier: MulanPSL-2.0
import argparse
import hashlib
import hmac
import secrets
import time
import uuid
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit

import json5
from flask import Blueprint, Flask, Response, abort, g, jsonify, render_template, request, send_file
from waitress import serve
from werkzeug.exceptions import HTTPException

ROOT = Path(__file__).resolve().parent
MAX_GIFTS = 15
TOKEN_LIFETIME = 3600


def new_nonce() -> str:
    # UUIDv7: 48 bits of Unix milliseconds, version 7, RFC variant, 74 random bits.
    value = (time.time_ns() // 1_000_000) << 80
    value |= (7 << 76) | (secrets.randbits(12) << 64)
    return str(uuid.UUID(int=value | (2 << 62) | secrets.randbits(62)))


def password_digest(password: str) -> bytes:
    return hashlib.sha256(password.encode()).digest()


def create_app(config_path: Path) -> Flask:
    with config_path.open(encoding="utf-8") as source:
        config = json5.load(source, allow_duplicate_keys=False)
    server = config["server"]
    if server["mode"] not in ("debug", "release"):
        raise ValueError("server.mode must be debug or release")
    port = server["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid server.port")

    data = config["data"]
    gifts = data["user"]["gifts"]
    if not isinstance(gifts, list) or not all(isinstance(gift, str) and gift for gift in gifts):
        raise ValueError("data.user.gifts must be a list of nonempty strings")
    if len(gifts) > MAX_GIFTS:
        raise ValueError(f"Configured {len(gifts)} gifts; the tree holds at most {MAX_GIFTS}")

    passwords = {"admin": data["admin"]["management-password"], "user": data["user"]["password"]}
    if not all(isinstance(password, str) and password for password in passwords.values()):
        raise ValueError("Both passwords must be nonempty strings")
    digests = {role: password_digest(password) for role, password in passwords.items()}

    web = config.get("web", {})
    endpoint = (web.get("api-endpoint") or "").rstrip("/")
    connect_src = "'self'"
    if endpoint:
        url = urlsplit(endpoint)
        if url.query or url.fragment or url.username is not None:
            raise ValueError("Expected a base URL for web.api-endpoint")
        if url.scheme in ("http", "https") and url.hostname:
            host = url.hostname.encode("idna").decode()
            if not all(c.isalnum() or c in ".-:" for c in host):
                raise ValueError("Invalid API hostname")
            authority = f"[{host}]" if ":" in host else host
            connect_src += f" {url.scheme}://{authority}" + (f":{url.port}" if url.port else "")
        elif not endpoint.startswith("/") or endpoint.startswith("//"):
            raise ValueError("web.api-endpoint must be an HTTP(S) URL or absolute path")

    app = Flask(__name__, static_folder=None, template_folder=str(ROOT))
    app.config.update(DEBUG=server["mode"] == "debug", PORT=port, MAX_CONTENT_LENGTH=16384)
    guest_api = Blueprint("guest", __name__, url_prefix="/api")
    lock = Lock()
    enabled = False
    nonce = new_nonce()
    sessions: dict[str, dict[str, float]] = {"admin": {}, "user": {}}
    failures: dict[tuple[str, str | None], tuple[int, float]] = {}

    @app.before_request
    def prepare() -> None:
        g.csp_nonce = secrets.token_urlsafe(18)

    @guest_api.before_request
    def require_guest_access() -> None:
        with lock:
            if not enabled:
                abort(403)

    @app.after_request
    def secure(response: Response) -> Response:
        response.headers.update({
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": (
                f"default-src 'none'; img-src data:; connect-src {connect_src}; "
                f"script-src 'nonce-{g.csp_nonce}'; style-src 'nonce-{g.csp_nonce}'; "
                "base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
            ),
        })
        return response

    @app.errorhandler(HTTPException)
    def http_error(error: HTTPException) -> tuple[Response, int]:
        return jsonify(error=error.name), error.code or 500

    def page(filename: str) -> str:
        # A scheme-relative URL also works behind a TLS-terminating proxy.
        return render_template(
            filename,
            endpoint=endpoint or f"//{request.host}/api",
            html_title=web.get("html-title", "Merry Christmas"),
            tree_title=web.get("tree-title", "Merry Christmas"),
            description=web.get("description", "Unwrap the gifts hidden in a Christmas tree made just for you."),
        )

    @app.get("/")
    def tree() -> str:
        return page("xmas-tree.html")

    @app.get("/share.png")
    def share_image() -> Response:
        return send_file(ROOT / "asset" / "share.png", mimetype="image/png")

    @app.get("/admin")
    def admin() -> str:
        return page("admin.html")

    def body() -> dict[str, object]:
        value = request.get_json()
        if not isinstance(value, dict):
            abort(400)
        return value

    def login(role: str) -> Response:
        password = body().get("password")
        if not isinstance(password, str):
            abort(400)
        try:
            supplied = password_digest(password)
        except UnicodeEncodeError:
            abort(400)
        key = (role, request.remote_addr)
        with lock:
            now = time.monotonic()
            # Access may have been switched off while reading the login request.
            if role == "user" and not enabled:
                abort(403)
            for client, (_, until) in list(failures.items()):
                if until <= now:
                    del failures[client]
            attempts, until = failures.get(key, (0, now + 60))
            if attempts >= 10:
                abort(429)
            if not hmac.compare_digest(supplied, digests[role]):
                failures[key] = (attempts + 1, until)
                abort(401)
            failures.pop(key, None)
            tokens = sessions[role]
            for token, expiry in list(tokens.items()):
                if expiry <= now:
                    del tokens[token]
            token = f"{uuid.uuid4()}.{secrets.randbits(64):016x}"
            tokens[token] = now + TOKEN_LIFETIME
            return jsonify(token=token)

    @guest_api.post("/login")
    def user_login() -> Response:
        return login("user")

    @app.post("/api/admin/login")
    def admin_login() -> Response:
        return login("admin")

    def authorize(role: str) -> None:
        auth = request.authorization
        if not auth or auth.type != "bearer" or not auth.token:
            abort(401)
        if sessions[role].get(auth.token, 0) <= time.monotonic():
            abort(401)
        if role == "user" and not enabled:
            abort(403)

    @app.route("/api/admin/state", methods=["GET", "PUT"])
    def state() -> Response:
        nonlocal enabled
        with lock:
            authorize("admin")
            if request.method == "PUT":
                change = body().get("enabled")
                if not isinstance(change, bool):
                    abort(400)
                enabled = change
                if not enabled:
                    sessions["user"].clear()
            return jsonify(enabled=enabled, nonce=nonce)

    @app.post("/api/admin/nonce")
    def rotate_nonce() -> Response:
        nonlocal nonce
        with lock:
            authorize("admin")
            nonce = new_nonce()
            return jsonify(enabled=enabled, nonce=nonce)

    @guest_api.get("/nonce")
    def user_nonce() -> Response:
        with lock:
            authorize("user")
            return jsonify(nonce=nonce)

    @guest_api.get("/gifts")
    def user_gifts() -> Response:
        with lock:
            authorize("user")
            return jsonify(nonce=nonce, gifts=gifts)

    app.register_blueprint(guest_api)
    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("config", nargs="?", type=Path, help="Path to config.json or config.jsonc")
    path = parser.parse_args().config or ROOT / "config.json"
    if not path.exists() and path == ROOT / "config.json":
        path = ROOT / "config.jsonc"
    try:
        app = create_app(path)
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(f"Cannot load {path}: {error}")
    if app.debug:
        app.run(port=app.config["PORT"], use_reloader=True, use_debugger=False, extra_files=[str(path)])
    else:
        serve(app, host="0.0.0.0", port=app.config["PORT"], max_request_body_size=16384)
