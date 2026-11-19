"""Jarvis license server: accounts, signed-in devices and an admin page.

Only account data lives here: usernames, password hashes, which devices are signed in and
when they last checked in. Nothing a user says to Jarvis, and none of their API keys, ever
reaches this server.

Jarvis signs in once per device (POST /api/v1/login), then checks in at start and every few
minutes (POST /api/v1/check). Disabling or deleting a user, or signing out one of their
devices, takes effect at that device's next check-in.

Configuration (environment variables):
  ADMIN_USERNAME       admin login name (default "admin")
  ADMIN_PASSWORD_HASH  from `python manage.py hash-password`; admin login is off without it
  SECRET_KEY           signs the admin's login cookie; set a long random value
  LICENSE_DB           SQLite file (default: license.db next to this file)
  CHECK_INTERVAL_S     how often Jarvis checks in, in seconds (default 300)
  BACKUP_CONNECTION_STRING  Azure Storage connection string: keep the database in Blob Storage
                       (needed on App Service, whose disk is wiped on restart)
  BACKUP_CONTAINER / BACKUP_BLOB  where in that storage account (default license / license.db)
  DATABASE_URL         postgresql://... (e.g. Supabase's session pooler string): use Postgres
                       instead of a SQLite file; wins over LICENSE_DB (used on Render)
  DATABASE_SCHEMA      Postgres schema for the tables (default jarvis_license)
  CLIENT_IP_HEADER     header the host's front end puts the caller's IP in (default: Azure's
                       X-Forwarded-For handling)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

log = logging.getLogger("license_server")

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
ADMIN_COOKIE = "jl_admin"
ADMIN_SESSION_S = 8 * 3600

MESSAGES = {
    "invalid_credentials": "Wrong username or password.",
    "account_disabled": "This account has been disabled by the administrator.",
    "account_expired": "This account has expired. Ask the administrator to extend it.",
    "device_limit": ("This account is already signed in on as many devices as it is allowed. "
                     "Ask the administrator to sign out one of them."),
    "invalid_token": "This device is no longer signed in (the account may have been removed). Sign in again.",
    "session_revoked": "The administrator signed this device out. Sign in again.",
    "too_many_attempts": "Too many failed sign-in attempts. Try again in 15 minutes.",
}


# -- passwords and tokens ------------------------------------------------------------

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str) -> str:
    """scrypt, stored as scrypt:n:r:p:salt:hash (no '$', so it is safe in env vars and shells)."""
    salt = secrets.token_bytes(16)
    n, r, p = 2 ** 14, 8, 1
    digest = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt:{n}:{r}:{p}:{_b64(salt)}:{_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split(":")
        if algo != "scrypt":
            return False
        expected = _unb64(digest)
        got = hashlib.scrypt(password.encode(), salt=_unb64(salt), n=int(n), r=int(r), p=int(p),
                             dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, expected)


# Checked when the username doesn't exist, so a wrong username takes as long as a wrong password.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_password() -> str:
    """Easy to read out or type: three groups of four, no look-alike characters."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3))


# -- time ------------------------------------------------------------------------------

def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_in(days: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ago(iso: str | None) -> str:
    if not iso:
        return "never"
    then = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    seconds = (datetime.now(timezone.utc) - then).total_seconds()
    if seconds < 0:
        return "in " + ago_span(-seconds)
    return ago_span(seconds) + " ago"


def ago_span(seconds: float) -> str:
    if seconds < 90:
        return "a minute" if seconds >= 45 else "seconds"
    if seconds < 5400:
        return f"{round(seconds / 60)} min"
    if seconds < 36 * 3600:
        return f"{round(seconds / 3600)} h"
    return f"{round(seconds / 86400)} days"


# -- login throttling ------------------------------------------------------------------

class Throttle:
    """At most `limit` failed attempts per key (an IP address or a username) in `window_s`."""

    def __init__(self, limit: int = 10, window_s: float = 900):
        self.limit = limit
        self.window_s = window_s
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def blocked(self, *keys: str) -> bool:
        cutoff = time.monotonic() - self.window_s
        with self._lock:
            for key in keys:
                recent = [t for t in self._fails.get(key, []) if t > cutoff]
                self._fails[key] = recent
                if len(recent) >= self.limit:
                    return True
        return False

    def fail(self, *keys: str) -> None:
        with self._lock:
            for key in keys:
                self._fails.setdefault(key, []).append(time.monotonic())

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


# -- database --------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    pw_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    max_devices INTEGER NOT NULL DEFAULT 2,
    expires_at TEXT,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_seen TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    device_id TEXT NOT NULL,
    device_name TEXT NOT NULL DEFAULT '',
    app_version TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""


class BlobBackup:
    """Keeps a copy of the database file in Azure Blob Storage. The free App Service plan's disk
    doesn't survive restarts, so the server restores this copy when it starts and saves it
    after changes. The file is a few KB."""

    def __init__(self, connection_string: str, container: str = "license", blob: str = "license.db"):
        from azure.storage.blob import BlobClient

        self.client = BlobClient.from_connection_string(connection_string, container, blob)

    def restore(self, path: Path) -> bool:
        from azure.core.exceptions import ResourceNotFoundError

        try:
            data = self.client.download_blob().readall()
        except ResourceNotFoundError:
            return False
        tmp = path.with_suffix(".restore")
        tmp.write_bytes(data)
        tmp.replace(path)
        return True

    def save(self, path: Path) -> None:
        with path.open("rb") as f:
            self.client.upload_blob(f, overwrite=True)


def backup_from_env() -> Any:
    if os.environ.get("BACKUP_CONNECTION_STRING"):
        return BlobBackup(os.environ["BACKUP_CONNECTION_STRING"], os.environ.get("BACKUP_CONTAINER", "license"),
                          os.environ.get("BACKUP_BLOB", "license.db"))
    return None


# Postgres (e.g. a free Supabase project). Same tables; usernames are kept unique ignoring case
# with an index on lower(username), which is what SQLite's COLLATE NOCASE does above. Row level
# security is switched on with no policies, so Supabase's public API keys can't read these tables
# even if someone exposes the schema; the server connects as the owner and isn't affected.
PG_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    username TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    max_devices INTEGER NOT NULL DEFAULT 2,
    expires_at TEXT,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_seen TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS users_username_ci ON users (lower(username));
CREATE TABLE IF NOT EXISTS sessions (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    device_id TEXT NOT NULL,
    device_name TEXT NOT NULL DEFAULT '',
    app_version TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS audit (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit ENABLE ROW LEVEL SECURITY
"""
SCHEMA_NAME_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


class Row:
    """A result row readable by column name or position, like sqlite3.Row."""

    __slots__ = ("_names", "_values")

    def __init__(self, names: list[str], values: Any):
        self._names = names
        self._values = tuple(values)

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, (int, slice)):
            return self._values[key]
        try:
            return self._values[self._names.index(key)]
        except ValueError:
            raise IndexError(f"No item with that key: {key}") from None

    def keys(self) -> list[str]:
        return list(self._names)

    def __iter__(self) -> Iterator[Any]:
        return iter(self._values)

    def __len__(self) -> int:
        return len(self._values)


def _pg_rows(cursor: Any) -> Any:
    names = [column.name for column in cursor.description or ()]
    return lambda values: Row(names, values)


class _PgConnection:
    """Lets the route code keep SQLite's `?` placeholders."""

    def __init__(self, conn: Any):
        self._conn = conn

    def execute(self, sql: str, params: Any = ()) -> Any:
        if params:
            return self._conn.execute(sql.replace("%", "%%").replace("?", "%s"), tuple(params))
        return self._conn.execute(sql)


class PostgresDatabase:
    """The same interface as Database, on Postgres. One connection kept open and shared behind
    one lock (the server runs a single worker); it is re-opened if the link has dropped."""

    def __init__(self, url: str, schema: str = "jarvis_license"):
        if not SCHEMA_NAME_RE.match(schema):
            raise ValueError(f"DATABASE_SCHEMA must be a plain lowercase name, not {schema!r}")
        self.url = url
        self.schema = schema
        self._lock = threading.Lock()
        self._conn: Any = None
        with self.tx() as conn:
            conn.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
            conn.execute(f'SET LOCAL search_path TO "{schema}"')
            for statement in filter(str.strip, PG_SCHEMA.split(";")):
                conn.execute(statement)
            users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        print(f"license_server: database postgres schema {schema} ({users} users)", flush=True)

    def _connect(self) -> Any:
        import psycopg

        # prepare_threshold=None: no server-side prepared statements, which connection poolers
        # (Supabase's included) don't always carry between connections.
        conn = psycopg.connect(self.url, connect_timeout=20, prepare_threshold=None, row_factory=_pg_rows)
        conn.execute(f'SET search_path TO "{self.schema}"')
        conn.commit()
        return conn

    def _drop(self) -> None:
        try:
            if self._conn is not None:
                self._conn.close()
        except Exception:
            pass
        self._conn = None

    def _live_connection(self) -> Any:
        import psycopg

        if self._conn is not None and not self._conn.closed:
            try:
                self._conn.execute("SELECT 1")
                return self._conn
            except psycopg.Error:
                log.warning("Database connection dropped; reconnecting")
                self._drop()
        self._conn = self._connect()
        return self._conn

    def flush(self) -> None:
        pass                                     # every change is committed straight to the server

    @contextmanager
    def tx(self, durable: bool = True) -> Iterator[Any]:
        with self._lock:
            conn = self._live_connection()
            try:
                yield _PgConnection(conn)
            except BaseException:
                try:
                    conn.rollback()
                except Exception:
                    self._drop()
                raise
            try:
                conn.commit()
            except Exception:
                self._drop()
                raise


def open_database(target: str | Path | None, backup: Any = None, schema: str | None = None) -> Any:
    """A postgres:// URL (DATABASE_URL) gets Postgres; anything else is a SQLite file."""
    target = str(target or os.environ.get("DATABASE_URL") or os.environ.get("LICENSE_DB")
                 or Path(__file__).with_name("license.db"))
    if target.startswith(("postgres://", "postgresql://")):
        return PostgresDatabase(target, schema or os.environ.get("DATABASE_SCHEMA") or "jarvis_license")
    return Database(Path(target), backup if backup is not None else backup_from_env())


class Database:
    """One connection per operation, all behind one lock (the server runs a single worker).

    With a backup, a change is copied to it right after it commits - except check-ins, which
    only move "last seen" times: those are copied at most once a minute."""

    def __init__(self, path: Path, backup: Any = None, flush_every_s: float = 60):
        self.path = path
        self.backup = backup
        self._lock = threading.Lock()
        self._dirty = False
        path.parent.mkdir(parents=True, exist_ok=True)
        restored = False
        if backup is not None:
            restored = backup.restore(path)     # fail loudly: starting empty would lose every account
        conn = sqlite3.connect(path, timeout=15)
        try:
            conn.executescript(SCHEMA)
            users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        finally:
            conn.close()
        source = "restored from backup" if restored else ("new; backed up" if backup else "no backup")
        print(f"license_server: database {path.resolve()} ({users} users, {source})", flush=True)
        if backup is not None:
            threading.Thread(target=self._flusher, args=(flush_every_s,), name="backup", daemon=True).start()

    def _save_locked(self) -> None:
        try:
            self.backup.save(self.path)
            self._dirty = False
        except Exception:
            self._dirty = True
            log.exception("Saving the database backup failed; will retry")

    def _flusher(self, every_s: float) -> None:
        while True:
            time.sleep(every_s)
            if self._dirty:
                with self._lock:
                    self._save_locked()

    def flush(self) -> None:
        if self.backup is not None and self._dirty:
            with self._lock:
                self._save_locked()

    @contextmanager
    def tx(self, durable: bool = True) -> Iterator[sqlite3.Connection]:
        """durable=False: a change that may wait up to a minute for the backup (check-ins)."""
        with self._lock:
            conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA foreign_keys = ON")
                conn.execute("BEGIN IMMEDIATE")
                try:
                    yield conn
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                changed = conn.total_changes > 0
                conn.execute("COMMIT")
            finally:
                conn.close()
            if self.backup is not None and changed:
                if durable:
                    self._save_locked()
                else:
                    self._dirty = True


def audit(conn: sqlite3.Connection, actor: str, action: str, detail: str = "") -> None:
    conn.execute("INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)",
                 (now_iso(), actor, action, detail[:300]))


def account_problem(user: sqlite3.Row) -> str | None:
    if not user["active"]:
        return "account_disabled"
    if user["expires_at"] and user["expires_at"] <= now_iso():
        return "account_expired"
    return None


def error(status: int, code: str) -> JSONResponse:
    return JSONResponse({"error": code, "message": MESSAGES.get(code, code)}, status_code=status)


def client_ip(request: Request) -> str:
    # A host whose front end puts the caller's address in a header of its own (and overwrites
    # any copy the caller sent), e.g. CLIENT_IP_HEADER=cf-connecting-ip behind Cloudflare.
    header = os.environ.get("CLIENT_IP_HEADER", "").strip().lower()
    if header and request.headers.get(header):
        return request.headers[header].strip()[:64]
    # Azure's front end appends the caller's address ("1.2.3.4:5678") to X-Forwarded-For;
    # earlier entries come from the caller and can be made up.
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        last = forwarded.split(",")[-1].strip()
        if last.count(":") == 1:     # IPv4 with a port
            last = last.split(":")[0]
        return last[:64]
    return request.client.host if request.client else "?"


# -- the API Jarvis talks to -----------------------------------------------------------

class LoginBody(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    device_id: str = Field(min_length=8, max_length=64)
    device_name: str = Field("", max_length=100)
    app_version: str = Field("", max_length=32)


class CheckBody(BaseModel):
    app_version: str = Field("", max_length=32)


def create_app(db_path: str | Path | None = None, *, secret_key: str | None = None,
               admin_username: str | None = None, admin_password_hash: str | None = None,
               check_interval_s: int | None = None, backup: Any = None,
               db_schema: str | None = None) -> FastAPI:
    db = open_database(db_path, backup, db_schema)
    secret = (secret_key or os.environ.get("SECRET_KEY") or "").encode()
    if not secret:
        log.warning("SECRET_KEY is not set: admin logins won't survive a restart")
        secret = secrets.token_bytes(32)
    admin_name = admin_username or os.environ.get("ADMIN_USERNAME") or "admin"
    admin_hash = admin_password_hash if admin_password_hash is not None else os.environ.get("ADMIN_PASSWORD_HASH", "")
    interval = int(check_interval_s or os.environ.get("CHECK_INTERVAL_S") or 300)
    throttle = Throttle()

    app = FastAPI(title="Jarvis license server", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db = db

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        return response

    @app.get("/healthz")
    def healthz() -> dict[str, bool]:
        return {"ok": True}

    @app.get("/admin/debug/ip")
    def debug_ip(request: Request) -> Response:      # TEMPORARY: find the host's client-IP header
        redirect = admin_required(request)
        if redirect:
            return redirect
        names = ["x-forwarded-for", "true-client-ip", "cf-connecting-ip", "x-real-ip", "forwarded"]
        return JSONResponse({"socket": request.client.host if request.client else None,
                             "client_ip": client_ip(request), **{n: request.headers.get(n) for n in names}})

    @app.get("/healthz/db")
    def healthz_db() -> dict[str, bool]:
        # Also touches the database: the daily keep-alive uses it, because a free Supabase
        # project that sees no activity for a week is paused.
        with db.tx(durable=False) as conn:
            conn.execute("SELECT COUNT(*) FROM users").fetchone()
        return {"ok": True}

    @app.post("/api/v1/login")
    def api_login(body: LoginBody, request: Request) -> Response:
        ip = client_ip(request)
        username = body.username.strip()
        keys = (f"ip:{ip}", f"user:{username.lower()}")
        if throttle.blocked(*keys):
            return error(429, "too_many_attempts")
        with db.tx() as conn:
            user = conn.execute("SELECT * FROM users WHERE lower(username) = lower(?)", (username,)).fetchone()
        if not verify_password(body.password, user["pw_hash"] if user else _DUMMY_HASH) or user is None:
            throttle.fail(*keys)
            if user is not None:
                with db.tx() as conn:
                    audit(conn, user["username"], "sign-in failed", f"wrong password from {ip}")
            return error(401, "invalid_credentials")
        throttle.reset(f"user:{username.lower()}")
        problem = account_problem(user)
        if problem:
            return error(403, problem)

        token = secrets.token_urlsafe(32)
        now = now_iso()
        with db.tx() as conn:
            others = conn.execute(
                "SELECT COUNT(*) FROM sessions WHERE user_id = ? AND revoked_at IS NULL AND device_id != ?",
                (user["id"], body.device_id)).fetchone()[0]
            if others >= user["max_devices"]:
                audit(conn, user["username"], "sign-in refused", f"device limit; {body.device_name} ({ip})")
                return error(409, "device_limit")
            # Signing in again on the same device replaces its old session.
            conn.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL",
                         (now, user["id"], body.device_id))
            conn.execute(
                "INSERT INTO sessions (user_id, token_hash, device_id, device_name, app_version, ip, created_at, last_seen)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (user["id"], token_hash(token), body.device_id, body.device_name, body.app_version, ip, now, now))
            conn.execute("UPDATE users SET last_seen = ? WHERE id = ?", (now, user["id"]))
            audit(conn, user["username"], "signed in", f"{body.device_name or 'unnamed device'} ({ip})")
        return JSONResponse({"token": token, "username": user["username"], "expires_at": user["expires_at"],
                             "check_interval_s": interval})

    def bearer(request: Request) -> str:
        header = request.headers.get("authorization", "")
        return header[7:].strip() if header.lower().startswith("bearer ") else ""

    @app.post("/api/v1/check")
    def api_check(request: Request, body: CheckBody | None = None) -> Response:
        token = bearer(request)
        if not token:
            return error(401, "invalid_token")
        now = now_iso()
        with db.tx(durable=False) as conn:
            row = conn.execute(
                "SELECT s.id AS sid, s.revoked_at, u.* FROM sessions s JOIN users u ON u.id = s.user_id"
                " WHERE s.token_hash = ?", (token_hash(token),)).fetchone()
            if row is None:
                return error(401, "invalid_token")
            if row["revoked_at"]:
                return error(401, "session_revoked")
            problem = account_problem(row)
            if problem:
                return error(403, problem)
            conn.execute("UPDATE sessions SET last_seen = ?, ip = ?, app_version = COALESCE(NULLIF(?, ''), app_version)"
                         " WHERE id = ?", (now, client_ip(request), body.app_version if body else "", row["sid"]))
            conn.execute("UPDATE users SET last_seen = ? WHERE id = ?", (now, row["id"]))
        return JSONResponse({"status": "active", "username": row["username"], "expires_at": row["expires_at"],
                             "check_interval_s": interval})

    @app.post("/api/v1/logout")
    def api_logout(request: Request) -> Response:
        token = bearer(request)
        if token:
            with db.tx() as conn:
                row = conn.execute("SELECT s.id, s.device_name, u.username FROM sessions s JOIN users u"
                                   " ON u.id = s.user_id WHERE s.token_hash = ? AND s.revoked_at IS NULL",
                                   (token_hash(token),)).fetchone()
                if row:
                    conn.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?", (now_iso(), row["id"]))
                    audit(conn, row["username"], "signed out", row["device_name"])
        return JSONResponse({"ok": True})

    # -- admin login -------------------------------------------------------------------

    def sign(payload: str) -> str:
        return _b64(hmac.new(secret, payload.encode(), hashlib.sha256).digest())

    def admin_cookie() -> str:
        payload = _b64(json.dumps({"u": admin_name, "exp": int(time.time()) + ADMIN_SESSION_S,
                                   "n": secrets.token_hex(8)}).encode())
        return f"{payload}.{sign(payload)}"

    def admin_of(request: Request) -> str | None:
        value = request.cookies.get(ADMIN_COOKIE, "")
        payload, _, sig = value.partition(".")
        if not payload or not hmac.compare_digest(sig, sign(payload)):
            return None
        try:
            data = json.loads(_unb64(payload))
        except ValueError:
            return None
        return data["u"] if data.get("exp", 0) > time.time() and data.get("u") == admin_name else None

    def csrf_of(request: Request) -> str:
        return sign("csrf:" + request.cookies.get(ADMIN_COOKIE, ""))

    def csrf_ok(request: Request, token: str) -> bool:
        return bool(token) and hmac.compare_digest(token, csrf_of(request))

    def is_https(request: Request) -> bool:
        return request.headers.get("x-forwarded-proto", request.url.scheme) == "https"

    @app.get("/")
    def root() -> Response:
        return RedirectResponse("/admin", status_code=303)

    @app.get("/admin/login")
    def admin_login_page(m: str = "") -> Response:
        note = {"bad": "Wrong username or password.", "locked": MESSAGES["too_many_attempts"],
                "off": "Admin sign-in is off: ADMIN_PASSWORD_HASH is not set on the server."}.get(m, "")
        return HTMLResponse(page("Sign in", f"""
<form method="post" action="/admin/login" class="card narrow">
  <h1>Jarvis admin</h1>
  {f'<p class="flash bad">{esc(note)}</p>' if note else ''}
  <label>Username <input name="username" autocomplete="username" required></label>
  <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
  <button>Sign in</button>
</form>"""))

    @app.post("/admin/login")
    def admin_login(request: Request, username: str = Form(""), password: str = Form("")) -> Response:
        if not admin_hash:
            return RedirectResponse("/admin/login?m=off", status_code=303)
        keys = (f"ip:{client_ip(request)}", "admin")
        if throttle.blocked(*keys):
            return RedirectResponse("/admin/login?m=locked", status_code=303)
        name_ok = hmac.compare_digest(username.strip().encode(), admin_name.encode())
        if not (verify_password(password, admin_hash) and name_ok):
            throttle.fail(*keys)
            with db.tx() as conn:
                audit(conn, "admin", "admin sign-in failed", client_ip(request))
            return RedirectResponse("/admin/login?m=bad", status_code=303)
        throttle.reset("admin")
        response = RedirectResponse("/admin", status_code=303)
        response.set_cookie(ADMIN_COOKIE, admin_cookie(), max_age=ADMIN_SESSION_S, httponly=True,
                            secure=is_https(request), samesite="strict", path="/")
        return response

    @app.post("/admin/logout")
    def admin_logout() -> Response:
        response = RedirectResponse("/admin/login", status_code=303)
        response.delete_cookie(ADMIN_COOKIE, path="/")
        return response

    # -- admin page --------------------------------------------------------------------

    def dashboard(request: Request, flash: str = "", flash_kind: str = "ok") -> HTMLResponse:
        csrf = csrf_of(request)
        with db.tx() as conn:
            users = conn.execute("SELECT * FROM users ORDER BY lower(username)").fetchall()
            sessions = conn.execute("SELECT * FROM sessions WHERE revoked_at IS NULL ORDER BY last_seen DESC").fetchall()
            events = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 60").fetchall()
        by_user: dict[int, list[sqlite3.Row]] = {}
        for s in sessions:
            by_user.setdefault(s["user_id"], []).append(s)

        def button(action: str, label: str, kind: str = "") -> str:
            return (f'<form method="post" action="{action}" class="inline"><input type="hidden" name="csrf" '
                    f'value="{csrf}"><button class="{kind}">{label}</button></form>')

        rows = []
        for u in users:
            problem = account_problem(u)
            status = {"account_disabled": '<span class="pill off">Disabled</span>',
                      "account_expired": '<span class="pill warn">Expired</span>'}.get(
                problem or "", '<span class="pill on">Active</span>')
            devices = by_user.get(u["id"], [])
            device_list = "".join(
                f'<li>{esc(s["device_name"] or "unnamed")} <span class="dim">· {esc(s["ip"])} · v{esc(s["app_version"] or "?")}'
                f' · checked in {ago(s["last_seen"])}</span> {button("/admin/sessions/%d/revoke" % s["id"], "Sign out", "small")}</li>'
                for s in devices) or '<li class="dim">No device signed in</li>'
            toggle = (button(f"/admin/users/{u['id']}/enable", "Enable") if not u["active"]
                      else button(f"/admin/users/{u['id']}/disable", "Disable", "warn"))
            expires = (f'{esc(u["expires_at"][:10])} <span class="dim">({ago(u["expires_at"])})</span>'
                       if u["expires_at"] else "never")
            rows.append(f"""
<tr>
  <td><strong>{esc(u["username"])}</strong><div class="dim">{esc(u["note"])}</div></td>
  <td>{status}</td>
  <td>{len(devices)} of {u["max_devices"]}<ul class="devices">{device_list}</ul></td>
  <td>{expires}</td>
  <td>{ago(u["last_seen"])}</td>
  <td class="actions">
    {toggle}
    {button(f"/admin/users/{u['id']}/signout", "Sign out all devices")}
    {button(f"/admin/users/{u['id']}/reset", "New password")}
    <form method="post" action="/admin/users/{u['id']}/expiry" class="inline">
      <input type="hidden" name="csrf" value="{csrf}">
      <input name="days" type="number" min="0" max="3650" placeholder="days" class="tiny" title="Days from today; 0 = never expires">
      <button>Set expiry</button>
    </form>
    <form method="post" action="/admin/users/{u['id']}/delete" class="inline">
      <input type="hidden" name="csrf" value="{csrf}">
      <input name="confirm" placeholder="type {esc(u['username'])}" class="small-input" title="Type the username to confirm">
      <button class="danger">Delete</button>
    </form>
  </td>
</tr>""")
        table = ("<table><thead><tr><th>User</th><th>Status</th><th>Devices</th><th>Expires</th><th>Last seen</th>"
                 "<th>Actions</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>") if rows else \
            '<p class="dim">No users yet. Create the first one above.</p>'
        log_rows = "".join(
            f'<tr><td class="dim">{ago(e["at"])}</td><td>{esc(e["actor"])}</td><td>{esc(e["action"])}</td>'
            f'<td class="dim">{esc(e["detail"])}</td></tr>' for e in events)
        body = f"""
<header><h1>Jarvis admin</h1>{button("/admin/logout", "Sign out")}</header>
{f'<div class="flash {flash_kind}">{flash}</div>' if flash else ''}
<section class="card">
  <h2>Add a user</h2>
  <form method="post" action="/admin/users" class="row">
    <input type="hidden" name="csrf" value="{csrf}">
    <label>Username <input name="username" required pattern="[A-Za-z0-9._-]{{3,32}}" title="3-32 letters, digits, . _ -"></label>
    <label>Devices <input name="max_devices" type="number" min="1" max="20" value="2" class="tiny"></label>
    <label>Expires in (days) <input name="days" type="number" min="0" max="3650" placeholder="never" class="tiny"></label>
    <label class="grow">Note <input name="note" maxlength="120" placeholder="e.g. Anita's laptop"></label>
    <button>Create</button>
  </form>
  <p class="dim">A password is generated and shown once. Send it to the person privately.</p>
</section>
<section class="card"><h2>Users</h2>{table}</section>
<section class="card"><h2>Recent activity</h2><table class="log">{log_rows}</table></section>"""
        return HTMLResponse(page("Admin", body))

    def admin_required(request: Request) -> Response | None:
        if admin_of(request) is None:
            return RedirectResponse("/admin/login", status_code=303)
        return None

    def admin_post(request: Request, csrf: str) -> Response | None:
        if admin_of(request) is None:
            return RedirectResponse("/admin/login", status_code=303)
        if not csrf_ok(request, csrf):
            return HTMLResponse(page("Error", '<p class="flash bad">The form expired. Go back and reload the page.</p>'),
                                status_code=403)
        return None

    def done(code: str) -> Response:
        return RedirectResponse(f"/admin?m={code}", status_code=303)

    notices = {
        "disabled": "User disabled. Their devices stop working at the next check-in (within minutes).",
        "enabled": "User enabled.",
        "signedout": "Devices signed out. They must sign in again with the password.",
        "deleted": "User deleted. Their devices stop working at the next check-in.",
        "expiry": "Expiry updated.",
        "noconfirm": "Not deleted: type the username exactly to confirm.",
        "missing": "That user no longer exists.",
    }

    @app.get("/admin")
    def admin_home(request: Request, m: str = "") -> Response:
        redirect = admin_required(request)
        if redirect:
            return redirect
        return dashboard(request, esc(notices.get(m, "")), "bad" if m in ("noconfirm", "missing") else "ok")

    @app.post("/admin/users")
    def create_user(request: Request, csrf: str = Form(""), username: str = Form(""), max_devices: int = Form(2),
                    days: str = Form(""), note: str = Form("")) -> Response:
        redirect = admin_post(request, csrf)
        if redirect:
            return redirect
        username = username.strip()
        if not USERNAME_RE.match(username):
            return dashboard(request, "Usernames are 3-32 letters, digits, dots, dashes or underscores.", "bad")
        expires = iso_in(int(days)) if days.strip().isdigit() and int(days) > 0 else None
        password = new_password()
        with db.tx() as conn:
            taken = conn.execute("SELECT 1 FROM users WHERE lower(username) = lower(?)", (username,)).fetchone()
            if not taken:
                conn.execute("INSERT INTO users (username, pw_hash, max_devices, expires_at, note, created_at)"
                             " VALUES (?, ?, ?, ?, ?, ?)",
                             (username, hash_password(password), max(1, min(20, max_devices)), expires,
                              note.strip()[:120], now_iso()))
                audit(conn, "admin", "created user", username)
        # dashboard() opens its own transaction, so it must run after this one has finished
        # (calling it inside would wait forever on the database lock and hang the server).
        if taken:
            return dashboard(request, f"A user named {esc(username)} already exists.", "bad")
        return dashboard(request, password_notice(username, password))

    def user_or_none(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row | None:
        return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    @app.post("/admin/users/{user_id}/disable")
    def disable_user(user_id: int, request: Request, csrf: str = Form("")) -> Response:
        return set_active(user_id, request, csrf, False)

    @app.post("/admin/users/{user_id}/enable")
    def enable_user(user_id: int, request: Request, csrf: str = Form("")) -> Response:
        return set_active(user_id, request, csrf, True)

    def set_active(user_id: int, request: Request, csrf: str, active: bool) -> Response:
        redirect = admin_post(request, csrf)
        if redirect:
            return redirect
        with db.tx() as conn:
            user = user_or_none(conn, user_id)
            if user is None:
                return done("missing")
            conn.execute("UPDATE users SET active = ? WHERE id = ?", (int(active), user_id))
            audit(conn, "admin", "enabled user" if active else "disabled user", user["username"])
        return done("enabled" if active else "disabled")

    @app.post("/admin/users/{user_id}/signout")
    def sign_out_user(user_id: int, request: Request, csrf: str = Form("")) -> Response:
        redirect = admin_post(request, csrf)
        if redirect:
            return redirect
        with db.tx() as conn:
            user = user_or_none(conn, user_id)
            if user is None:
                return done("missing")
            conn.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                         (now_iso(), user_id))
            audit(conn, "admin", "signed out all devices", user["username"])
        return done("signedout")

    @app.post("/admin/users/{user_id}/reset")
    def reset_password(user_id: int, request: Request, csrf: str = Form("")) -> Response:
        redirect = admin_post(request, csrf)
        if redirect:
            return redirect
        password = new_password()
        with db.tx() as conn:
            user = user_or_none(conn, user_id)
            if user is None:
                return done("missing")
            conn.execute("UPDATE users SET pw_hash = ? WHERE id = ?", (hash_password(password), user_id))
            conn.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                         (now_iso(), user_id))
            audit(conn, "admin", "reset password (devices signed out)", user["username"])
        return dashboard(request, password_notice(user["username"], password)
                         + " Their devices were signed out and need the new password.")

    @app.post("/admin/users/{user_id}/expiry")
    def set_expiry(user_id: int, request: Request, csrf: str = Form(""), days: str = Form("")) -> Response:
        redirect = admin_post(request, csrf)
        if redirect:
            return redirect
        expires = iso_in(int(days)) if days.strip().isdigit() and int(days) > 0 else None
        with db.tx() as conn:
            user = user_or_none(conn, user_id)
            if user is None:
                return done("missing")
            conn.execute("UPDATE users SET expires_at = ? WHERE id = ?", (expires, user_id))
            audit(conn, "admin", "set expiry", f"{user['username']}: {expires[:10] if expires else 'never'}")
        return done("expiry")

    @app.post("/admin/users/{user_id}/delete")
    def delete_user(user_id: int, request: Request, csrf: str = Form(""), confirm: str = Form("")) -> Response:
        redirect = admin_post(request, csrf)
        if redirect:
            return redirect
        with db.tx() as conn:
            user = user_or_none(conn, user_id)
            if user is None:
                return done("missing")
            if confirm.strip().lower() != user["username"].lower():
                return done("noconfirm")
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            audit(conn, "admin", "deleted user", user["username"])
        return done("deleted")

    @app.post("/admin/sessions/{session_id}/revoke")
    def revoke_session(session_id: int, request: Request, csrf: str = Form("")) -> Response:
        redirect = admin_post(request, csrf)
        if redirect:
            return redirect
        with db.tx() as conn:
            row = conn.execute("SELECT s.device_name, u.username FROM sessions s JOIN users u ON u.id = s.user_id"
                               " WHERE s.id = ?", (session_id,)).fetchone()
            if row is None:
                return done("missing")
            conn.execute("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", (now_iso(), session_id))
            audit(conn, "admin", "signed out device", f"{row['username']}: {row['device_name']}")
        return done("signedout")

    return app


def password_notice(username: str, password: str) -> str:
    return (f"Password for <strong>{esc(username)}</strong>: <code class=\"secret\">{esc(password)}</code> "
            "Copy it now. It is not stored and won't be shown again.")


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>{esc(title)} · Jarvis admin</title>
<style>
:root {{ --bg:#f6f7f9; --card:#fff; --text:#1d2330; --dim:#6b7280; --line:#e3e6eb; --accent:#2457d6;
        --ok:#e6f4ea; --okt:#1e6b34; --bad:#fdecea; --badt:#a3271b; --warn:#fff4e0; --warnt:#8a5300; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#14161b; --card:#1d2027; --text:#e7e9ee; --dim:#9aa1ad;
        --line:#2e323b; --accent:#7aa2ff; --ok:#16301f; --okt:#8fd6a5; --bad:#3a1b18; --badt:#f3a59c;
        --warn:#352813; --warnt:#f0c27a; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:24px 16px; background:var(--bg); color:var(--text);
        font:14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; }}
header {{ display:flex; justify-content:space-between; align-items:center; max-width:1200px; margin:0 auto 16px; }}
h1 {{ font-size:20px; margin:0 0 12px; }} header h1 {{ margin:0; }} h2 {{ font-size:16px; margin:0 0 12px; }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:16px;
         max-width:1200px; margin:0 auto 16px; overflow-x:auto; }}
.narrow {{ max-width:360px; margin-top:10vh; }}
.narrow label {{ display:block; margin-bottom:10px; }} .narrow input {{ width:100%; margin-top:4px; }}
input {{ font:inherit; padding:6px 8px; border:1px solid var(--line); border-radius:6px; background:var(--bg); color:var(--text); }}
button {{ font:inherit; padding:6px 10px; border:1px solid var(--line); border-radius:6px; background:var(--card);
          color:var(--text); cursor:pointer; }}
button:hover {{ border-color:var(--accent); }}
.narrow button, .row > button {{ background:var(--accent); color:#fff; border-color:var(--accent); }}
button.warn {{ color:var(--warnt); }} button.danger {{ color:var(--badt); }} button.small {{ padding:1px 6px; font-size:12px; }}
.row {{ display:flex; flex-wrap:wrap; gap:10px; align-items:flex-end; }}
.row label {{ display:flex; flex-direction:column; gap:4px; }} .grow {{ flex:1; min-width:180px; }}
.tiny {{ width:80px; }} .small-input {{ width:110px; }}
table {{ width:100%; border-collapse:collapse; }}
th, td {{ text-align:left; padding:8px 6px; border-top:1px solid var(--line); vertical-align:top; }}
th {{ color:var(--dim); font-weight:600; border-top:none; }}
.actions {{ min-width:330px; }} .inline {{ display:inline-flex; gap:4px; margin:0 4px 6px 0; }}
.devices {{ margin:6px 0 0; padding-left:16px; }}
.dim {{ color:var(--dim); font-size:12px; }}
.pill {{ padding:2px 8px; border-radius:99px; font-size:12px; }}
.pill.on {{ background:var(--ok); color:var(--okt); }} .pill.off {{ background:var(--bad); color:var(--badt); }}
.pill.warn {{ background:var(--warn); color:var(--warnt); }}
.flash {{ max-width:1200px; margin:0 auto 16px; padding:10px 14px; border-radius:8px; }}
.flash.ok {{ background:var(--ok); color:var(--okt); }} .flash.bad {{ background:var(--bad); color:var(--badt); }}
code.secret {{ font-size:16px; padding:2px 6px; background:var(--card); border-radius:4px; user-select:all; }}
.log td {{ padding:4px 6px; }}
</style></head><body>{body}</body></html>"""


app = create_app() if os.environ.get("LICENSE_SERVER_NO_APP") != "1" else None
