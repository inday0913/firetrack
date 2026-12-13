#!/usr/bin/env python3
"""FIRETRACK local development API. Production use requires a security review and HTTPS."""

from __future__ import annotations

import argparse
import base64
import binascii
from contextlib import contextmanager
import getpass
import hashlib
import hmac
import json
import logging
import math
import mimetypes
import os
import re
import secrets
import sqlite3
import sys
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator
from urllib.parse import parse_qs, quote, unquote, urlsplit


ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("FIRETRACK_DB", ROOT / "data" / "firetrack.sqlite3"))
UPLOAD_DIR = Path(os.environ.get("FIRETRACK_UPLOAD_DIR", ROOT / "data" / "uploads"))
HOST = os.environ.get("FIRETRACK_HOST", "127.0.0.1")
PORT = int(os.environ.get("FIRETRACK_PORT", "8000"))
MAX_BODY = 12 * 1024 * 1024
MAX_EVIDENCE = 8 * 1024 * 1024
MAX_FILES = 4
SESSION_HOURS = 8
STATUSES = ("Submitted", "Under Verification", "Verified", "Responding", "Resolved", "Rejected")
ROLES = ("system_admin", "emergency_personnel", "authorized_verifier")
EVIDENCE_TYPES = {
    "image/jpeg": (".jpg", ".jpeg"),
    "image/png": (".png",),
    "image/webp": (".webp",),
    "video/mp4": (".mp4",),
    "video/webm": (".webm",),
}
STATIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/styles.css": "styles.css",
    "/app.js": "app.js",
    "/config.js": "config.js",
    "/manifest.json": "manifest.json",
    "/service-worker.js": "service-worker.js",
    "/offline.html": "offline.html",
    "/assets/icon.svg": "assets/icon.svg",
}
LOGIN_ATTEMPTS: dict[str, deque[float]] = defaultdict(deque)
REPORT_ATTEMPTS: dict[str, deque[float]] = defaultdict(deque)
TRACK_ATTEMPTS: dict[str, deque[float]] = defaultdict(deque)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


class ApiError(Exception):
    def __init__(self, status: HTTPStatus, message: str):
        super().__init__(message)
        self.status = status


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_timestamp(value: object, field: str) -> str:
    if not isinstance(value, str) or len(value) > 40:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{field} must be a valid timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{field} must be a valid timestamp.") from exc
    if parsed.tzinfo is None:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{field} must include a time zone.")
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@contextmanager
def database() -> Iterator[sqlite3.Connection]:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize_database() -> None:
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    with database() as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS admins (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('system_admin', 'emergency_personnel', 'authorized_verifier')),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL REFERENCES admins(username) ON DELETE CASCADE,
                csrf_token TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reference TEXT NOT NULL UNIQUE,
                idempotency_key TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                fire_type TEXT NOT NULL,
                description TEXT NOT NULL,
                address TEXT NOT NULL,
                landmark TEXT NOT NULL DEFAULT '',
                contact TEXT NOT NULL DEFAULT '',
                latitude REAL,
                longitude REAL,
                accuracy_m REAL,
                captured_at TEXT NOT NULL,
                submitted_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Submitted',
                reject_reason TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS evidence (
                id TEXT PRIMARY KEY,
                report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
                filename TEXT NOT NULL,
                media_type TEXT NOT NULL,
                size INTEGER NOT NULL,
                storage_name TEXT NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                reference TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS reports_status_updated ON reports(status, updated_at);
            CREATE INDEX IF NOT EXISTS audit_created ON audit_log(created_at);
            """
        )


def password_digest(password: str, salt: bytes | None = None) -> str:
    actual_salt = salt or secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), actual_salt, 310_000)
    return f"pbkdf2_sha256$310000${actual_salt.hex()}${derived.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, rounds, salt_hex, digest_hex = stored.split("$", 3)
        if algorithm != "pbkdf2_sha256" or int(rounds) != 310_000:
            return False
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def create_admin(username: str, password: str, role: str) -> None:
    normalized = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,79}", normalized):
        raise ValueError("Username must be 3–80 characters using letters, numbers, dots, underscores or hyphens.")
    if role not in ROLES:
        raise ValueError(f"Role must be one of: {', '.join(ROLES)}.")
    if len(password) < 14 or len(password) > 256:
        raise ValueError("Password must be 14–256 characters long.")
    initialize_database()
    with database() as connection:
        connection.execute(
            "INSERT INTO admins(username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (normalized, password_digest(password), role, utc_now()),
        )


def check_rate_limit(buckets: dict[str, deque[float]], key: str, limit: int, period: int) -> None:
    now = time.monotonic()
    attempts = buckets[key]
    while attempts and now - attempts[0] > period:
        attempts.popleft()
    if len(attempts) >= limit:
        raise ApiError(HTTPStatus.TOO_MANY_REQUESTS, "Too many requests. Wait a few minutes and try again.")
    attempts.append(now)


def validate_evidence(item: object) -> tuple[str, str, bytes]:
    if not isinstance(item, dict):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Evidence must be a file object.")
    filename = item.get("name")
    media_type = item.get("type")
    data_uri = item.get("data")
    if not isinstance(filename, str) or not isinstance(media_type, str) or not isinstance(data_uri, str):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Evidence is missing its file name, type, or data.")
    filename = filename.replace("\\", "/").split("/")[-1].strip()
    filename = re.sub(r"[^A-Za-z0-9._ -]", "_", filename)[:120]
    if not filename or media_type not in EVIDENCE_TYPES or not filename.lower().endswith(EVIDENCE_TYPES[media_type]):
        raise ApiError(HTTPStatus.BAD_REQUEST, "Evidence file type or filename is not allowed.")
    prefix = f"data:{media_type};base64,"
    if not data_uri.startswith(prefix) or len(data_uri) > (MAX_EVIDENCE * 4 // 3) + 256:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Evidence data is invalid or exceeds the file size limit.")
    try:
        content = base64.b64decode(data_uri[len(prefix):], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Evidence data is invalid.") from exc
    if not content or len(content) > MAX_EVIDENCE:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Each evidence file must be between 1 byte and 8 MB.")
    valid_signature = (
        (media_type == "image/jpeg" and content.startswith(b"\xff\xd8\xff"))
        or (media_type == "image/png" and content.startswith(b"\x89PNG\r\n\x1a\n"))
        or (media_type == "image/webp" and len(content) >= 12 and content[:4] == b"RIFF" and content[8:12] == b"WEBP")
        or (media_type == "video/mp4" and len(content) >= 12 and content[4:8] == b"ftyp")
        or (media_type == "video/webm" and content.startswith(b"\x1a\x45\xdf\xa3"))
    )
    if not valid_signature:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Evidence content does not match the selected file type.")
    return filename, media_type, content


def report_public(row: sqlite3.Row) -> dict[str, object]:
    return {
        "reference": row["reference"],
        "title": row["title"],
        "status": row["status"],
        "submitted_at": row["submitted_at"],
        "updated_at": row["updated_at"],
    }


def report_tracking(row: sqlite3.Row) -> dict[str, object]:
    return {
        "reference": row["reference"],
        "status": row["status"],
        "submitted_at": row["submitted_at"],
        "updated_at": row["updated_at"],
    }


def report_map(row: sqlite3.Row) -> dict[str, object]:
    return {
        **report_public(row),
        "address": row["address"],
        "latitude": row["latitude"],
        "longitude": row["longitude"],
    }


def report_private(connection: sqlite3.Connection, row: sqlite3.Row) -> dict[str, object]:
    evidence = connection.execute(
        "SELECT id, filename, media_type, size FROM evidence WHERE report_id = ? ORDER BY rowid",
        (row["id"],),
    ).fetchall()
    return {
        **report_map(row),
        "fire_type": row["fire_type"],
        "description": row["description"],
        "landmark": row["landmark"],
        "contact": row["contact"],
        "accuracy_m": row["accuracy_m"],
        "captured_at": row["captured_at"],
        "reject_reason": row["reject_reason"],
        "evidence": [dict(item) for item in evidence],
    }


def duplicate_count(connection: sqlite3.Connection, latitude: float | None, longitude: float | None, exclude_id: int | None = None) -> int:
    if latitude is None or longitude is None:
        return 0
    after = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds").replace("+00:00", "Z")
    rows = connection.execute(
        "SELECT id, latitude, longitude FROM reports WHERE latitude IS NOT NULL AND submitted_at >= ?",
        (after,),
    ).fetchall()
    nearby = 0
    for row in rows:
        if row["id"] == exclude_id:
            continue
        lat_delta = (row["latitude"] - latitude) * 111_000
        lon_delta = (row["longitude"] - longitude) * 111_000 * max(0.1, abs(math.cos(math.radians(latitude))))
        if (lat_delta * lat_delta + lon_delta * lon_delta) ** 0.5 <= 100:
            nearby += 1
    return nearby


class FiretrackHandler(BaseHTTPRequestHandler):
    server_version = "FIRETRACK/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:
        logging.info("%s - %s", self.address_string(), fmt % args)

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "geolocation=(self)")
        super().end_headers()

    def send_bytes(self, status: HTTPStatus, content: bytes, content_type: str, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, status: HTTPStatus, payload: dict[str, object], headers: dict[str, str] | None = None) -> None:
        content = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        self.send_bytes(status, content, "application/json; charset=utf-8", headers)

    def read_json(self) -> dict[str, object]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Invalid request length.") from exc
        if length <= 0 or length > MAX_BODY:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body is empty or exceeds 12 MB.")
        try:
            data = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Request body must be valid JSON.") from exc
        if not isinstance(data, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Request body must be a JSON object.")
        return data

    def check_origin(self) -> None:
        origin = self.headers.get("Origin")
        if not origin:
            return
        configured = os.environ.get("FIRETRACK_PUBLIC_ORIGIN")
        if configured and origin.rstrip("/") == configured.rstrip("/"):
            return
        if urlsplit(origin).netloc.lower() != self.headers.get("Host", "").lower():
            raise ApiError(HTTPStatus.FORBIDDEN, "Cross-origin requests are not allowed.")

    def client_ip(self) -> str:
        # Do not trust X-Forwarded-For in the local server.
        return self.client_address[0]

    def check_host(self) -> None:
        requested = self.headers.get("Host", "").lower()
        configured = {item.strip().lower() for item in os.environ.get("FIRETRACK_ALLOWED_HOSTS", "").split(",") if item.strip()}
        configured.update({"localhost", f"localhost:{PORT}", "127.0.0.1", f"127.0.0.1:{PORT}", "[::1]", f"[::1]:{PORT}"})
        if HOST not in ("0.0.0.0", "::", ""):
            configured.add(HOST.lower())
        if requested not in configured:
            raise ApiError(HTTPStatus.FORBIDDEN, "This host is not configured for FIRETRACK.")

    def session(self) -> tuple[sqlite3.Row, sqlite3.Row] | None:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        morsel = cookie.get("firetrack_session")
        if not morsel:
            return None
        token_hash = hashlib.sha256(morsel.value.encode("utf-8")).hexdigest()
        with database() as connection:
            row = connection.execute(
                "SELECT sessions.csrf_token, sessions.expires_at, admins.username, admins.role "
                "FROM sessions JOIN admins ON admins.username = sessions.username WHERE sessions.token_hash = ?",
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            if row["expires_at"] <= utc_now():
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                return None
            user = {"username": row["username"], "role": row["role"]}
            return row, user

    def require_user(self, roles: tuple[str, ...] | None = None) -> tuple[sqlite3.Row, dict[str, str]]:
        session = self.session()
        if not session:
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Sign in with an authorized account to continue.")
        session_row, user = session
        if roles and user["role"] not in roles:
            raise ApiError(HTTPStatus.FORBIDDEN, "Your account role cannot perform this action.")
        if self.command not in ("GET", "HEAD"):
            self.check_origin()
            token = self.headers.get("X-CSRF-Token", "")
            if not token or not hmac.compare_digest(token, session_row["csrf_token"]):
                raise ApiError(HTTPStatus.FORBIDDEN, "The request security token is invalid. Refresh and try again.")
        return session_row, user

    def do_GET(self) -> None:
        try:
            self.check_host()
            parsed = urlsplit(self.path)
            if parsed.path.startswith("/api/"):
                self.handle_api_get(parsed.path, parse_qs(parsed.query))
            else:
                self.serve_static(parsed.path)
        except ApiError as exc:
            self.send_json(exc.status, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            logging.exception("GET request failed")
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "The server could not complete the request."})

    def do_POST(self) -> None:
        try:
            self.check_host()
            self.check_origin()
            parsed = urlsplit(self.path)
            if not parsed.path.startswith("/api/"):
                raise ApiError(HTTPStatus.NOT_FOUND, "Endpoint not found.")
            if parsed.path == "/api/login":
                self.handle_login()
            elif parsed.path == "/api/logout":
                self.handle_logout()
            elif parsed.path == "/api/reports":
                self.handle_create_report()
            else:
                raise ApiError(HTTPStatus.NOT_FOUND, "Endpoint not found.")
        except ApiError as exc:
            self.send_json(exc.status, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            logging.exception("POST request failed")
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "The server could not complete the request."})

    def do_PATCH(self) -> None:
        try:
            self.check_host()
            self.check_origin()
            match = re.fullmatch(r"/api/reports/(FIRE-\d{4}-\d{4,})/status", urlsplit(self.path).path)
            if not match:
                raise ApiError(HTTPStatus.NOT_FOUND, "Endpoint not found.")
            self.handle_update_status(match.group(1))
        except ApiError as exc:
            self.send_json(exc.status, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            logging.exception("PATCH request failed")
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "The server could not complete the request."})

    def serve_static(self, requested_path: str) -> None:
        relative = STATIC_FILES.get(unquote(requested_path))
        if not relative:
            raise ApiError(HTTPStatus.NOT_FOUND, "Page not found.")
        file_path = (ROOT / relative).resolve()
        if ROOT not in file_path.parents and file_path != ROOT:
            raise ApiError(HTTPStatus.NOT_FOUND, "Page not found.")
        try:
            content = file_path.read_bytes()
        except OSError as exc:
            raise ApiError(HTTPStatus.NOT_FOUND, "Page not found.") from exc
        mime_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
        headers = {"Content-Security-Policy": "default-src 'self' https: data: blob:; script-src 'self' https://unpkg.com; style-src 'self' 'unsafe-inline' https://unpkg.com https://fonts.googleapis.com; img-src 'self' data: blob: https://unpkg.com https://*.tile.openstreetmap.org; connect-src 'self' https://nominatim.openstreetmap.org https://*.tile.openstreetmap.org; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"}
        self.send_bytes(HTTPStatus.OK, content, f"{mime_type}; charset=utf-8" if mime_type.startswith(("text/", "application/javascript", "application/json")) else mime_type, headers)

    def handle_api_get(self, path: str, query: dict[str, list[str]]) -> None:
        if path == "/api/health":
            self.send_json(HTTPStatus.OK, {"status": "ok", "time": utc_now()})
            return
        if path == "/api/session":
            current = self.session()
            if current:
                session_row, user = current
                self.send_json(HTTPStatus.OK, {"user": user, "csrf": session_row["csrf_token"]})
            else:
                self.send_json(HTTPStatus.OK, {"user": None, "csrf": ""})
            return
        if path == "/api/track":
            check_rate_limit(TRACK_ATTEMPTS, self.client_ip(), 30, 60)
            reference = (query.get("reference") or [""])[0].upper()
            if not re.fullmatch(r"FIRE-\d{4}-\d{4,}", reference):
                raise ApiError(HTTPStatus.BAD_REQUEST, "Enter a valid incident reference.")
            with database() as connection:
                row = connection.execute("SELECT * FROM reports WHERE reference = ?", (reference,)).fetchone()
                if not row:
                    raise ApiError(HTTPStatus.NOT_FOUND, "No report was found for that reference.")
                self.send_json(HTTPStatus.OK, {"report": report_tracking(row)})
            return
        if path == "/api/map":
            self.require_user()
            status = (query.get("status") or [""])[0]
            if status and status not in STATUSES:
                raise ApiError(HTTPStatus.BAD_REQUEST, "Unknown incident status.")
            with database() as connection:
                if status:
                    rows = connection.execute("SELECT * FROM reports WHERE status = ? AND latitude IS NOT NULL ORDER BY submitted_at DESC LIMIT 500", (status,)).fetchall()
                else:
                    rows = connection.execute("SELECT * FROM reports WHERE latitude IS NOT NULL ORDER BY submitted_at DESC LIMIT 500").fetchall()
                self.send_json(HTTPStatus.OK, {"reports": [report_map(row) for row in rows]})
            return
        if path == "/api/admin/reports":
            self.require_user()
            with database() as connection:
                rows = connection.execute("SELECT * FROM reports ORDER BY submitted_at DESC LIMIT 500").fetchall()
                reports = []
                for row in rows:
                    report = report_private(connection, row)
                    report["duplicate_count"] = duplicate_count(connection, row["latitude"], row["longitude"], row["id"])
                    reports.append(report)
                self.send_json(HTTPStatus.OK, {"reports": reports})
            return
        match = re.fullmatch(r"/api/reports/(FIRE-\d{4}-\d{4,})", path)
        if match:
            self.require_user()
            with database() as connection:
                row = connection.execute("SELECT * FROM reports WHERE reference = ?", (match.group(1),)).fetchone()
                if not row:
                    raise ApiError(HTTPStatus.NOT_FOUND, "Report not found.")
                self.send_json(HTTPStatus.OK, {"report": report_private(connection, row)})
            return
        match = re.fullmatch(r"/api/evidence/(FIRE-\d{4}-\d{4,})/([0-9a-f-]{36})", path)
        if match:
            self.require_user()
            with database() as connection:
                item = connection.execute(
                    "SELECT evidence.* FROM evidence JOIN reports ON reports.id = evidence.report_id "
                    "WHERE reports.reference = ? AND evidence.id = ?",
                    (match.group(1), match.group(2)),
                ).fetchone()
            if not item:
                raise ApiError(HTTPStatus.NOT_FOUND, "Evidence not found.")
            file_path = UPLOAD_DIR / item["storage_name"]
            try:
                content = file_path.read_bytes()
            except OSError as exc:
                logging.exception("Evidence file could not be read")
                raise ApiError(HTTPStatus.NOT_FOUND, "Evidence file is unavailable.") from exc
            disposition_name = quote(item["filename"], safe="")
            self.send_bytes(
                HTTPStatus.OK,
                content,
                "application/octet-stream",
                {"Content-Disposition": f"attachment; filename*=UTF-8''{disposition_name}", "X-Content-Type-Options": "nosniff"},
            )
            return
        if path == "/api/admin/audit":
            self.require_user(("system_admin",))
            with database() as connection:
                rows = connection.execute(
                    "SELECT username, action, reference, details, created_at FROM audit_log ORDER BY id DESC LIMIT 200"
                ).fetchall()
                self.send_json(HTTPStatus.OK, {"events": [dict(row) for row in rows]})
            return
        raise ApiError(HTTPStatus.NOT_FOUND, "Endpoint not found.")

    def handle_login(self) -> None:
        check_rate_limit(LOGIN_ATTEMPTS, self.client_ip(), 8, 600)
        body = self.read_json()
        username = body.get("username")
        password = body.get("password")
        if not isinstance(username, str) or not isinstance(password, str) or len(username) > 80 or len(password) > 256:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Enter a valid username and password.")
        with database() as connection:
            admin = connection.execute("SELECT username, password_hash, role FROM admins WHERE username = ?", (username.strip().lower(),)).fetchone()
        if not admin or not verify_password(password, admin["password_hash"]):
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Username or password is incorrect.")
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)).isoformat(timespec="seconds").replace("+00:00", "Z")
        with database() as connection:
            connection.execute(
                "INSERT INTO sessions(token_hash, username, csrf_token, expires_at) VALUES (?, ?, ?, ?)",
                (hashlib.sha256(token.encode("utf-8")).hexdigest(), admin["username"], csrf, expires),
            )
            connection.execute(
                "INSERT INTO audit_log(username, action, reference, details, created_at) VALUES (?, ?, ?, ?, ?)",
                (admin["username"], "sign_in", "-", "Personnel signed in.", utc_now()),
            )
        secure = "; Secure" if os.environ.get("FIRETRACK_SECURE_COOKIES") == "1" else ""
        cookie = f"firetrack_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_HOURS * 3600}{secure}"
        LOGIN_ATTEMPTS.pop(self.client_ip(), None)
        self.send_json(HTTPStatus.OK, {"user": {"username": admin["username"], "role": admin["role"]}, "csrf": csrf}, {"Set-Cookie": cookie})

    def handle_logout(self) -> None:
        session_row, user = self.require_user()
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        morsel = cookie.get("firetrack_session")
        if morsel:
            token_hash = hashlib.sha256(morsel.value.encode("utf-8")).hexdigest()
            with database() as connection:
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                connection.execute(
                    "INSERT INTO audit_log(username, action, reference, details, created_at) VALUES (?, ?, ?, ?, ?)",
                    (user["username"], "sign_out", "-", "Personnel signed out.", utc_now()),
                )
        secure = "; Secure" if os.environ.get("FIRETRACK_SECURE_COOKIES") == "1" else ""
        self.send_json(HTTPStatus.OK, {"ok": True}, {"Set-Cookie": f"firetrack_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"})

    def handle_create_report(self) -> None:
        check_rate_limit(REPORT_ATTEMPTS, self.client_ip(), 10, 3600)
        body = self.read_json()
        key = self.headers.get("Idempotency-Key") or body.get("idempotency_key")
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9._-]{16,100}", key):
            raise ApiError(HTTPStatus.BAD_REQUEST, "A valid report submission token is required.")
        with database() as connection:
            existing = connection.execute("SELECT * FROM reports WHERE idempotency_key = ?", (key,)).fetchone()
            if existing:
                self.send_json(HTTPStatus.OK, {"report": report_public(existing), "duplicate_submission": True})
                return

        title = body.get("title")
        fire_type = body.get("fire_type")
        description = body.get("description")
        address = body.get("address")
        if not isinstance(title, str) or not title.strip() or len(title.strip()) > 120:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Incident title is required and must be 120 characters or fewer.")
        if fire_type not in ("Building", "Vehicle", "Wildland / vegetation", "Electrical", "Other / unsure"):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Select a valid fire type.")
        if not isinstance(description, str) or not description.strip() or len(description.strip()) > 2000:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Incident description is required and must be 2,000 characters or fewer.")
        if not isinstance(address, str) or not address.strip() or len(address.strip()) > 240:
            raise ApiError(HTTPStatus.BAD_REQUEST, "An incident location is required and must be 240 characters or fewer.")
        landmark = body.get("landmark", "")
        contact = body.get("contact", "")
        if not isinstance(landmark, str) or len(landmark) > 160 or not isinstance(contact, str) or len(contact) > 120:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Landmark or contact information is too long.")

        latitude, longitude, accuracy = body.get("latitude"), body.get("longitude"), body.get("accuracy_m")
        if (latitude is None) != (longitude is None):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Both latitude and longitude must be provided together.")
        try:
            latitude = None if latitude is None else float(latitude)
            longitude = None if longitude is None else float(longitude)
            accuracy = None if accuracy is None else float(accuracy)
        except (TypeError, ValueError) as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Coordinates and accuracy must be numbers.") from exc
        if latitude is not None and (not -90 <= latitude <= 90 or not -180 <= longitude <= 180):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Coordinates are outside the valid range.")
        if accuracy is not None and not 0 <= accuracy <= 1_000_000:
            raise ApiError(HTTPStatus.BAD_REQUEST, "GPS accuracy is outside the valid range.")
        captured_at = parse_timestamp(body.get("captured_at"), "Report time")
        evidence_input = body.get("evidence", [])
        if not isinstance(evidence_input, list) or len(evidence_input) > MAX_FILES:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"Attach no more than {MAX_FILES} evidence files.")
        validated_evidence = [validate_evidence(item) for item in evidence_input]
        if sum(len(item[2]) for item in validated_evidence) > MAX_EVIDENCE:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Evidence files must total no more than 8 MB.")

        submitted_at = utc_now()
        file_paths: list[Path] = []
        try:
            with database() as connection:
                connection.execute("BEGIN IMMEDIATE")
                existing = connection.execute("SELECT * FROM reports WHERE idempotency_key = ?", (key,)).fetchone()
                if existing:
                    connection.rollback()
                    self.send_json(HTTPStatus.OK, {"report": report_public(existing), "duplicate_submission": True})
                    return
                next_id = connection.execute("SELECT COALESCE(MAX(id), 0) + 1 FROM reports").fetchone()[0]
                reference = f"FIRE-{datetime.now(timezone.utc).year}-{next_id:04d}"
                cursor = connection.execute(
                    "INSERT INTO reports(reference, idempotency_key, title, fire_type, description, address, landmark, contact, latitude, longitude, accuracy_m, captured_at, submitted_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (reference, key, title.strip(), fire_type, description.strip(), address.strip(), landmark.strip(), contact.strip(), latitude, longitude, accuracy, captured_at, submitted_at, submitted_at),
                )
                report_id = cursor.lastrowid
                for filename, media_type, content in validated_evidence:
                    evidence_id = str(uuid.uuid4())
                    storage_name = f"{uuid.uuid4().hex}.bin"
                    file_path = UPLOAD_DIR / storage_name
                    with file_path.open("xb") as evidence_file:
                        evidence_file.write(content)
                    file_paths.append(file_path)
                    connection.execute(
                        "INSERT INTO evidence(id, report_id, filename, media_type, size, storage_name) VALUES (?, ?, ?, ?, ?, ?)",
                        (evidence_id, report_id, filename, media_type, len(content), storage_name),
                    )
                row = connection.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
                connection.commit()
        except sqlite3.IntegrityError:
            for file_path in file_paths:
                file_path.unlink(missing_ok=True)
            with database() as connection:
                existing = connection.execute("SELECT * FROM reports WHERE idempotency_key = ?", (key,)).fetchone()
            if existing:
                self.send_json(HTTPStatus.OK, {"report": report_public(existing), "duplicate_submission": True})
                return
            raise ApiError(HTTPStatus.CONFLICT, "The report could not be assigned a unique reference. Please retry.")
        except OSError as exc:
            for file_path in file_paths:
                file_path.unlink(missing_ok=True)
            logging.exception("Evidence could not be stored")
            raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, "The report could not be stored. No receipt was issued.") from exc
        with database() as connection:
            nearby_reports = duplicate_count(connection, latitude, longitude, row["id"])
        self.send_json(HTTPStatus.CREATED, {"report": report_public(row), "duplicate_count": nearby_reports})

    def handle_update_status(self, reference: str) -> None:
        _, user = self.require_user()
        body = self.read_json()
        status = body.get("status")
        reason = body.get("reason", "")
        if status not in STATUSES or status == "Submitted":
            raise ApiError(HTTPStatus.BAD_REQUEST, "Choose a valid incident status.")
        if not isinstance(reason, str) or len(reason) > 500:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Rejection reason must be 500 characters or fewer.")
        if status == "Rejected" and len(reason.strip()) < 10:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Provide a rejection reason of at least 10 characters.")
        allowed_by_role = {
            "system_admin": set(STATUSES),
            "emergency_personnel": {"Under Verification", "Responding", "Resolved"},
            "authorized_verifier": {"Under Verification", "Verified", "Rejected"},
        }
        if status not in allowed_by_role[user["role"]]:
            raise ApiError(HTTPStatus.FORBIDDEN, "Your account role cannot set that incident status.")
        transitions = {
            "Submitted": {"Under Verification"},
            "Under Verification": {"Verified", "Rejected"},
            "Verified": {"Responding", "Rejected"},
            "Responding": {"Resolved"},
            "Resolved": set(),
            "Rejected": set(),
        }
        updated_at = utc_now()
        with database() as connection:
            row = connection.execute("SELECT * FROM reports WHERE reference = ?", (reference,)).fetchone()
            if not row:
                raise ApiError(HTTPStatus.NOT_FOUND, "Report not found.")
            if status not in transitions[row["status"]]:
                raise ApiError(HTTPStatus.CONFLICT, f"Cannot move a {row['status']} report to {status}.")
            connection.execute(
                "UPDATE reports SET status = ?, reject_reason = ?, updated_at = ? WHERE reference = ?",
                (status, reason.strip() if status == "Rejected" else "", updated_at, reference),
            )
            connection.execute(
                "INSERT INTO audit_log(username, action, reference, details, created_at) VALUES (?, ?, ?, ?, ?)",
                (user["username"], "status_updated", reference, f"{row['status']} → {status}" + (f": {reason.strip()}" if status == "Rejected" else ""), updated_at),
            )
            changed = connection.execute("SELECT * FROM reports WHERE reference = ?", (reference,)).fetchone()
            self.send_json(HTTPStatus.OK, {"report": report_public(changed)})

    def do_HEAD(self) -> None:
        self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
        self.send_header("Content-Length", "0")
        self.end_headers()


def run_server(host: str = HOST, port: int = PORT) -> None:
    initialize_database()
    server = ThreadingHTTPServer((host, port), FiretrackHandler)
    server.daemon_threads = True
    logging.info("FIRETRACK development server listening on http://%s:%s", host, port)
    logging.warning("Development server uses HTTP. Do not send real emergency or sensitive personal data.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logging.info("Stopping FIRETRACK development server.")
    finally:
        server.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description="FIRETRACK local development server and account setup.")
    subparsers = parser.add_subparsers(dest="command")
    create_parser = subparsers.add_parser("create-admin", help="Create an authorized personnel account.")
    create_parser.add_argument("--username", required=True)
    create_parser.add_argument("--role", required=True, choices=ROLES)
    args = parser.parse_args()
    if args.command == "create-admin":
        password = getpass.getpass("New password (minimum 14 characters): ")
        confirmation = getpass.getpass("Confirm password: ")
        if not hmac.compare_digest(password, confirmation):
            print("Passwords do not match.", file=sys.stderr)
            return 2
        try:
            create_admin(args.username, password, args.role)
        except (ValueError, sqlite3.IntegrityError) as exc:
            print(f"Account was not created: {exc}", file=sys.stderr)
            return 2
        print(f"Created {args.role} account '{args.username.strip().lower()}'.")
        return 0
    run_server()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
