from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field


ROOT = Path(__file__).parent
DB_PATH = Path(os.getenv("ATTENDANCE_DB", ROOT / "attendance.db"))
TOKEN_SECRET = os.getenv("ATTENDANCE_SECRET", "dev-only-change-this-secret").encode()
QR_TTL_SECONDS = 30
FALLBACK_TTL_SECONDS = 300
MAX_CODE_ATTEMPTS = 5

app = FastAPI(title="Smart Attendance Basic API", version="0.1.0")


def now() -> int:
    return int(time.time())


def db() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db() -> None:
    with db() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('student', 'faculty', 'admin')),
                active INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                subject TEXT NOT NULL,
                faculty_id TEXT NOT NULL REFERENCES users(id),
                nonce TEXT NOT NULL,
                ble_id TEXT NOT NULL,
                opened_at INTEGER NOT NULL,
                closed_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS attendance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL REFERENCES sessions(id),
                student_id TEXT NOT NULL REFERENCES users(id),
                method TEXT NOT NULL,
                marked_at INTEGER NOT NULL,
                UNIQUE(session_id, student_id)
            );
            CREATE TABLE IF NOT EXISTS fallback_codes (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES sessions(id),
                student_id TEXT NOT NULL REFERENCES users(id),
                faculty_id TEXT NOT NULL REFERENCES users(id),
                code_digest TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('ACTIVE', 'PENDING_INSPECTION', 'LOCKED', 'CANCELLED', 'SECURITY_LOCKED')),
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                result TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            """
        )
        count = connection.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
        if count == 0:
            connection.executemany(
                "INSERT INTO users(id, name, role) VALUES (?, ?, ?)",
                [
                    ("faculty-1", "Demo Faculty", "faculty"),
                    ("admin-1", "Demo Admin", "admin"),
                    ("student-1", "Aarav Patil", "student"),
                    ("student-2", "Sneha Kulkarni", "student"),
                    ("student-3", "Rohan Deshmukh", "student"),
                ],
            )


@app.on_event("startup")
def startup() -> None:
    init_db()


def encode(value: dict) -> str:
    raw = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    body = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    signature = hmac.new(TOKEN_SECRET, body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{signature}"


def decode(token: str) -> dict:
    try:
        body, signature = token.split(".", 1)
        expected = hmac.new(TOKEN_SECRET, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise ValueError("bad signature")
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        payload = json.loads(raw)
        if payload["exp"] < now():
            raise ValueError("expired")
        return payload
    except (ValueError, KeyError, json.JSONDecodeError, UnicodeError) as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired token") from exc


def auth(authorization: str | None = Header(default=None)) -> sqlite3.Row:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Bearer token required")
    payload = decode(authorization.split(" ", 1)[1])
    with db() as connection:
        user = connection.execute("SELECT * FROM users WHERE id = ? AND active = 1", (payload["sub"],)).fetchone()
    if not user or user["role"] != payload["role"]:
        raise HTTPException(status_code=401, detail="User is not active")
    return user


def require(*roles: str):
    def dependency(user: sqlite3.Row = Depends(auth)) -> sqlite3.Row:
        if user["role"] not in roles:
            raise HTTPException(status_code=403, detail="Insufficient role")
        return user

    return dependency


def audit(connection: sqlite3.Connection, actor: str, action: str, target: str, result: str) -> None:
    connection.execute(
        "INSERT INTO audit_log(actor_id, action, target, result, created_at) VALUES (?, ?, ?, ?, ?)",
        (actor, action, target, result, now()),
    )


class LoginRequest(BaseModel):
    user_id: str


class StartSessionRequest(BaseModel):
    subject: str = Field(min_length=1, max_length=100)


class VerifyRequest(BaseModel):
    qr_token: str
    ble_id: str
    ble_challenge: str = Field(min_length=16)


class FallbackRequest(BaseModel):
    student_id: str


class CodeVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6)


@app.get("/health")
def health() -> dict:
    return {"ok": True}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(ROOT / "static" / "index.html")


@app.post("/auth/demo-login")
def demo_login(request: LoginRequest) -> dict:
    with db() as connection:
        user = connection.execute("SELECT * FROM users WHERE id = ? AND active = 1", (request.user_id,)).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="Unknown demo user")
    return {"access_token": encode({"sub": user["id"], "role": user["role"], "exp": now() + 3600}), "user": dict(user)}


@app.post("/sessions/start")
def start_session(request: StartSessionRequest, faculty: sqlite3.Row = Depends(require("faculty", "admin"))) -> dict:
    session_id = "sess_" + secrets.token_urlsafe(9)
    nonce = secrets.token_urlsafe(24)
    # A UUID is used as the temporary BLE service identifier so native clients
    # can filter scans without trusting a user-entered RSSI value.
    ble_id = str(uuid.uuid4())
    opened = now()
    with db() as connection:
        connection.execute(
            "INSERT INTO sessions(id, subject, faculty_id, nonce, ble_id, opened_at) VALUES (?, ?, ?, ?, ?, ?)",
            (session_id, request.subject, faculty["id"], nonce, ble_id, opened),
        )
        audit(connection, faculty["id"], "SESSION_STARTED", session_id, "OK")
    return {"session_id": session_id, "subject": request.subject, "ble_id": ble_id, "opened_at": opened}


@app.get("/sessions/{session_id}/qr")
def get_qr(session_id: str, faculty: sqlite3.Row = Depends(require("faculty", "admin"))) -> dict:
    with db() as connection:
        session = connection.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
    if not session or session["closed_at"] is not None:
        raise HTTPException(status_code=404, detail="Open session not found")
    if faculty["role"] == "faculty" and session["faculty_id"] != faculty["id"]:
        raise HTTPException(status_code=403, detail="Session belongs to another faculty member")
    issued = now()
    payload = {"session_id": session_id, "nonce": session["nonce"], "iat": issued, "exp": issued + QR_TTL_SECONDS}
    return {"qr_token": encode(payload), "expires_at": payload["exp"]}


@app.post("/attendance/verify")
def verify(request: VerifyRequest, student: sqlite3.Row = Depends(require("student"))) -> dict:
    qr = decode(request.qr_token)
    with db() as connection:
        session = connection.execute("SELECT * FROM sessions WHERE id = ?", (qr.get("session_id"),)).fetchone()
        if not session or session["closed_at"] is not None or qr.get("nonce") != session["nonce"]:
            raise HTTPException(status_code=400, detail="QR does not belong to an open session")
        if not hmac.compare_digest(request.ble_id, session["ble_id"]):
            raise HTTPException(status_code=400, detail="BLE session does not match")
        if len(request.ble_challenge) < 16:
            raise HTTPException(status_code=400, detail="Invalid BLE challenge evidence")
        try:
            connection.execute(
                "INSERT INTO attendance(session_id, student_id, method, marked_at) VALUES (?, ?, ?, ?)",
                (session["id"], student["id"], "QR+BLE", now()),
            )
        except sqlite3.IntegrityError as exc:
            audit(connection, student["id"], "ATTENDANCE_VERIFY", session["id"], "DUPLICATE")
            raise HTTPException(status_code=409, detail="Attendance already marked") from exc
        audit(connection, student["id"], "ATTENDANCE_VERIFY", session["id"], "PRESENT")
    return {"status": "PRESENT", "method": "QR+BLE"}


@app.post("/faculty-codes")
def create_code(request: FallbackRequest, faculty: sqlite3.Row = Depends(require("faculty", "admin"))) -> dict:
    with db() as connection:
        session = connection.execute("SELECT * FROM sessions WHERE id = (SELECT id FROM sessions WHERE closed_at IS NULL ORDER BY opened_at DESC LIMIT 1)").fetchone()
        student = connection.execute("SELECT * FROM users WHERE id = ? AND role = 'student' AND active = 1", (request.student_id,)).fetchone()
        if not session or not student:
            raise HTTPException(status_code=404, detail="Open session or student not found")
        code = f"{secrets.randbelow(900000) + 100000}"
        code_id = "code_" + secrets.token_urlsafe(9)
        digest = hmac.new(TOKEN_SECRET, f"{code_id}:{code}".encode(), hashlib.sha256).hexdigest()
        created = now()
        connection.execute("UPDATE fallback_codes SET status = 'CANCELLED' WHERE session_id = ? AND student_id = ? AND status = 'ACTIVE'", (session["id"], student["id"]))
        connection.execute(
            "INSERT INTO fallback_codes(id, session_id, student_id, faculty_id, code_digest, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?)",
            (code_id, session["id"], student["id"], faculty["id"], digest, created, created + FALLBACK_TTL_SECONDS),
        )
        audit(connection, faculty["id"], "FALLBACK_CODE_CREATED", code_id, "ACTIVE")
    return {"code_id": code_id, "student_id": student["id"], "code": code, "expires_at": created + FALLBACK_TTL_SECONDS}


@app.post("/faculty-codes/{code_id}/verify")
def verify_code(code_id: str, request: CodeVerifyRequest, student: sqlite3.Row = Depends(require("student"))) -> dict:
    with db() as connection:
        code = connection.execute("SELECT * FROM fallback_codes WHERE id = ?", (code_id,)).fetchone()
        if not code or code["student_id"] != student["id"] or code["status"] != "ACTIVE" or code["expires_at"] < now():
            raise HTTPException(status_code=400, detail="Code is invalid")
        digest = hmac.new(TOKEN_SECRET, f"{code_id}:{request.code}".encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(digest, code["code_digest"]):
            attempts = code["attempts"] + 1
            status = "SECURITY_LOCKED" if attempts >= MAX_CODE_ATTEMPTS else "ACTIVE"
            connection.execute("UPDATE fallback_codes SET attempts = ?, status = ? WHERE id = ?", (attempts, status, code_id))
            audit(connection, student["id"], "FALLBACK_CODE_VERIFY", code_id, "REJECTED")
            raise HTTPException(status_code=429 if status == "SECURITY_LOCKED" else 400, detail="Invalid code")
        connection.execute("UPDATE fallback_codes SET status = 'PENDING_INSPECTION' WHERE id = ?", (code_id,))
        audit(connection, student["id"], "FALLBACK_CODE_VERIFY", code_id, "PENDING_INSPECTION")
    return {"status": "PENDING_INSPECTION", "message": "Faculty must verify the student and confirm attendance."}


@app.post("/faculty-codes/{code_id}/confirm")
def confirm_code(code_id: str, faculty: sqlite3.Row = Depends(require("faculty", "admin"))) -> dict:
    with db() as connection:
        code = connection.execute("SELECT * FROM fallback_codes WHERE id = ?", (code_id,)).fetchone()
        if not code or code["faculty_id"] != faculty["id"] or code["status"] != "PENDING_INSPECTION":
            raise HTTPException(status_code=400, detail="Code is not awaiting inspection")
        try:
            connection.execute("INSERT INTO attendance(session_id, student_id, method, marked_at) VALUES (?, ?, 'FACULTY_CODE', ?)", (code["session_id"], code["student_id"], now()))
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="Attendance already marked") from exc
        connection.execute("UPDATE fallback_codes SET status = 'LOCKED' WHERE id = ?", (code_id,))
        audit(connection, faculty["id"], "FALLBACK_CODE_CONFIRM", code_id, "PRESENT")
    return {"status": "PRESENT", "method": "FACULTY_CODE"}


@app.post("/sessions/{session_id}/close")
def close_session(session_id: str, faculty: sqlite3.Row = Depends(require("faculty", "admin"))) -> dict:
    with db() as connection:
        session = connection.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        if not session or (faculty["role"] == "faculty" and session["faculty_id"] != faculty["id"]):
            raise HTTPException(status_code=404, detail="Session not found")
        connection.execute("UPDATE sessions SET closed_at = ? WHERE id = ? AND closed_at IS NULL", (now(), session_id))
        audit(connection, faculty["id"], "SESSION_CLOSED", session_id, "OK")
    return {"status": "CLOSED"}


@app.get("/attendance/{session_id}")
def attendance(session_id: str, user: sqlite3.Row = Depends(require("faculty", "admin"))) -> list[dict]:
    with db() as connection:
        if user["role"] == "faculty":
            owned = connection.execute("SELECT 1 FROM sessions WHERE id = ? AND faculty_id = ?", (session_id, user["id"])).fetchone()
            if not owned:
                raise HTTPException(status_code=403, detail="Session belongs to another faculty member")
        rows = connection.execute("SELECT student_id, method, marked_at FROM attendance WHERE session_id = ? ORDER BY student_id", (session_id,)).fetchall()
    return [dict(row) for row in rows]

