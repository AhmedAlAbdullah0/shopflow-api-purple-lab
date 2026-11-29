#!/usr/bin/env python3
"""
ShopFlow API -- INTENTIONALLY VULNERABLE build for the Purple-Team lab.

WARNING / DISCLAIMER
--------------------
This service is deliberately insecure. It exists ONLY to be attacked and
defended inside an isolated lab (localhost / a disposable container).
NEVER expose it to a public network. Do not reuse this code in production.

Stack: Python 3 standard library only (http.server + sqlite3). No pip installs.

Deliberate weaknesses (mapped to OWASP API Security Top 10 - 2023):
  API1  BOLA / IDOR .............. GET /api/users/{id}, GET /api/orders/{id}
  API2  Broken Authentication .... weak, hard-coded JWT secret + alg:none accepted
  API3  Broken Object Property     Mass Assignment on PUT /api/users/{id}
        Level Auth (Mass Assign.)  + Excessive Data Exposure on user objects
  API5  Broken Function Level      GET /api/admin/users trusts a client "role" claim
        Authorization (BFLA)
  API8  Injection ................. SQL injection in GET /api/products?search=
  API7  SSRF ..................... GET /api/fetch?url=

Every request is logged as one JSON line to shopflow_access.log for detection.
"""

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time
import urllib.request
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --------------------------------------------------------------------------
# Config  (all intentionally weak)
# --------------------------------------------------------------------------
HOST = os.environ.get("SHOPFLOW_HOST", "127.0.0.1")
PORT = int(os.environ.get("SHOPFLOW_PORT", "8000"))
DB_PATH = os.environ.get("SHOPFLOW_DB", os.path.join(os.path.dirname(__file__), "shopflow.db"))
LOG_PATH = os.environ.get("SHOPFLOW_LOG", os.path.join(os.path.dirname(__file__), "shopflow_access.log"))

# VULN (API2): weak, guessable, hard-coded signing secret.
JWT_SECRET = "secret"


# --------------------------------------------------------------------------
# Database seed
# --------------------------------------------------------------------------
def init_db():
    fresh = not os.path.exists(DB_PATH)
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            email TEXT,
            password TEXT,          -- stored in plaintext on purpose (weak)
            role TEXT DEFAULT 'user',
            balance REAL DEFAULT 0,
            card_last4 TEXT,
            ssn TEXT                -- sensitive field that must never leak
        );
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            item TEXT,
            amount REAL,
            status TEXT
        );
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY,
            name TEXT,
            category TEXT,
            price REAL
        );
        """
    )
    if fresh:
        users = [
            (1, "alice", "alice@shopflow.io", "Password123", "user", 150.0, "4321", "111-22-3333"),
            (2, "bob", "bob@shopflow.io", "bobby2024", "user", 20.0, "9988", "222-33-4444"),
            (3, "carol", "carol@shopflow.io", "qwerty", "user", 0.0, "5555", "333-44-5555"),
            (4, "admin", "admin@shopflow.io", "S3cureAdm!n", "admin", 99999.0, "0000", "999-99-9999"),
        ]
        cur.executemany("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)", users)
        orders = [
            (1001, 1, "Wireless Mouse", 25.0, "shipped"),
            (1002, 1, "Mechanical Keyboard", 89.0, "processing"),
            (1003, 2, "USB-C Cable", 12.0, "delivered"),
            (1004, 4, "Server Rack", 1200.0, "processing"),
        ]
        cur.executemany("INSERT INTO orders VALUES (?,?,?,?,?)", orders)
        products = [
            (1, "Wireless Mouse", "peripherals", 25.0),
            (2, "Mechanical Keyboard", "peripherals", 89.0),
            (3, "USB-C Cable", "cables", 12.0),
            (4, "4K Monitor", "displays", 340.0),
            (5, "Laptop Stand", "accessories", 45.0),
        ]
        cur.executemany("INSERT INTO products VALUES (?,?,?,?)", products)
    con.commit()
    con.close()


# --------------------------------------------------------------------------
# Minimal JWT (HS256)  -- intentionally weak verification
# --------------------------------------------------------------------------
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def jwt_encode(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h}.{p}".encode()
    sig = hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"


def jwt_decode(token: str):
    """VULN (API2): accepts alg:none, and verifies HS256 with the weak secret."""
    try:
        h_b64, p_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(h_b64))
        payload = json.loads(_b64url_decode(p_b64))
        alg = header.get("alg", "").lower()
        if alg == "none":
            # VULN: signature not required when alg is "none"
            return payload
        expected = hmac.new(
            JWT_SECRET.encode(), f"{h_b64}.{p_b64}".encode(), hashlib.sha256
        ).digest()
        if hmac.compare_digest(_b64url(expected), sig_b64):
            return payload
        return None
    except Exception:
        return None


# --------------------------------------------------------------------------
# Structured access logging  (feeds the detection rules)
# --------------------------------------------------------------------------
def log_event(handler, status, user, event, extra=None):
    entry = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "src_ip": handler.client_address[0],
        "method": handler.command,
        "path": handler.path.split("?")[0],
        "query": urllib.parse.urlparse(handler.path).query,
        "user": user,
        "user_agent": handler.headers.get("User-Agent", "-"),
        "status": status,
        "event": event,
        "jwt_alg": getattr(handler, "_jwt_alg", None),
    }
    if extra:
        entry.update(extra)
    with open(LOG_PATH, "a") as f:
        f.write(json.dumps(entry) + "\n")


# --------------------------------------------------------------------------
# HTTP handler
# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "ShopFlow/1.0"

    # silence the default noisy stderr logging; we do our own JSON logging
    def log_message(self, *args):
        return

    # ---- helpers ----
    def _json(self, status, obj, event="request", user=None):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        log_event(self, status, user, event)

    def _current_user(self):
        auth = self.headers.get("Authorization", "")
        self._jwt_alg = None
        if auth.startswith("Bearer "):
            token = auth[7:]
            try:
                header = json.loads(_b64url_decode(token.split(".")[0]))
                self._jwt_alg = header.get("alg")
            except Exception:
                self._jwt_alg = "malformed"
            return jwt_decode(token)
        return None

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw)
        except Exception:
            return {}

    # ---- routing ----
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/" or path == "/health":
            return self._json(200, {"service": "ShopFlow API", "status": "ok"}, event="health")

        # VULN API1 (BOLA) + API3 (Excessive Data Exposure)
        if path.startswith("/api/users/"):
            uid = path.rsplit("/", 1)[-1]
            user = self._current_user()
            con = sqlite3.connect(DB_PATH)
            row = con.execute(
                "SELECT id,username,email,password,role,balance,card_last4,ssn "
                "FROM users WHERE id=?", (uid,)
            ).fetchone()
            con.close()
            if not row:
                return self._json(404, {"error": "not found"}, event="user_read", user=user)
            # VULN: no check that the token's user id == requested uid,
            # and the full record (password, ssn, card) is returned.
            obj = dict(zip(
                ["id", "username", "email", "password", "role", "balance", "card_last4", "ssn"], row
            ))
            return self._json(200, obj, event="user_read", user=user)

        # VULN API1 (BOLA) on orders
        if path.startswith("/api/orders/"):
            oid = path.rsplit("/", 1)[-1]
            user = self._current_user()
            con = sqlite3.connect(DB_PATH)
            row = con.execute(
                "SELECT id,user_id,item,amount,status FROM orders WHERE id=?", (oid,)
            ).fetchone()
            con.close()
            if not row:
                return self._json(404, {"error": "not found"}, event="order_read", user=user)
            obj = dict(zip(["id", "user_id", "item", "amount", "status"], row))
            return self._json(200, obj, event="order_read", user=user)

        # VULN API8 (SQL Injection)
        if path == "/api/products":
            search = qs.get("search", [""])[0]
            con = sqlite3.connect(DB_PATH)
            # VULN: raw string concatenation -> SQL injection
            sql = "SELECT id,name,category,price FROM products WHERE name LIKE '%" + search + "%'"
            try:
                rows = con.execute(sql).fetchall()
                result = [dict(zip(["id", "name", "category", "price"], r)) for r in rows]
                status = 200
                out = {"query": sql, "results": result}
            except Exception as e:
                status = 500
                out = {"query": sql, "error": str(e)}
            con.close()
            return self._json(status, out, event="product_search")

        # VULN API5 (BFLA): admin endpoint trusts the client-supplied role claim
        if path == "/api/admin/users":
            user = self._current_user() or {}
            if user.get("role") == "admin":
                con = sqlite3.connect(DB_PATH)
                rows = con.execute("SELECT id,username,email,role,balance FROM users").fetchall()
                con.close()
                result = [dict(zip(["id", "username", "email", "role", "balance"], r)) for r in rows]
                return self._json(200, {"users": result}, event="admin_list", user=user)
            return self._json(403, {"error": "forbidden"}, event="admin_list", user=user)

        # VULN API7 (SSRF): server fetches any URL the client supplies
        if path == "/api/fetch":
            url = qs.get("url", [""])[0]
            user = self._current_user()
            try:
                # VULN: no allow-list, no scheme/host validation -> SSRF
                with urllib.request.urlopen(url, timeout=3) as resp:
                    data = resp.read(2048).decode(errors="replace")
                return self._json(200, {"url": url, "body": data},
                                  event="ssrf_fetch", user=user)
            except Exception as e:
                return self._json(502, {"url": url, "error": str(e)},
                                  event="ssrf_fetch", user=user)

        return self._json(404, {"error": "route not found"}, event="unknown")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/login":
            body = self._read_body()
            username = body.get("username", "")
            password = body.get("password", "")
            con = sqlite3.connect(DB_PATH)
            row = con.execute(
                "SELECT id,username,role FROM users WHERE username=? AND password=?",
                (username, password),
            ).fetchone()
            con.close()
            if not row:
                return self._json(401, {"error": "invalid credentials"},
                                  event="login_fail", user=username)
            payload = {"sub": row[0], "username": row[1], "role": row[2], "iat": int(time.time())}
            token = jwt_encode(payload)
            return self._json(200, {"token": token}, event="login_success", user=username)

        return self._json(404, {"error": "route not found"}, event="unknown")

    def do_PUT(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # VULN API3 (Mass Assignment): blindly writes any field the client sends,
        # including role and balance, with no object-level authorization.
        if path.startswith("/api/users/"):
            uid = path.rsplit("/", 1)[-1]
            user = self._current_user()
            body = self._read_body()
            allowed_cols = {"username", "email", "password", "role", "balance", "card_last4"}
            sets = [c for c in body if c in allowed_cols]  # VULN: role & balance are writable
            if not sets:
                return self._json(400, {"error": "no fields"}, event="user_update", user=user)
            con = sqlite3.connect(DB_PATH)
            assignments = ", ".join(f"{c}=?" for c in sets)
            con.execute(f"UPDATE users SET {assignments} WHERE id=?",
                        [body[c] for c in sets] + [uid])
            con.commit()
            row = con.execute(
                "SELECT id,username,email,role,balance FROM users WHERE id=?", (uid,)
            ).fetchone()
            con.close()
            obj = dict(zip(["id", "username", "email", "role", "balance"], row))
            body_result = json.dumps({"updated": obj, "fields": sets}, indent=2).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body_result)))
            self.end_headers()
            self.wfile.write(body_result)
            log_event(self, 200, user, "user_update", extra={"fields_written": sets})
            return

        return self._json(404, {"error": "route not found"}, event="unknown")


def main():
    init_db()
    # Truncate log on a fresh start so each lab run is clean
    open(LOG_PATH, "a").close()
    print(f"ShopFlow (VULNERABLE) listening on http://{HOST}:{PORT}")
    print(f"  DB:  {DB_PATH}")
    print(f"  Log: {LOG_PATH}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
