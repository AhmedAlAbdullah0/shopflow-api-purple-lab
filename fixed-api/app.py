#!/usr/bin/env python3
"""
ShopFlow API -- HARDENED build.

Same endpoints and data model as the vulnerable build, with every one of the
seven findings remediated. Run it on a separate port (default 8001) and replay
the attack script against it to show the exploits now fail.

Python 3 standard library only.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import sqlite3
import time
import urllib.request
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = os.environ.get("SHOPFLOW_HOST", "127.0.0.1")
PORT = int(os.environ.get("SHOPFLOW_PORT", "8001"))
DB_PATH = os.environ.get("SHOPFLOW_DB", os.path.join(os.path.dirname(__file__), "shopflow_secure.db"))
LOG_PATH = os.environ.get("SHOPFLOW_LOG", os.path.join(os.path.dirname(__file__), "shopflow_secure.log"))

# FIX (API2): strong secret, from environment, random fallback per process.
JWT_SECRET = os.environ.get("SHOPFLOW_JWT_SECRET") or secrets.token_hex(32)
TOKEN_TTL = 3600

# FIX (API7): SSRF allow-list. Only these hosts may be fetched server-side.
SSRF_ALLOWED_HOSTS = {"api.shopflow.io", "cdn.shopflow.io"}


# --------------------------------------------------------------------------
# Password hashing (FIX: no plaintext passwords)
# --------------------------------------------------------------------------
def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000)
    return f"pbkdf2$200000${salt}${dk.hex()}"


def verify_password(password, stored):
    try:
        algo, iters, salt, _ = stored.split("$")
        return hmac.compare_digest(hash_password(password, salt), stored)
    except Exception:
        return False


def init_db():
    fresh = not os.path.exists(DB_PATH)
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT,
            password TEXT, role TEXT DEFAULT 'user', balance REAL DEFAULT 0,
            card_last4 TEXT, ssn TEXT
        );
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT,
            amount REAL, status TEXT
        );
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY, name TEXT, category TEXT, price REAL
        );
        """
    )
    if fresh:
        raw = [
            (1, "alice", "alice@shopflow.io", "Password123", "user", 150.0, "4321", "111-22-3333"),
            (2, "bob", "bob@shopflow.io", "bobby2024", "user", 20.0, "9988", "222-33-4444"),
            (3, "carol", "carol@shopflow.io", "qwerty", "user", 0.0, "5555", "333-44-5555"),
            (4, "admin", "admin@shopflow.io", "S3cureAdm!n", "admin", 99999.0, "0000", "999-99-9999"),
        ]
        users = [(i, u, e, hash_password(p), r, b, c, s) for (i, u, e, p, r, b, c, s) in raw]
        cur.executemany("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)", users)
        cur.executemany("INSERT INTO orders VALUES (?,?,?,?,?)", [
            (1001, 1, "Wireless Mouse", 25.0, "shipped"),
            (1002, 1, "Mechanical Keyboard", 89.0, "processing"),
            (1003, 2, "USB-C Cable", 12.0, "delivered"),
            (1004, 4, "Server Rack", 1200.0, "processing"),
        ])
        cur.executemany("INSERT INTO products VALUES (?,?,?,?)", [
            (1, "Wireless Mouse", "peripherals", 25.0),
            (2, "Mechanical Keyboard", "peripherals", 89.0),
            (3, "USB-C Cable", "cables", 12.0),
            (4, "4K Monitor", "displays", 340.0),
            (5, "Laptop Stand", "accessories", 45.0),
        ])
    con.commit()
    con.close()


# --------------------------------------------------------------------------
# JWT  -- FIX (API2): HS256 only, alg:none rejected, expiry enforced
# --------------------------------------------------------------------------
def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def jwt_encode(payload):
    payload = {**payload, "exp": int(time.time()) + TOKEN_TTL}
    h = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(JWT_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"


def jwt_decode(token):
    try:
        h_b64, p_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(h_b64))
        # FIX: hard-pin the algorithm; never trust the header's alg field.
        if header.get("alg") != "HS256":
            return None
        expected = hmac.new(JWT_SECRET.encode(), f"{h_b64}.{p_b64}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64url(expected), sig_b64):
            return None
        payload = json.loads(_b64url_decode(p_b64))
        if payload.get("exp", 0) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def log_event(handler, status, user, event, extra=None):
    entry = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "src_ip": handler.client_address[0], "method": handler.command,
        "path": handler.path.split("?")[0],
        "query": urllib.parse.urlparse(handler.path).query,
        "user": user.get("sub") if isinstance(user, dict) else user,
        "status": status, "event": event,
    }
    if extra:
        entry.update(extra)
    with open(LOG_PATH, "a") as f:
        f.write(json.dumps(entry) + "\n")


# --------------------------------------------------------------------------
def db_role(sub):
    con = sqlite3.connect(DB_PATH)
    row = con.execute("SELECT role FROM users WHERE id=?", (sub,)).fetchone()
    con.close()
    return row[0] if row else None


def is_ssrf_safe(url):
    """FIX (API7): scheme + host allow-list, block internal/metadata/file."""
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        host = parsed.hostname
        if not host or host not in SSRF_ALLOWED_HOSTS:
            return False
        # Resolve and reject private / loopback / link-local addresses.
        for res in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(res[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False
        return True
    except Exception:
        return False


class Handler(BaseHTTPRequestHandler):
    server_version = "ShopFlow/2.0"

    def log_message(self, *a):
        return

    def _json(self, status, obj, event="request", user=None):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        log_event(self, status, user, event)

    def _auth(self):
        a = self.headers.get("Authorization", "")
        return jwt_decode(a[7:]) if a.startswith("Bearer ") else None

    def _read_body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n))
        except Exception:
            return {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/health"):
            return self._json(200, {"service": "ShopFlow API", "status": "ok"}, "health")

        # FIX (API1 + API3): require auth, enforce ownership, strip sensitive fields
        if path.startswith("/api/users/"):
            user = self._auth()
            if not user:
                return self._json(401, {"error": "authentication required"}, "user_read")
            uid = path.rsplit("/", 1)[-1]
            if str(user["sub"]) != str(uid) and db_role(user["sub"]) != "admin":
                return self._json(403, {"error": "forbidden"}, "user_read", user)
            con = sqlite3.connect(DB_PATH)
            row = con.execute("SELECT id,username,email,role FROM users WHERE id=?", (uid,)).fetchone()
            con.close()
            if not row:
                return self._json(404, {"error": "not found"}, "user_read", user)
            return self._json(200, dict(zip(["id", "username", "email", "role"], row)), "user_read", user)

        if path.startswith("/api/orders/"):
            user = self._auth()
            if not user:
                return self._json(401, {"error": "authentication required"}, "order_read")
            oid = path.rsplit("/", 1)[-1]
            con = sqlite3.connect(DB_PATH)
            row = con.execute("SELECT id,user_id,item,amount,status FROM orders WHERE id=?", (oid,)).fetchone()
            con.close()
            if not row:
                return self._json(404, {"error": "not found"}, "order_read", user)
            # FIX: enforce ownership
            if row[1] != user["sub"] and db_role(user["sub"]) != "admin":
                return self._json(403, {"error": "forbidden"}, "order_read", user)
            return self._json(200, dict(zip(["id", "user_id", "item", "amount", "status"], row)), "order_read", user)

        # FIX (API8): parameterized query
        if path == "/api/products":
            search = qs.get("search", [""])[0]
            con = sqlite3.connect(DB_PATH)
            rows = con.execute(
                "SELECT id,name,category,price FROM products WHERE name LIKE ?",
                (f"%{search}%",)).fetchall()
            con.close()
            return self._json(200, {"results": [dict(zip(["id", "name", "category", "price"], r)) for r in rows]},
                              "product_search")

        # FIX (API5): authorize from the server-side role, not the token claim
        if path == "/api/admin/users":
            user = self._auth()
            if not user or db_role(user["sub"]) != "admin":
                return self._json(403, {"error": "forbidden"}, "admin_list", user)
            con = sqlite3.connect(DB_PATH)
            rows = con.execute("SELECT id,username,email,role,balance FROM users").fetchall()
            con.close()
            return self._json(200, {"users": [dict(zip(["id", "username", "email", "role", "balance"], r)) for r in rows]},
                              "admin_list", user)

        # FIX (API7): SSRF allow-list
        if path == "/api/fetch":
            user = self._auth()
            if not user:
                return self._json(401, {"error": "authentication required"}, "ssrf_fetch")
            url = qs.get("url", [""])[0]
            if not is_ssrf_safe(url):
                return self._json(400, {"error": "url not allowed"}, "ssrf_fetch_blocked", user)
            try:
                with urllib.request.urlopen(url, timeout=3) as resp:
                    return self._json(200, {"url": url, "body": resp.read(2048).decode(errors="replace")},
                                      "ssrf_fetch", user)
            except Exception as e:
                return self._json(502, {"url": url, "error": str(e)}, "ssrf_fetch", user)

        return self._json(404, {"error": "route not found"}, "unknown")

    def do_POST(self):
        if urllib.parse.urlparse(self.path).path == "/api/login":
            b = self._read_body()
            con = sqlite3.connect(DB_PATH)
            row = con.execute("SELECT id,username,role,password FROM users WHERE username=?",
                              (b.get("username", ""),)).fetchone()
            con.close()
            if not row or not verify_password(b.get("password", ""), row[3]):
                return self._json(401, {"error": "invalid credentials"}, "login_fail", b.get("username"))
            token = jwt_encode({"sub": row[0], "username": row[1], "role": row[2], "iat": int(time.time())})
            return self._json(200, {"token": token}, "login_success", {"sub": row[0]})
        return self._json(404, {"error": "route not found"}, "unknown")

    def do_PUT(self):
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/users/"):
            user = self._auth()
            if not user:
                return self._json(401, {"error": "authentication required"}, "user_update")
            uid = path.rsplit("/", 1)[-1]
            # FIX (API1): can only update your own record
            if str(user["sub"]) != str(uid):
                return self._json(403, {"error": "forbidden"}, "user_update", user)
            body = self._read_body()
            # FIX (API3): strict allow-list -- role, balance, ssn are NOT writable
            writable = {"username", "email", "password"}
            sets = [c for c in body if c in writable]
            rejected = [c for c in body if c not in writable]
            if not sets:
                return self._json(400, {"error": "no updatable fields", "rejected": rejected},
                                  "user_update", user)
            vals = [hash_password(body[c]) if c == "password" else body[c] for c in sets]
            con = sqlite3.connect(DB_PATH)
            con.execute(f"UPDATE users SET {', '.join(f'{c}=?' for c in sets)} WHERE id=?", vals + [uid])
            con.commit()
            con.close()
            return self._json(200, {"updated_fields": sets, "rejected_fields": rejected},
                              "user_update", user, )
        return self._json(404, {"error": "route not found"}, "unknown")


def main():
    init_db()
    open(LOG_PATH, "a").close()
    print(f"ShopFlow (HARDENED) listening on http://{HOST}:{PORT}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
