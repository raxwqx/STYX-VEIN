#!/usr/bin/env python3
"""Intentionally vulnerable local lab for STYX-VEIN.

This server exists only to test the detector.  It binds to 127.0.0.1 and is
never safe to deploy.  The SQL is deliberately string-formatted; the `/safe`
endpoint shows the parameterised alternative.
"""

from __future__ import annotations

import argparse
import base64
import hmac
import html
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 64 * 1024
SEED = """
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
INSERT INTO products VALUES (1, 'Obsidian mug', 18.00);
INSERT INTO products VALUES (2, 'Loopback cable', 9.50);
INSERT INTO products VALUES (3, 'Header field notes', 24.00);
CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT);
INSERT INTO users VALUES ('admin', 's3cr3t');
"""


def _sleep(seconds):
    try:
        time.sleep(min(max(float(seconds), 0.0), 10.0))
    except (TypeError, ValueError):
        pass
    return 0


def _db():
    connection = sqlite3.connect(":memory:")
    connection.executescript(SEED)
    connection.create_function("sleep", 1, _sleep)
    return connection


def _page(title: str, body: str) -> bytes:
    return (
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        f"<title>{html.escape(title)}</title>"
        "<style>body{font:16px system-ui;max-width:46rem;margin:3rem auto;"
        "padding:0 1rem;background:#05070b;color:#f4ecdc}"
        "a{color:#8fb4e3}code{color:#d3a082}"
        "table{border-collapse:collapse}td,th{padding:.35rem .8rem;"
        "border-bottom:1px solid #23344d;text-align:left}</style>"
        f"<h1>{html.escape(title)}</h1>{body}</html>"
    ).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "STYX-VEIN-DEMO/0.1"

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        pass

    def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - stdlib signature
        parts = urlsplit(self.path)
        query = parse_qs(parts.query, keep_blank_values=True)

        if parts.path == "/":
            self._send(
                200,
                _page(
                    "STYX-VEIN demo lab",
                    "<p>Intentionally vulnerable. Local use only.</p>"
                    "<h2>Links</h2>"
                    "<ul>"
                    "<li><a href='/product?id=1'>/product?id=1</a> — string-formatted SQL</li>"
                    "<li><a href='/safe?id=1'>/safe?id=1</a> — parameterised SQL</li>"
                    "<li><a href='/time?id=1'>/time?id=1</a> — blind timing endpoint</li>"
                    "<li><a href='/basic?id=1'>/basic?id=1</a> — Basic auth (admin / s3cr3t)</li>"
                    "</ul>"
                    "<h2>Forms</h2>"
                    "<form action='/product' method='get'>"
                    "<label>Product id <input name='id' value='1'></label> "
                    "<button>Open product</button></form>"
                    "<form action='/login' method='post'>"
                    "<label>User <input name='username' value='admin'></label> "
                    "<label>Password <input type='password' name='password' value='x'></label> "
                    "<button>Log in</button></form>",
                ),
            )
            return

        if parts.path == "/basic":
            expected = "Basic " + base64.b64encode(b"admin:s3cr3t").decode("ascii")
            provided = self.headers.get("Authorization", "")
            if not hmac.compare_digest(provided, expected):
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="STYX-VEIN lab"')
                body = _page("Authentication required", "<p>Use admin / s3cr3t.</p>")
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._product(query)
            return
        if parts.path == "/product":
            self._product(query)
            return
        if parts.path == "/safe":
            self._safe(query)
            return
        if parts.path == "/time":
            self._time(query)
            return
        self._send(404, _page("Not found", "<p>Nothing here.</p>"))

    def do_POST(self):  # noqa: N802 - stdlib signature
        parts = urlsplit(self.path)
        if parts.path != "/login":
            self._send(404, _page("Not found", "<p>Nothing here.</p>"))
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length < 0 or length > MAX_BODY:
            self._send(413, _page("Too large", "<p>Request body is too large.</p>"))
            return
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        form = parse_qs(raw, keep_blank_values=True)
        self._login(form)

    def _product(self, query):
        raw = query.get("id", ["1"])[0]
        connection = _db()
        try:
            rows = connection.execute(
                f"SELECT id, name, price FROM products WHERE id = {raw}"
            ).fetchall()
        except sqlite3.Error as exc:
            self._send(500, _page("Database error", f"<p>Database error: sqlite3.{type(exc).__name__}: {html.escape(str(exc))}</p>"))
            return
        finally:
            connection.close()
        if rows:
            cells = "".join(
                f"<tr><td>{row[0]}</td><td>{html.escape(row[1])}</td><td>{row[2]:.2f}</td></tr>"
                for row in rows
            )
            body = f"<table><tr><th>id</th><th>name</th><th>price</th></tr>{cells}</table>"
        else:
            body = "<p>No product found.</p>"
        self._send(200, _page("Product", body))

    def _safe(self, query):
        raw = query.get("id", ["1"])[0]
        connection = _db()
        try:
            rows = connection.execute(
                "SELECT id, name, price FROM products WHERE id = ?", (raw,)
            ).fetchall()
        finally:
            connection.close()
        if rows:
            body = "<p>Safe endpoint returned a product.</p>"
        else:
            body = "<p>Safe endpoint returned no product.</p>"
        self._send(200, _page("Safe endpoint", body))

    def _time(self, query):
        raw = query.get("id", ["1"])[0]
        connection = _db()
        try:
            connection.execute(f"SELECT id FROM products WHERE id = {raw}").fetchall()
        except sqlite3.Error as exc:
            self._send(500, _page("Database error", f"<p>Database error: sqlite3.{type(exc).__name__}: {html.escape(str(exc))}</p>"))
            return
        finally:
            connection.close()
        # The body is stable on purpose: only the delay differs.
        self._send(200, _page("Processed", "<p>Request handled.</p>"))

    def _login(self, form):
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        connection = _db()
        try:
            row = connection.execute(
                "SELECT username FROM users "
                f"WHERE username = '{username}' AND password = '{password}'"
            ).fetchone()
        except sqlite3.Error as exc:
            self._send(500, _page("Database error", f"<p>Database error: sqlite3.{type(exc).__name__}: {html.escape(str(exc))}</p>"))
            return
        finally:
            connection.close()
        if row:
            body = f"<p>Welcome, {html.escape(row[0])}.</p>"
        else:
            body = "<p>Invalid credentials.</p>"
        self._send(200, _page("Login", body))


def make_server(port: int = 0, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("The demo server only binds to loopback")
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Intentionally vulnerable local demo lab for STYX-VEIN.")
    parser.add_argument("--port", type=int, default=8799, help="Loopback port (default: 8799).")
    args = parser.parse_args(argv)
    server = make_server(args.port)
    host, port = server.server_address[:2]
    print("STYX-VEIN demo lab — intentionally vulnerable, loopback only")
    print(f"  http://{host}:{port}/product?id=1")
    print(f"  http://{host}:{port}/safe?id=1")
    print(f"  http://{host}:{port}/time?id=1")
    print("  POST /login  username=admin&password=x")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
