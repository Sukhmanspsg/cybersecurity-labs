"""Assess an isolated HTTP fixture; does not accept external targets."""
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie, CookieError
from threading import Thread
import json

HOST = "127.0.0.1"
BASE_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Set-Cookie": "session=synthetic-value; Path=/",
}
HARDENED_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Set-Cookie": "session=synthetic-value; Path=/; HttpOnly; Secure; SameSite=Strict",
}


@contextmanager
def fixture(hardened):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            headers = HARDENED_HEADERS if hardened else BASE_HEADERS
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(b"<html><body>Fictional account</body></html>")

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer((HOST, 0), Handler)
    worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    worker.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


def get_response(port):
    conn = HTTPConnection(HOST, port, timeout=2)
    try:
        conn.request("GET", "/")
        response = conn.getresponse()
        headers = response.getheaders()
        response.read()
        if response.status != 200:
            raise RuntimeError("unexpected fixture HTTP status")
        return headers
    finally:
        conn.close()


def assess(headers):
    """Check seven explicit requirements for the fictional HTML/session endpoint."""
    values = {}
    for name, value in headers:
        values.setdefault(name.lower(), []).append(value)

    def single(name):
        entries = values.get(name, [])
        return entries[0].strip() if len(entries) == 1 else ""

    csp = single("content-security-policy")
    directives = [part.strip().lower() for part in csp.split(";")]
    # Strict project-specific policies, not a general-purpose CSP parser.
    cookies = []
    for value in values.get("set-cookie", []):
        try:
            parsed = SimpleCookie()
            parsed.load(value)
            if "session" in parsed:
                cookies.append(parsed["session"])
        except CookieError:
            pass
    one_session = len(cookies) == 1
    session = cookies[0] if one_session else None
    checks = {
        "strict-csp": "default-src 'none'" in directives and len([d for d in directives if d.startswith("default-src ")]) == 1,
        "anti-framing": "frame-ancestors 'none'" in directives and len([d for d in directives if d.startswith("frame-ancestors ")]) == 1,
        "nosniff": single("x-content-type-options").lower() == "nosniff",
        "referrer-policy": single("referrer-policy").lower() == "no-referrer",
        "session-httponly": bool(session and session["httponly"]),
        "session-samesite": bool(session and session["samesite"].lower() == "strict"),
        "session-secure-attribute": bool(session and session["secure"]),
    }
    return {"checks": checks, "passed": sum(checks.values()), "total": len(checks),
            "failed": sorted(name for name, ok in checks.items() if not ok)}


def run():
    results = {}
    for hardened in (False, True):
        with fixture(hardened) as port:
            results["revised" if hardened else "original"] = assess(get_response(port))
    return {"scope": "self-created loopback HTTP fixtures only", **results,
            "transport": "HTTP; TLS and browser cookie enforcement not tested"}


if __name__ == "__main__":
    report = run()
    print(json.dumps(report, indent=2))
    raise SystemExit(1 if report["revised"]["failed"] else 0)
