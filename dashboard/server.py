"""Dashboard service for the Secure MCP Gateway (FR-14, DD-14).

A separate, read-only service: it serves the static UI and proxies a fixed allow-list of admin API calls to the
gateway, adding the admin token server-side so it never reaches the browser. The only writes it forwards are
approval verdicts. Policies change through Git, not here.

  GATEWAY_ADMIN_URL=http://127.0.0.1:8081/admin GATEWAY_ADMIN_TOKEN=... python dashboard/server.py --port 8090
"""

from __future__ import annotations

import argparse
import json
import os
import re
import urllib.error
import urllib.request
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
RESULTS = Path(os.environ.get("EVAL_RESULTS_DIR", HERE.parent / "eval" / "results"))
ADMIN_URL = os.environ.get("GATEWAY_ADMIN_URL", "http://127.0.0.1:8081/admin").rstrip("/")
ADMIN_TOKEN = os.environ.get("GATEWAY_ADMIN_TOKEN", "")
POLICY_REPO_URL = os.environ.get("POLICY_REPO_URL", "")

GET_ROUTES = [r"^/stats$", r"^/decisions$", r"^/sessions$", r"^/sessions/[A-Za-z0-9_]+$", r"^/approvals$",
              r"^/agents$", r"^/servers$", r"^/pins$"]
POST_ROUTES = [r"^/approvals/apr_[A-Za-z0-9]+/(approve|reject)$"]


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(STATIC), **kw)

    def log_message(self, fmt, *args):  # quieter logs
        pass

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
                         "connect-src 'self'; frame-ancestors 'none'")
        super().end_headers()

    def _json(self, status: int, body) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _proxy(self, method: str, path: str, query: str, body: bytes | None) -> None:
        url = ADMIN_URL + path + (("?" + query) if query else "")
        req = urllib.request.Request(url, data=body, method=method,
                                     headers={"Authorization": f"Bearer {ADMIN_TOKEN}",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                payload = r.read()
                status = r.status
        except urllib.error.HTTPError as e:
            payload, status = e.read(), e.code
        except Exception as e:  # gateway down
            self._json(502, {"error": f"gateway admin API unreachable: {e.__class__.__name__}"})
            return
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/api/config":
            return self._json(200, {"policyRepoUrl": POLICY_REPO_URL})
        if path == "/api/eval":
            reports = []
            for p in sorted(RESULTS.glob("report-*.json")):
                try:
                    reports.append({"name": p.stem, **json.loads(p.read_text(encoding="utf-8"))})
                except Exception:
                    continue
            return self._json(200, reports)
        if path.startswith("/api/"):
            sub = path[4:]
            if any(re.match(rx, sub) for rx in GET_ROUTES):
                return self._proxy("GET", sub, query, None)
            return self._json(404, {"error": "not found"})
        if path in ("", "/"):
            self.path = "/index.html"
        return super().do_GET()

    def do_POST(self):
        path = self.path.partition("?")[0]
        sub = path[4:] if path.startswith("/api/") else ""
        if not any(re.match(rx, sub) for rx in POST_ROUTES):
            return self._json(404, {"error": "not found"})
        if self.headers.get("X-Requested-With") != "dashboard":  # simple CSRF guard
            return self._json(403, {"error": "missing X-Requested-With"})
        length = min(int(self.headers.get("Content-Length") or 0), 16 * 1024)
        body = self.rfile.read(length) if length else b"{}"
        return self._proxy("POST", sub, "", body)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=os.environ.get("DASHBOARD_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("DASHBOARD_PORT", "8090")))
    args = ap.parse_args()
    if not ADMIN_TOKEN:
        print("warning: GATEWAY_ADMIN_TOKEN is not set; API calls will fail")
    print(f"dashboard on http://{args.host}:{args.port}")
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
