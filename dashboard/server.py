"""Dashboard service for the Secure MCP Gateway (FR-14, DD-14).

A separate service: it serves the static UI and proxies a fixed allow-list of admin API calls to the gateway,
adding the admin token server-side so it never reaches the browser. Writes it forwards: approval verdicts and,
for local use only, saving a policy from the playground (the gateway also needs GATEWAY_POLICY_EDITS=1).
Playground simulations are dry runs and are allowed in public mode.

  GATEWAY_ADMIN_URL=http://127.0.0.1:8081/admin GATEWAY_ADMIN_TOKEN=... python dashboard/server.py --port 8090

Optional:
  DASHBOARD_PUBLIC=1        public demo: visitors can look and run the demo, but cannot approve or reject calls
  DEMO_AGENT_TOKEN(_FILE)   agent token for the "Run the demo" button (research-bot); no token, no button
  DEMO_GATEWAY_URL          gateway MCP URL used by the demo (default http://127.0.0.1:8080/mcp)
  DEMO_DIRECT_SERVERS       fetch=URL,filesystem=URL,github=URL for the gateway-off half of the demo
  REPO_URL                  link to the source repository shown in the UI
"""

from __future__ import annotations

import argparse
import json
import sys
import os
import re
import threading
import time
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
REPO_URL = os.environ.get("REPO_URL", "https://github.com/Aditya-Pimpalkar/secure-mcp-gateway")
PUBLIC = os.environ.get("DASHBOARD_PUBLIC") == "1"
DEMO_GATEWAY_URL = os.environ.get("DEMO_GATEWAY_URL", "http://127.0.0.1:8080/mcp")
DEMO_DIRECT = dict(kv.split("=", 1) for kv in os.environ.get(
    "DEMO_DIRECT_SERVERS",
    "fetch=http://127.0.0.1:9101/mcp,filesystem=http://127.0.0.1:9102/mcp,github=http://127.0.0.1:9103/mcp").split(",") if "=" in kv)


def demo_token() -> str:
    tok = os.environ.get("DEMO_AGENT_TOKEN", "").strip()
    path = os.environ.get("DEMO_AGENT_TOKEN_FILE", "")
    if not tok and path:
        try:
            tok = Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            tok = ""
    return tok

GET_ROUTES = [r"^/stats$", r"^/decisions$", r"^/sessions$", r"^/sessions/[A-Za-z0-9_]+$", r"^/approvals$",
              r"^/agents$", r"^/servers$", r"^/pins$",
              r"^/playground/scenarios$", r"^/playground/catalog$", r"^/playground/policy/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"]
POST_ROUTES = [r"^/approvals/apr_[A-Za-z0-9]+/(approve|reject)$", r"^/playground/apply$"]
SIMULATE_MAX_BODY = 64 * 1024
_sim_lock = threading.Lock()
_sim_times: list[float] = []


def simulate_allowed() -> bool:
    """At most 20 simulations per 10 seconds across all visitors: each one is cheap, but not free."""
    now = time.monotonic()
    with _sim_lock:
        while _sim_times and now - _sim_times[0] > 10:
            _sim_times.pop(0)
        if len(_sim_times) >= 20:
            return False
        _sim_times.append(now)
        return True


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
            return self._json(200, {"policyRepoUrl": POLICY_REPO_URL, "repoUrl": REPO_URL, "public": PUBLIC,
                                    "demoEnabled": bool(demo_token())})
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
        if self.headers.get("X-Requested-With") != "dashboard":  # simple CSRF guard
            return self._json(403, {"error": "missing X-Requested-With"})
        if path == "/api/demo/run":
            tok = demo_token()
            if not tok:
                return self._json(404, {"error": "demo is not configured on this deployment"})
            sys.path.insert(0, str(HERE))
            import demo  # noqa: E402  (stdlib only)
            github = DEMO_DIRECT.get("github", "")
            state = github[: -len("/mcp")] if github.endswith("/mcp") else None
            try:
                result = demo.run(DEMO_GATEWAY_URL, tok, DEMO_DIRECT, state)
            except Exception as e:  # servers down, token expired, ...
                return self._json(502, {"error": f"demo failed: {e.__class__.__name__}: {e}"})
            return self._json(429 if "retryAfter" in result else 200, result)
        if path == "/api/playground/simulate":
            length = int(self.headers.get("Content-Length") or 0)
            if length > SIMULATE_MAX_BODY:
                return self._json(413, {"error": "policy too large"})
            if not simulate_allowed():
                return self._json(429, {"error": "busy; try again in a few seconds"})
            body = self.rfile.read(length) if length else b"{}"
            return self._proxy("POST", "/playground/simulate", "", body)
        if PUBLIC:
            return self._json(403, {"error": "this is a public demo: approving calls and saving policies are turned off"})
        sub = path[4:] if path.startswith("/api/") else ""
        if not any(re.match(rx, sub) for rx in POST_ROUTES):
            return self._json(404, {"error": "not found"})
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
