"""In-memory stand-in for the Himitsu REST API v1 routes pazz-backend-himitsu uses, for scripts/e2e-himitsu.sh.

Response shapes follow https://github.com/sirsjg/himitsu (apps/api/src/index.ts). Not a server to keep secrets in."""
import json
import os
import re
import sys
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

TOKEN = "himi_test_secret"
PROJECT = sys.argv[2]
ENVS = {slug: str(uuid.uuid4()) for slug in ("development", "staging", "production")}
SECRETS = {}  # id -> dict
LOG = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def err(self, code, c):
        self.send(code, {"error": {"code": c, "message": c, "requestId": "r"}})

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n)) if n else {}

    def empty_json(self):
        # Fastify refuses a JSON content type with no body; Himitsu answers 500
        return "json" in (self.headers.get("Content-Type") or "") and not int(self.headers.get("Content-Length") or 0)

    def page(self, items, q):
        lim, off = int(q.get("limit", ["50"])[0]), int(q.get("offset", ["0"])[0])
        lim = min(lim, 100)
        self.send(200, {"data": items[off:off + lim], "meta": {"limit": lim, "offset": off, "total": len(items)}})

    def meta(self, s):
        return {k: v for k, v in s.items() if k != "value"}

    def route(self, method):
        if self.path == "/dump":
            return self.send(200, {"secrets": list(SECRETS.values()), "log": LOG, "envs": ENVS})
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self.err(401, "UNAUTHENTICATED")
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        p = u.path
        LOG.append(f"{method} {p}")
        if m := re.fullmatch(r"/api/v1/projects/([^/]+)/environments", p):
            if m[1] != PROJECT:
                return self.err(404, "NOT_FOUND")
            return self.page([{"id": i, "slug": s, "name": s, "deletedAt": None} for s, i in ENVS.items()], q)
        if m := re.fullmatch(r"/api/v1/projects/([^/]+)/environments/([^/]+)/secrets(/bulk-get)?", p):
            env = m[2]
            here = [s for s in SECRETS.values() if s["environmentId"] == env]
            if method == "GET" and not m[3]:
                return self.page([self.meta(s) for s in here], q)
            b = self.body()
            if m[3]:
                return self.send(200, {"data": {s["key"]: s["value"] for s in here if s["key"] in b["keys"]}})
            if any(s["key"] == b["key"] for s in here):
                return self.err(409, "CONFLICT")
            if not re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*", b["key"]) and not b.get("allowNonConformingKey"):
                return self.err(400, "KEY_CONVENTION")
            sid = str(uuid.uuid4())
            SECRETS[sid] = {"id": sid, "projectId": m[1], "environmentId": env, "key": b["key"],
                            "value": b["value"], "notes": b.get("notes"), "currentVersion": 1}
            return self.send(201, {"data": self.meta(SECRETS[sid])})
        if m := re.fullmatch(r"/api/v1/secrets/([^/]+)", p):
            s = SECRETS.get(m[1])
            if s is None:
                return self.err(404, "NOT_FOUND")
            if method == "DELETE":
                if self.empty_json():
                    return self.err(500, "INTERNAL_ERROR")
                del SECRETS[m[1]]
                return self.send(200, {"data": self.meta(s)})
            b = self.body()
            if self.headers.get("If-Match") not in (None, str(s["currentVersion"])):
                return self.err(409, "VERSION_CONFLICT")
            s.update({k: v for k, v in b.items() if k in ("value", "notes")})
            s["currentVersion"] += 1
            return self.send(200, {"data": self.meta(s)})
        if p == "/dump":
            return self.send(200, {"secrets": list(SECRETS.values()), "log": LOG, "envs": ENVS})
        self.err(404, "NOT_FOUND")

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PATCH(self):
        self.route("PATCH")

    def do_DELETE(self):
        self.route("DELETE")


srv = HTTPServer(("127.0.0.1", int(sys.argv[1])), H)
# with port 0 and a file to write the port to, no other process can take the port between a
# caller picking it and the stub binding it
if len(sys.argv) > 3:
    open(sys.argv[3] + ".tmp", "w").write(str(srv.server_port))
    os.rename(sys.argv[3] + ".tmp", sys.argv[3])
srv.serve_forever()
