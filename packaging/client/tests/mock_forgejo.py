#!/usr/bin/env python3
# Mock of the Forgejo endpoints used by publish.sh. Test helper only: it listens on 127.0.0.1 and never
# contacts a real server.
#
# Usage: mock_forgejo.py <port> <log-file>
# Environment:
#   MOCK_TOKEN              expected token; requests with another token get HTTP 401
#   MOCK_FAIL_DEB           HTTP status returned for Debian uploads (default: normal behaviour)
#   MOCK_FAIL_RPM           HTTP status returned for RPM uploads
#   MOCK_FAIL_RELEASE       HTTP status returned when creating a release
#   MOCK_ASSET_BASE         base URL put into browser_download_url (default: this mock)
#   MOCK_REDIRECT_REGISTRY  if set, downloads of registry packages answer 302 to /redirected/...
#   MOCK_REDIRECT_ASSETS    if set, downloads of release assets answer 302 to /redirected/...
#   MOCK_SEED_ASSET         NAME=PATH: start with release v0.1.0 that already holds this asset
#                           (content read from PATH)
#
# Package uploads are recognised by their file name, which the test packages carry in their first line
# ("fake package content for <file name>"). Real Forgejo reads the name from the package metadata.
import http.server
import json
import os
import re
import sys
import threading

PORT = int(sys.argv[1])
LOG = sys.argv[2]
TOKEN = os.environ.get("MOCK_TOKEN", "")
FAIL_DEB = int(os.environ.get("MOCK_FAIL_DEB", "0") or 0)
FAIL_RPM = int(os.environ.get("MOCK_FAIL_RPM", "0") or 0)
FAIL_RELEASE = int(os.environ.get("MOCK_FAIL_RELEASE", "0") or 0)
ASSET_BASE = os.environ.get("MOCK_ASSET_BASE") or "http://127.0.0.1:%d" % PORT
REDIRECT_REGISTRY = bool(os.environ.get("MOCK_REDIRECT_REGISTRY"))
REDIRECT_ASSETS = bool(os.environ.get("MOCK_REDIRECT_ASSETS"))

PACKAGE_NAME = re.compile(rb"^fake package content for (\S+)\n")
DEB_UPLOAD = re.compile(r"^/api/packages/([^/]+)/debian/pool/stable/main/upload$")
RPM_UPLOAD = re.compile(r"^/api/packages/([^/]+)/rpm/upload$")
DEB_DOWNLOAD = re.compile(r"^/api/packages/([^/]+)/debian/pool/stable/main/([^/]+)$")
RPM_DOWNLOAD = re.compile(r"^/api/packages/([^/]+)/rpm/package/([^/]+)/([^/]+)/([^/]+)$")
RELEASE_BY_TAG = re.compile(r"^/api/v1/repos/([^/]+)/([^/]+)/releases/tags/([^/]+)$")
RELEASES = re.compile(r"^/api/v1/repos/([^/]+)/([^/]+)/releases$")
ASSETS = re.compile(r"^/api/v1/repos/([^/]+)/([^/]+)/releases/(\d+)/assets$")
ASSET_DOWNLOAD = re.compile(r"^/download/([^/]+)$")

STATE = {"files": {}, "release": None, "assets": []}  # files: name -> bytes; assets: dicts with content
LOCK = threading.Lock()


def seed():
    spec = os.environ.get("MOCK_SEED_ASSET", "")
    if not spec:
        return
    name, _, path = spec.partition("=")
    with open(path, "rb") as handle:
        content = handle.read()
    STATE["release"] = {"id": 7, "tag_name": "v0.1.0"}
    STATE["assets"].append({"id": 1, "name": name, "content": content})


def log(line):
    with open(LOG, "a") as handle:
        handle.write(line + "\n")


def multipart_file(body, content_type):
    """Returns the bytes of the form field 'attachment' from a multipart body."""
    match = re.search(r"boundary=([^;]+)", content_type)
    if not match:
        return body
    boundary = b"--" + match.group(1).strip('"').encode()
    for part in body.split(boundary):
        head, sep, data = part.partition(b"\r\n\r\n")
        if sep and b'name="attachment"' in head:
            return data[:-2] if data.endswith(b"\r\n") else data
    return None


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        pass  # request lines are written by log()

    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_bytes(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def redirect(self):
        self.send_response(302)
        self.send_header("Location", "http://127.0.0.1:%d/redirected%s" % (PORT, self.path))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def read_body(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(length) if length else b""

    def authorized(self, body_len):
        auth = self.headers.get("Authorization", "")
        ok = bool(TOKEN) and auth == "token " + TOKEN
        log("%s %s auth_ok=%s token_in_url=%s body=%d" % (
            self.command, self.path.split("?")[0], ok,
            TOKEN in self.path if TOKEN else False, body_len))
        if not ok:
            self.send_json(401, {"message": "invalid token"})
        return ok

    def do_PUT(self):
        body = self.read_body()
        if not self.authorized(len(body)):
            return
        path = self.path.split("?")[0]
        if DEB_UPLOAD.match(path):
            if FAIL_DEB:
                return self.send_json(FAIL_DEB, {"message": "injected failure"})
            return self.upload(body)
        if RPM_UPLOAD.match(path):
            if FAIL_RPM:
                return self.send_json(FAIL_RPM, {"message": "injected failure"})
            return self.upload(body)
        self.send_json(404, {"message": "unknown route"})

    def upload(self, body):
        match = PACKAGE_NAME.match(body)
        name = match.group(1).decode() if match else "unnamed"
        with LOCK:
            if name in STATE["files"]:
                return self.send_json(409, {"message": "package already exists"})
            STATE["files"][name] = body
        self.send_json(201, {"message": "created"})

    def do_GET(self):
        if self.path == "/__health":
            # Readiness probe for the test driver; not logged.
            return self.send_json(200, {"status": "up"})
        if not self.authorized(0):
            return
        path = self.path.split("?")[0]
        if path.startswith("/redirected/"):
            return self.send_json(404, {"message": "redirect target reached"})
        match = DEB_DOWNLOAD.match(path)
        if match:
            return self.registry_download(match.group(2))
        match = RPM_DOWNLOAD.match(path)
        if match:
            name, version, arch = match.group(2), match.group(3), match.group(4)
            return self.registry_download("%s-%s.%s.rpm" % (name, version, arch))
        match = RELEASE_BY_TAG.match(path)
        if match:
            with LOCK:
                release = STATE["release"]
            if release and release["tag_name"] == match.group(3):
                return self.send_json(200, release)
            return self.send_json(404, {"message": "release not found"})
        match = ASSETS.match(path)
        if match:
            with LOCK:
                assets = [{"id": a["id"], "name": a["name"],
                           "browser_download_url": ASSET_BASE + "/download/" + a["name"]}
                          for a in STATE["assets"]]
            return self.send_json(200, assets)
        match = ASSET_DOWNLOAD.match(path)
        if match:
            if REDIRECT_ASSETS:
                return self.redirect()
            with LOCK:
                found = [a["content"] for a in STATE["assets"] if a["name"] == match.group(1)]
            if found:
                return self.send_bytes(found[0])
            return self.send_json(404, {"message": "asset not found"})
        self.send_json(404, {"message": "unknown route"})

    def registry_download(self, filename):
        if REDIRECT_REGISTRY:
            return self.redirect()
        with LOCK:
            body = STATE["files"].get(filename)
        if body is None:
            return self.send_json(404, {"message": "package not found"})
        self.send_bytes(body)

    def do_POST(self):
        body = self.read_body()
        if not self.authorized(len(body)):
            return
        path, _, query = self.path.partition("?")
        if RELEASES.match(path):
            if FAIL_RELEASE:
                return self.send_json(FAIL_RELEASE, {"message": "injected failure"})
            data = json.loads(body.decode() or "{}")
            with LOCK:
                if STATE["release"] is None:
                    STATE["release"] = {"id": 7, "tag_name": data.get("tag_name", "")}
                release = STATE["release"]
            return self.send_json(201, release)
        match = ASSETS.match(path)
        if match:
            name = dict(p.split("=", 1) for p in query.split("&") if "=" in p).get("name", "")
            content = multipart_file(body, self.headers.get("Content-Type", ""))
            if content is None:
                return self.send_json(400, {"message": "no attachment field"})
            with LOCK:
                if any(a["name"] == name for a in STATE["assets"]):
                    return self.send_json(409, {"message": "asset exists"})
                STATE["assets"].append({"id": len(STATE["assets"]) + 1, "name": name,
                                        "content": content})
            return self.send_json(201, {"name": name})
        self.send_json(404, {"message": "unknown route"})


if __name__ == "__main__":
    seed()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    server.serve_forever()
