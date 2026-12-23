#!/usr/bin/env python3
"""A fake Nextcloud for testing Login Flow v2 on the emulator (never for real data).

Serves the login flow on 127.0.0.1:PORT (default 8081); opening the login page approves
it. WebDAV under /remote.php/dav/files/alice/ is proxied to an rclone WebDAV server that
must run on 127.0.0.1:8082 with --baseurl /remote.php/dav/files/alice --user alice
--pass apppw. Use `adb reverse tcp:8081 tcp:8081` so the emulator reaches it.
"""
import base64, http.client, http.server, json, sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
BASE = f"http://127.0.0.1:{PORT}"
state = {"approved": False}
AUTH = "Basic " + base64.b64encode(b"alice:apppw").decode()

class H(http.server.BaseHTTPRequestHandler):
    def send(self, code, body=b"", ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        p = self.path
        if p == "/index.php/login/v2" and self.command == "POST":
            state["approved"] = False
            return self.send(200, json.dumps({"poll": {"token": "tok", "endpoint": BASE + "/login/v2/poll"}, "login": BASE + "/login/v2/flow/tok"}).encode())
        if p.startswith("/login/v2/flow/"):
            state["approved"] = True
            return self.send(200, b"<h1>Rootvault approved</h1><p>Go back to the app.</p>", "text/html")
        if p == "/login/v2/poll":
            if not state["approved"]:
                return self.send(404, b"{}")
            return self.send(200, json.dumps({"server": BASE, "loginName": "alice", "appPassword": "apppw"}).encode())
        if p.startswith("/ocs/v1.php/cloud/user"):
            if self.headers.get("Authorization") != AUTH:
                return self.send(401)
            return self.send(200, json.dumps({"ocs": {"data": {"id": "alice"}}}).encode())
        if p.startswith("/remote.php/dav/files/alice"):
            c = http.client.HTTPConnection("127.0.0.1", 8082)
            hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection")}
            c.request(self.command, p, body=body or None, headers=hdrs)
            r = c.getresponse()
            data = r.read()
            self.send_response(r.status)
            for k, v in r.getheaders():
                if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.send(404)

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self.handle_any
        raise AttributeError(name)

    def log_message(self, *a):
        pass

http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
