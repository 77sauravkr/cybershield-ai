"""A deliberately weak API used only as a scan target on 127.0.0.1."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[str] = []

    def log_message(self, *_):
        pass

    def reply(self, code, body, **headers):
        data = body.encode()
        self.send_response(code)
        for k, v in {"Content-Type": "application/json", "Content-Length": str(len(data)), **headers}.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        Handler.seen.append(self.path)
        auth = self.headers.get("Authorization", "")
        extra = {}
        if origin := self.headers.get("Origin"):
            extra = {"Access_Control_Allow_Origin": origin, "Access_Control_Allow_Credentials": "true"}
        if self.path.startswith("/accounts/"):
            if "%27" in self.path:
                return self.reply(500, 'Traceback (most recent call last): File "/app/db.py", line 3 psycopg2.errors.SyntaxError')
            if not auth:
                return self.reply(401, '{"error":"login"}')
            return self.reply(200, json.dumps({"id": "A1", "name": "Asha", "balance": 10}))  # BOLA: any token works
        if self.path == "/public":
            return self.reply(200, '{"ok":true}', **extra)
        if self.path == "/admin/users":
            return self.reply(200, '[{"id":1,"password_hash":"x"}]')
        if self.path == "/.env":
            return self.reply(200, "DB_PASSWORD=x\nSECRET_KEY=y\n")
        return self.reply(200 if self.path == "/" else 404, "{}", **extra)

    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.reply(400, '{"error":"bad json"}')


def serve(port=18765):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    import threading

    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
