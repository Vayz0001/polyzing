"""Receive Standard Webhooks on loopback. Put a TLS proxy in front for remote senders."""
import base64, hmac, os, re, time
from http.server import BaseHTTPRequestHandler, HTTPServer

prefix, encoded = os.environ["WEBHOOK_SECRET"].split("_", 1)
key = base64.b64decode(encoded, validate=True)
if prefix != "whsec" or not 24 <= len(key) <= 64:
    raise SystemExit("Expected a Standard Webhooks secret")

class Receiver(BaseHTTPRequestHandler):
    timeout = 5
    def do_POST(self):
        ident, stamp, sigs = (self.headers.get(f"webhook-{name}", "") for name in ("id", "timestamp", "signature"))
        size = self.headers.get("Content-Length", "")
        if not re.fullmatch(r"[0-9]{1,6}", size) or not 0 < int(size) <= 262144 or "Transfer-Encoding" in self.headers:
            return self.send_error(400)
        if not re.fullmatch(r"[!-~]{1,256}", ident) or "." in ident or not re.fullmatch(r"0|[1-9][0-9]{0,18}", stamp):
            return self.send_error(400)
        body = self.rfile.read(int(size))
        mac = hmac.digest(key, f"{ident}.{stamp}.".encode("ascii") + body, "sha256")
        expected = b"v1," + base64.b64encode(mac)
        signed = any(hmac.compare_digest(sig, expected) for sig in sigs.encode("latin-1").split(b" "))
        if len(body) != int(size) or abs(int(time.time()) - int(stamp)) > 300 or not signed:
            return self.send_error(401)
        print(ident, flush=True)
        self.send_response(204)
        self.end_headers()

with HTTPServer(("127.0.0.1", int(os.environ.get("WEBHOOK_PORT", "18082"))), Receiver) as server:
    server.serve_forever()
