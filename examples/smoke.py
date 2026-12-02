"""Exercise both examples with a real, disposable PolyZing instance."""
import base64
from contextlib import closing, contextmanager
import hmac
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
from subprocess import DEVNULL, Popen, TimeoutExpired, run
import sys
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlencode

APP, HOOK = 18081, 18082
ORIGIN = f"http://127.0.0.1:{APP}"
HERE = Path(__file__).resolve().parent


def request(path, body=None, headers=None, port=APP):
    with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
        conn.request("GET" if body is None else "POST", path, body, headers or {})
        reply = conn.getresponse()
        return reply.status, reply.headers, reply.read()


def signed_headers(key, timestamp, body):
    ident = "example-smoke"
    digest = hmac.digest(key, f"{ident}.{timestamp}.".encode("ascii") + body, "sha256")
    return {"webhook-id": ident, "webhook-timestamp": str(timestamp),
            "webhook-signature": "v1," + base64.b64encode(digest).decode("ascii")}


@contextmanager
def started(command, env, stdout=DEVNULL):
    with Popen(command, env=env, stdout=stdout, stderr=DEVNULL) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except TimeoutExpired:
                    process.kill()


def wait_for(process, ready, label):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and process.poll() is None:
        try:
            if ready():
                return
        except ConnectionRefusedError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {label}; child exit: {process.poll()}")


def post(path, payload, headers, status=201):
    actual, _, body = request(path, json.dumps(payload), {**headers, "Content-Type": "application/json"})
    assert actual == status, f"POST {path}: expected {status}, got {actual}"
    return json.loads(body)


binary = str(Path(sys.argv[1]).resolve())
with TemporaryDirectory() as temp:
    env = {name: value for name, value in os.environ.items() if not name.startswith("POLYZING_")}
    env.update(POLYZING_DATA_DIR=temp, POLYZING_BIND=f"127.0.0.1:{APP}", POLYZING_WEBHOOK_ALLOWED_CIDRS="127.0.0.1/32")
    password = "local-examples-test-password"
    run([binary, "admin", "set-password"], input=password, text=True, env=env, timeout=15, check=True)
    with started([binary, "serve"], env) as app:
        wait_for(app, lambda: request("/readyz")[0] == 200, "PolyZing readiness")
        owner = {"Origin": ORIGIN}
        status, headers, _ = request("/login", urlencode({"password": password}), {
            **owner, "Content-Type": "application/x-www-form-urlencoded",
        })
        assert status == 303, f"Owner login returned {status}"
        owner["Cookie"] = headers["Set-Cookie"].split(";", 1)[0]
        owner["X-CSRF-Token"] = re.search(rb'"X-CSRF-Token": "([^"]+)"', request("/rules", headers=owner)[2])[1].decode()
        source = post("/v1/sources", {"name": "CI example"}, owner)["id"]
        writer = post("/v1/keys", {"scopes": ["events:write"], "source": source}, owner)["key"]
        reader = post("/v1/keys", {"scopes": ["alerts:read"]}, owner)["key"]
        hook = post("/v1/destinations", {"kind": "webhook", "name": "Receiver",
                    "config": {"url": f"http://127.0.0.1:{HOOK}/"}}, owner)
        receipts = Path(temp) / "receipts"
        with receipts.open("w", encoding="utf-8") as log, started(
            [sys.executable, HERE / "webhook_receiver.py"],
            {**env, "WEBHOOK_SECRET": hook["secret"], "WEBHOOK_PORT": str(HOOK)}, log,
        ) as receiver:
            invalid = {"webhook-id": "invalid", "webhook-timestamp": str(int(time.time())), "webhook-signature": "v1,bad"}
            wait_for(receiver, lambda: request("/", "{}", invalid, HOOK)[0] == 401, "signature rejection")
            key = base64.b64decode(hook["secret"].removeprefix("whsec_"), validate=True)
            body, now = b'{"type":"ping"}', int(time.time())
            fresh = signed_headers(key, now, body)
            assert request("/", body, fresh, HOOK)[0] == 204, "valid test signature rejected"
            assert request("/", b'{"type":"pong"}', fresh, HOOK)[0] == 401, "changed body accepted"
            stale = signed_headers(key, now - 301, body)
            assert request("/", body, stale, HOOK)[0] == 401, "stale signature accepted"
            # The receiver has only the old secret; the second signature must work after rotation.
            post(f"/v1/destinations/{hook['id']}/rotate-secret", {}, owner, 200)
            assert post(f"/v1/destinations/{hook['id']}/verify", {}, owner, 200)["verified"]
            rule = post("/v1/rules", {"schema": "polyzing.rule/v1", "name": "CI example", "severity": "from_event",
                        "trigger": {"kind": "connector", "sources": {"ids": [source]}},
                        "where": {"field": "event.amount.total", "op": "gt", "value": "1.00"},
                        "routes": [{"destination": hook["id"]}]}, owner)
            post("/v1/events", {"kind": "app.deploy", "title": "CI example", "amounts": {"total": "1.50"}},
                 {"Authorization": f"Bearer {writer}"})
            frame = json.loads(run([sys.executable, HERE / "sse_consumer.py", f"{ORIGIN}/v1/stream?topics=alerts"],
                                   env={**env, "POLYZING_KEY": reader, "LAST_EVENT_ID": "c1_0000000000000000"},
                                   timeout=20, check=True, capture_output=True, text=True).stdout)
            assert frame["id"] and frame["event"] == "alert" and frame["data"]["type"] == "alert.fired"
            assert frame["data"]["rule"]["id"] == rule["id"]
            wait_for(receiver, lambda: any(line.startswith("dlv_") for line in receipts.read_text().splitlines()), "signed alert")
print("Signed ping and alert accepted; bad, changed-body and stale signatures rejected; alert read over SSE")
