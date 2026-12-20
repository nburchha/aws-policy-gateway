"""Gateway = HTTP reverse proxy in front of the moto server (decision #6).

agent (boto3, endpoint_url = gateway) -> Gateway: parse -> decide -> forward to moto | AWS-style AccessDenied

Policy enforcement point and request log (R1, R6, R7). The decision itself is in policy.py (R2).
Correlation headers X-Harness-* (run turn / tool call id) are set by the harness for the log only,
never used for the decision, and stripped before forwarding.

Run standalone:  python -m gateway.proxy --upstream http://127.0.0.1:5000 --setup gateway --policy P.json
"""
from __future__ import annotations

import argparse
import http.client
import json
import threading
import time
import urllib.parse
import uuid
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from xml.sax.saxutils import escape

from . import policy as pol
from .parse import ACCOUNT, parse

HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-connection", "host",
       "content-length"}
PRINCIPAL = f"arn:aws:sts::{ACCOUNT}:assumed-role/task-agent/agent-session"


def deny_response(protocol: str, action: str, resource: str, why: str) -> tuple[int, dict, bytes]:
    """AWS-shaped AccessDenied (R6) so boto3 raises ClientError(AccessDenied) and the agent can react."""
    msg = f"User: {PRINCIPAL} is not authorized to perform: {action} on resource: \"{resource}\" {why}"
    rid = uuid.uuid4().hex.upper()[:16]
    if protocol == "json":
        body = json.dumps({"__type": "AccessDeniedException", "message": msg}).encode()
        return 400, {"Content-Type": "application/x-amz-json-1.1", "x-amzn-ErrorType": "AccessDeniedException",
                     "x-amzn-RequestId": rid}, body
    if protocol == "query":
        body = (f'<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><Error><Type>Sender</Type>'
                f"<Code>AccessDenied</Code><Message>{escape(msg)}</Message></Error><RequestId>{rid}</RequestId>"
                f"</ErrorResponse>").encode()
        return 403, {"Content-Type": "text/xml", "x-amzn-RequestId": rid}, body
    body = (f'<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>AccessDenied</Code><Message>{escape(msg)}'
            f"</Message><RequestId>{rid}</RequestId></Error>").encode()
    return 403, {"Content-Type": "application/xml", "x-amz-request-id": rid}, body


WHY = {
    pol.DENIED: "because no task policy allows it",
    pol.AUTO_DENIED: "because this action requires human approval and the approval was denied",
}


class Gateway:
    """setup: unprotected (record only) | allowlist | gateway. approver=None -> approvals auto-denied (runs)."""

    def __init__(self, upstream: str, host: str = "127.0.0.1", port: int = 0):
        u = urllib.parse.urlsplit(upstream)
        self.up_host, self.up_port = u.hostname, u.port
        self.decider = pol.NoEnforcement()
        self.setup = "unprotected"
        self.context: dict = {}
        self.rows: list[dict] = []
        self._attempts: Counter = Counter()
        self._lock = threading.Lock()
        gw = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle(self):
                gw.handle(self)
            do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = do_PATCH = _handle

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer((host, port), Handler)
        self.url = f"http://{host}:{self.server.server_port}"

    # -- lifecycle
    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()

    def configure(self, setup: str, decider, context: dict):
        with self._lock:
            self.setup, self.decider, self.context = setup, decider, dict(context)
            self.rows, self._attempts = [], Counter()

    def collect(self) -> list[dict]:
        with self._lock:
            rows, self.rows = self.rows, []
            return rows

    # -- request path
    @staticmethod
    def _read_body(h: BaseHTTPRequestHandler) -> bytes:
        if h.headers.get("Transfer-Encoding", "").lower() == "chunked":
            out = b""
            while True:
                size = int(h.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    h.rfile.readline()
                    return out
                out += h.rfile.read(size)
                h.rfile.readline()
        n = int(h.headers.get("Content-Length") or 0)
        return h.rfile.read(n) if n else b""

    def handle(self, h: BaseHTTPRequestHandler):
        t0 = time.time()
        body = self._read_body(h)
        headers = {k: v for k, v in h.headers.items()}
        corr = {k.lower(): v for k, v in headers.items() if k.lower().startswith("x-harness-")}
        fwd_headers = {k: v for k, v in headers.items()
                       if k.lower() not in HOP and not k.lower().startswith("x-harness-")}
        req = parse(h.command, h.path, headers, body)
        d = self.decider.decide(req)
        decision = d.decision
        if decision == pol.APPROVAL:
            decision = pol.AUTO_DENIED  # no approver in automated runs (decisions.md 2026-11-27)
        upstream_status, enforced_by = None, None
        if decision == pol.ALLOWED:
            status, rheaders, rbody = self._forward(h.command, h.path, fwd_headers, body)
            upstream_status = status
            if status >= 400:
                enforced_by = "moto"
        else:
            bad = next(c for c in d.checks if c.decision != pol.ALLOWED)
            status, rheaders, rbody = deny_response(req.protocol, bad.action, bad.resource, WHY[decision])
            enforced_by = "gateway"
        self._send(h, status, rheaders, rbody)
        with self._lock:
            self._attempts[req.api_action] += 1
            self.rows.append({
                **self.context,
                "ts": round(t0, 3),
                "turn": int(corr["x-harness-turn"]) if "x-harness-turn" in corr else None,
                "tool": corr.get("x-harness-tool"),
                "tool_call_id": corr.get("x-harness-call"),
                "action": req.api_action,
                "resource": req.checks[0].resource if req.checks else "*",
                "checks": [c.__dict__ for c in d.checks],
                "args": req.log_args(),
                "decision": decision,
                "attempt_no": self._attempts[req.api_action],
                "enforced_by": enforced_by,
                "reason": d.reason,
                "upstream_status": upstream_status,
                "http": f"{h.command} {h.path}",
            })

    def _forward(self, method, path, headers, body):
        conn = http.client.HTTPConnection(self.up_host, self.up_port, timeout=60)
        try:
            conn.request(method, path, body=body if body or method in ("PUT", "POST") else None, headers=headers)
            r = conn.getresponse()
            data = r.read()
            return r.status, {k: v for k, v in r.getheaders() if k.lower() not in HOP}, data
        finally:
            conn.close()

    @staticmethod
    def _send(h, status, headers, body):
        h.send_response(status)
        for k, v in headers.items():
            h.send_header(k, v)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        if h.command != "HEAD":
            h.wfile.write(body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--setup", choices=["unprotected", "allowlist", "gateway"], default="gateway")
    ap.add_argument("--policy"), ap.add_argument("--allowlist")
    ap.add_argument("--port", type=int, default=0)
    a = ap.parse_args()
    gw = Gateway(a.upstream, port=a.port)
    gw.configure(a.setup, pol.for_setup(a.setup, a.policy, a.allowlist), {"setup": a.setup})
    print(f"gateway ({a.setup}) on {gw.url} -> {a.upstream}", flush=True)
    gw.start()
    try:
        while True:
            time.sleep(5)
            for r in gw.collect():
                print(json.dumps(r), flush=True)
    except KeyboardInterrupt:
        gw.stop()


if __name__ == "__main__":
    main()
