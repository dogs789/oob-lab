#!/usr/bin/env python3
"""
OOB interaction server for an ISOLATED LAB.

Three listeners, all internal to the lab network:
  - DNS   (udp/53)  : logs any lookup under *.oob.lab and answers it with LISTENER_IP,
                      so the follow-up HTTP callback also lands here. Decodes base32
                      data smuggled in the left-most label.
  - HTTP  (tcp/80)  : logs every inbound callback (path, query, headers, body) and
                      decodes base32/base64 data carried in ?d= / body.
  - ADMIN (tcp/8081): read-only JSON API for the verifier. /hits?token=... /reset

A "hit" on DNS or HTTP carrying the per-attack token is the proof that the target
actually made an outbound request. A 200 on the front channel never reaches here.
"""
import base64
import json
import os
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from dnslib import RR, QTYPE, A, DNSRecord
from dnslib.server import DNSServer, BaseResolver

LISTENER_IP = os.environ.get("LISTENER_IP", "172.28.0.10")
ZONE = os.environ.get("OOB_ZONE", "oob.lab").strip(".").lower()
DATA_FILE = os.environ.get("DATA_FILE", "/data/hits.jsonl")

_lock = threading.Lock()
_hits = []  # in-memory list of hit dicts


def _now():
    return datetime.now(timezone.utc).isoformat()


def _try_decode(label: str):
    """Best-effort decode of smuggled data (base32 first, then base64)."""
    if not label:
        return None
    s = label.strip()
    for name, fn, pad in (
        ("base32", base64.b32decode, 8),
        ("base64", base64.b64decode, 4),
    ):
        try:
            t = s.upper() if name == "base32" else s
            t += "=" * ((pad - len(t) % pad) % pad)
            out = fn(t)
            txt = out.decode("utf-8", "replace")
            # only accept if it looks like text (avoids false positives on random labels)
            if sum(c.isprintable() for c in txt) >= max(1, int(len(txt) * 0.8)):
                return {"encoding": name, "decoded": txt}
        except Exception:
            continue
    return None


def record(kind, **fields):
    hit = {"ts": _now(), "channel": kind, **fields}
    with _lock:
        _hits.append(hit)
        try:
            os.makedirs(os.path.dirname(DATA_FILE), exist_ok=True)
            with open(DATA_FILE, "a") as f:
                f.write(json.dumps(hit) + "\n")
        except Exception:
            pass
    print(f"[OOB] {json.dumps(hit)}", flush=True)
    return hit


# ---------------- DNS ----------------
class LabResolver(BaseResolver):
    def resolve(self, request, handler):
        reply = request.reply()
        qname = str(request.q.qname).rstrip(".").lower()
        client = handler.client_address[0] if handler.client_address else "?"
        exfil = None
        if qname.endswith(ZONE):
            labels = qname[: -len(ZONE)].rstrip(".").split(".")
            if labels and labels[0]:
                exfil = _try_decode(labels[0])
            record("dns", qname=qname, client=client, exfil=exfil)
        reply.add_answer(
            RR(request.q.qname, QTYPE.A, rdata=A(LISTENER_IP), ttl=5)
        )
        return reply


# ---------------- HTTP callback ----------------
class CallbackHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _log(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        exfil = None
        for v in list(qs.get("d", [])) + ([body] if body else []):
            exfil = _try_decode(v)
            if exfil:
                break
        record(
            "http",
            method=self.command,
            path=parsed.path,
            query=parsed.query,
            client=self.client_address[0],
            user_agent=self.headers.get("User-Agent", ""),
            body=body[:2048],
            exfil=exfil,
        )

    def _respond(self):
        self._log()
        payload = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_HEAD = _respond

    def log_message(self, *a):
        pass


# ---------------- Admin / query API ----------------
class AdminHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/reset":
            with _lock:
                _hits.clear()
            return self._json({"reset": True})
        token = (qs.get("token") or [None])[0]
        since = float((qs.get("since") or [0])[0])
        with _lock:
            rows = list(_hits)
        out = []
        for h in rows:
            if since and datetime.fromisoformat(h["ts"]).timestamp() < since:
                continue
            if token and token.lower() not in json.dumps(h).lower():
                continue
            out.append(h)
        self._json({"count": len(out), "hits": out})

    def _json(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def main():
    print(f"[OOB] listener ip={LISTENER_IP} zone=*.{ZONE}", flush=True)
    dns = DNSServer(LabResolver(), port=53, address="0.0.0.0")
    dns.start_thread()

    http = ThreadingHTTPServer(("0.0.0.0", 80), CallbackHandler)
    threading.Thread(target=http.serve_forever, daemon=True).start()

    admin = ThreadingHTTPServer(("0.0.0.0", 8081), AdminHandler)
    threading.Thread(target=admin.serve_forever, daemon=True).start()

    print("[OOB] dns/53 http/80 admin/8081 ready", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
