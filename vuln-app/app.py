#!/usr/bin/env python3
"""
Deliberately vulnerable app for the ISOLATED LAB only.

/ping?host=  runs `ping -c1 <host>` through a shell -> classic OS command injection.
The front channel always tries to return 200 so we can prove that a 200 says nothing
about whether an out-of-band callback actually left this host.

There is a small secret at /etc/lab_secret that an attacker can exfiltrate OOB.
"""
import subprocess
from flask import Flask, request, Response

app = Flask(__name__)


@app.route("/")
def index():
    return (
        "lab web server\n"
        "try: /ping?host=127.0.0.1\n"
        "(vulnerable to OS command injection via host= -- lab use only)\n"
    )


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULNERABLE ON PURPOSE: unsanitised value in a shell command.
    cmd = f"ping -c1 -w2 {host}"
    try:
        out = subprocess.run(
            cmd, shell=True, capture_output=True, timeout=8, text=True
        )
        body = out.stdout + out.stderr
    except subprocess.TimeoutExpired:
        body = "ping timed out\n"
    # Always 200 regardless of what the injected command did out-of-band.
    return Response(body or "done\n", status=200, mimetype="text/plain")


@app.route("/health")
def health():
    return "ok\n"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
