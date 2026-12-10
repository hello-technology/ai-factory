#!/usr/bin/env python3
"""Egress gateway for factory runner containers: default deny.

Runner containers sit on an internal Docker network with no route out; this
gateway (also on the outside network) is their only exit. It allows HTTPS
CONNECT to the hosts in allowlist.txt (exact host or any subdomain) on port
443, refuses everything else (including the cloud metadata address and any
IP literal not listed), and logs each distinct destination once with the
decision (host and port only, never content).

Run: python3 -I gateway.py --listen 0.0.0.0:3128 --allowlist /etc/ai-factory/egress/allowlist.txt
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from factory_lib.egress import EgressProxy  # noqa: E402


def load_allowlist(path: str) -> list:
    hosts = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            hosts.append(line)
    if not hosts:
        raise SystemExit("egress allowlist is empty")
    return hosts


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="0.0.0.0:3128")
    ap.add_argument("--allowlist", required=True)
    ap.add_argument("--blocked", default="", help="comma-separated hosts that stay blocked even if allowlisted")
    a = ap.parse_args(argv)
    host, _, port = a.listen.rpartition(":")

    def log(h, p, ok):
        print(json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "host": h, "port": p,
                          "allowed": ok}), flush=True)

    proxy = EgressProxy(blocked_hosts=[b for b in a.blocked.split(",") if b], on_connect=log, host=host,
                        port=int(port), allowed_hosts=load_allowlist(a.allowlist), allowed_ports=(443,))
    print(json.dumps({"listening": a.listen, "allow": proxy.allow}), flush=True)
    proxy._server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
