"""Factory egress proxy (scripts/factory_lib/egress.py), against local servers only."""
from __future__ import annotations

import http.server
import socket
import struct
import threading
import unittest
import urllib.error
import urllib.request

from tests.controller import fixtures  # noqa: F401  (puts scripts/ on sys.path)
from factory_lib import egress  # noqa: E402


class _Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"hello {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class EgressProxyTests(unittest.TestCase):
    def setUp(self):
        self.origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Hello)
        threading.Thread(target=self.origin.serve_forever, daemon=True).start()
        self.port = self.origin.server_address[1]
        self.seen = []
        self.proxy = egress.EgressProxy(["blocked.test", "*.prod.example"],
                                        on_connect=lambda h, p, ok: self.seen.append((h, p, ok))).start()

    def tearDown(self):
        self.proxy.stop()
        self.origin.shutdown()
        self.origin.server_close()

    def _opener(self):
        proxy = f"http://127.0.0.1:{self.proxy.port}"
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy}))

    def test_plain_http_is_forwarded(self):
        with self._opener().open(f"http://127.0.0.1:{self.port}/a/b?c=1", timeout=10) as resp:
            self.assertEqual(resp.read(), b"hello /a/b?c=1")
        self.assertIn(("127.0.0.1", self.port, True), self.seen)

    def test_connect_tunnel(self):
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=10) as s:
            s.sendall(f"CONNECT 127.0.0.1:{self.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            self.assertIn(b" 200 ", s.recv(1024))
            s.sendall(b"GET /t HTTP/1.0\r\n\r\n")
            data = b""
            while chunk := s.recv(4096):
                data += chunk
            self.assertTrue(data.endswith(b"hello /t"))

    def test_socks5_connect(self):
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=10) as s:
            s.sendall(b"\x05\x01\x00")
            self.assertEqual(s.recv(2), b"\x05\x00")
            host = b"127.0.0.1"
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", self.port))
            self.assertEqual(s.recv(10)[:2], b"\x05\x00")
            s.sendall(b"GET /s HTTP/1.0\r\n\r\n")
            data = b""
            while chunk := s.recv(4096):
                data += chunk
            self.assertTrue(data.endswith(b"hello /s"))

    def test_blocked_hosts_are_refused_on_every_protocol(self):
        with self.assertRaises(urllib.error.HTTPError) as err:
            self._opener().open("http://api.blocked.test/x", timeout=10)
        self.assertEqual(err.exception.code, 403)
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=10) as s:
            s.sendall(b"CONNECT db.prod.example:5432 HTTP/1.1\r\n\r\n")
            self.assertIn(b" 403 ", s.recv(1024))
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=10) as s:
            s.sendall(b"\x05\x01\x00")
            s.recv(2)
            host = b"prod.example"
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", 443))
            self.assertEqual(s.recv(10)[:2], b"\x05\x02")
        refused = {(h, ok) for h, _, ok in self.seen}
        self.assertTrue({("api.blocked.test", False), ("db.prod.example", False), ("prod.example", False)} <= refused)

    def test_host_matching(self):
        blocked = ["prod.example", "*.internal.example"]
        self.assertTrue(egress.host_blocked("PROD.example.", blocked))
        self.assertTrue(egress.host_blocked("a.b.prod.example", blocked))
        self.assertTrue(egress.host_blocked("x.internal.example", blocked))
        self.assertFalse(egress.host_blocked("notprod.example", blocked))
        self.assertFalse(egress.host_blocked("registry.npmjs.org", blocked))
        self.assertFalse(egress.host_blocked("anything", []))


if __name__ == "__main__":
    unittest.main()
