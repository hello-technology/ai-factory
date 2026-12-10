"""Factory egress proxy: open network for agents' sandboxed commands.

Claude Code's sandbox routes all network traffic of agent Bash commands
through a proxy. Its built-in proxy only allows listed domains (and rejects
"*"), so unattended agents could not install dependencies or reach ordinary
development services. The factory runs this proxy instead
(sandbox.network.httpProxyPort / socksProxyPort):

- every destination is allowed, except hosts in [isolation].blocked_hosts
  (production systems; exact host or any subdomain, "*.example.com" too);
- allowlist mode (`allowed_hosts`, used by the self-hosted cloud runners'
  egress gateway, cloud/egress/): default deny, only listed hosts on listed
  ports, and blocked_hosts still win;
- the OS sandbox still forces all traffic through it, so the block list
  cannot be bypassed by an agent's process;
- each distinct destination is reported once (host and port only, never
  content) to `on_connect`, which the executor logs into the run.

One listener speaks both HTTP proxy (CONNECT and absolute-URI requests) and
SOCKS5 (no authentication, CONNECT), detected from the first byte.
"""
from __future__ import annotations

import select
import socket
import socketserver
import struct
import threading

HEADER_LIMIT = 65536
CONNECT_TIMEOUT_S = 30
IDLE_TIMEOUT_S = 900


def normalize_host(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


def host_blocked(host: str, blocked) -> bool:
    h = normalize_host(host)
    for entry in blocked or ():
        e = normalize_host(str(entry))
        if not e:
            continue
        if e.startswith("*."):
            e = e[2:]
        if h == e or h.endswith("." + e):
            return True
    return False


class EgressProxy:
    def __init__(self, blocked_hosts=(), on_connect=None, host: str = "127.0.0.1", port: int = 0,
                 allowed_hosts=None, allowed_ports=(443,)):
        self.blocked = [str(b) for b in blocked_hosts or ()]
        # None: open network (local runs). A list: default deny except these.
        self.allow = None if allowed_hosts is None else [str(a) for a in allowed_hosts]
        self.allowed_ports = {int(p) for p in allowed_ports or ()}
        self.on_connect = on_connect
        self._seen: set = set()
        self._lock = threading.Lock()
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                proxy._handle(self.request)

        class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._server = Server((host, port), Handler)
        self.port = self._server.server_address[1]
        self._thread = None

    # -- lifecycle -------------------------------------------------------------

    def start(self) -> "EgressProxy":
        if self._thread is None:
            self._thread = threading.Thread(target=self._server.serve_forever, name="factory-egress", daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        if self._thread is not None:
            self._server.shutdown()
            self._thread = None
        self._server.server_close()

    # -- policy ----------------------------------------------------------------

    def allowed(self, host: str, port: int) -> bool:
        ok = not host_blocked(host, self.blocked)
        if ok and self.allow is not None:
            ok = host_blocked(host, self.allow) and int(port) in self.allowed_ports
        key = (normalize_host(host), int(port), ok)
        with self._lock:
            new = key not in self._seen
            self._seen.add(key)
        if new and self.on_connect:
            try:
                self.on_connect(key[0], key[1], ok)
            except Exception:
                pass  # reporting never changes the decision
        return ok

    # -- protocol --------------------------------------------------------------

    def _handle(self, client: socket.socket) -> None:
        client.settimeout(CONNECT_TIMEOUT_S)
        try:
            first = client.recv(1, socket.MSG_PEEK)
            if not first:
                return
            if first == b"\x05":
                self._socks5(client)
            else:
                self._http(client)
        except (OSError, ValueError):
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    def _connect(self, host: str, port: int) -> socket.socket:
        upstream = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT_S)
        upstream.settimeout(None)
        return upstream

    def _http(self, client: socket.socket) -> None:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = client.recv(8192)
            if not chunk:
                return
            data += chunk
            if len(data) > HEADER_LIMIT:
                client.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
                return
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, version = lines[0].split(" ", 2)
        except ValueError:
            client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            return
        if method.upper() == "CONNECT":
            host, port = _split_hostport(target, 443)
            if not self.allowed(host, port):
                return self._http_refuse(client, host)
            upstream = self._connect(host, port)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
            return _relay(client, upstream)
        if not target.lower().startswith("http://"):
            client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            return
        hostport, _, path = target[7:].partition("/")
        host, port = _split_hostport(hostport, 80)
        if not self.allowed(host, port):
            return self._http_refuse(client, host)
        headers = [h for h in lines[1:] if h.split(":", 1)[0].strip().lower()
                   not in ("proxy-connection", "proxy-authorization", "connection", "keep-alive")]
        request = "\r\n".join([f"{method} /{path} {version}", *headers, "Connection: close", "", ""])
        upstream = self._connect(host, port)
        upstream.sendall(request.encode("latin-1") + rest)
        _relay(client, upstream)

    def _http_refuse(self, client: socket.socket, host: str) -> None:
        why = ("is not on the egress allowlist" if self.allow is not None and not host_blocked(host, self.blocked)
               else "is blocked by [isolation].blocked_hosts")
        body = (f"factory egress: {normalize_host(host)} {why} "
                "(production systems are not reachable from factory runs)\n").encode()
        client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n"
                       + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)

    def _socks5(self, client: socket.socket) -> None:
        ver, n = _recv_exact(client, 2)
        _recv_exact(client, n)
        client.sendall(b"\x05\x00")  # no authentication
        ver, cmd, _, atyp = _recv_exact(client, 4)
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, _recv_exact(client, 4))
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, _recv_exact(client, 16))
        elif atyp == 3:
            host = _recv_exact(client, _recv_exact(client, 1)[0]).decode("idna")
        else:
            client.sendall(b"\x05\x08\x00\x01" + b"\x00" * 6)
            return
        port = struct.unpack("!H", _recv_exact(client, 2))[0]
        if cmd != 1:
            client.sendall(b"\x05\x07\x00\x01" + b"\x00" * 6)
            return
        if not self.allowed(host, port):
            client.sendall(b"\x05\x02\x00\x01" + b"\x00" * 6)
            return
        try:
            upstream = self._connect(host, port)
        except OSError:
            client.sendall(b"\x05\x05\x00\x01" + b"\x00" * 6)
            return
        client.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
        _relay(client, upstream)


def _split_hostport(value: str, default_port: int):
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif value.count(":") == 1:
        host, port = value.split(":")
    else:
        host, port = value, ""
    return host, int(port) if port.isdigit() else default_port


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ValueError("connection closed")
        buf += chunk
    return buf


def _relay(a: socket.socket, b: socket.socket) -> None:
    a.settimeout(None)
    try:
        socks = [a, b]
        while True:
            ready, _, _ = select.select(socks, [], [], IDLE_TIMEOUT_S)
            if not ready:
                return
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        return
    finally:
        try:
            b.close()
        except OSError:
            pass
