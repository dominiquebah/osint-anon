"""anonsocks — client SOCKS5/HTTP/DoH minimal, stdlib uniquement, fail-closed.

INVARIANT D'ANONYMAT (verifie par selftest.py) :
  - l'unique appel reseau bas niveau du pack est socket.create_connection
    vers le proxy SOCKS5 local (127.0.0.1:9052, Tor local) ;
  - aucun nom d'hote n'est resolu localement : le nom part dans la requete
    SOCKS5 (ATYP=3) et c'est le noeud de sortie Tor qui resout (socks5h) ;
  - le DNS passe par DoH (cloudflare-dns.com, repli dns.google) au travers
    du meme proxy ;
  - enable_guard() fait echouer tout connect() hors (loopback, port proxy),
    y compris depuis un module qui tenterait de contourner ce fichier.
"""
from __future__ import annotations

import gzip
import json
import os
import socket
import ssl
import struct
import threading
import time
from urllib.parse import quote, urljoin, urlsplit

DEFAULT_PROXY = ("127.0.0.1", 9052)

# --- Journal d'execution (lu par osintlib.journal) -------------------------
TRACE: list[dict] = []
_TRACE_LOCK = threading.Lock()


def trace_clear() -> None:
    with _TRACE_LOCK:
        TRACE.clear()


def _cause(exc: BaseException) -> str:
    name = type(exc).__name__
    txt = str(exc).lower()
    if name == "ProxyError" or "socks" in txt or "proxy" in txt:
        return "proxy"
    if "timeout" in name.lower() or "timed out" in txt:
        return "timeout"
    if "ssl" in name.lower() or "ssl" in txt:
        return "tls"
    if name == "gaierror":
        return "resolution"
    return "reseau"


def _trace(hote, status, t0: float, octets: int, exc: BaseException | None = None) -> None:
    rec = {"ts": round(time.time(), 3), "hote": hote, "statut": status,
           "duree_ms": int((time.monotonic() - t0) * 1000), "octets": int(octets)}
    if exc is not None:
        rec["erreur"] = str(exc)[:200]
        rec["cause"] = _cause(exc)
    with _TRACE_LOCK:
        TRACE.append(rec)
UA = ("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 "
      "Firefox/128.0 osint-anon/2.0")


class ProxyError(RuntimeError):
    """Le proxy SOCKS5 est absent, refuse la destination ou casse."""


class BlockedByPolicy(RuntimeError):
    """Tentative de connexion directe (hors proxy) : refusee."""


def proxy_addr() -> tuple[str, int]:
    raw = os.environ.get("OSINT_SOCKS", "").strip()
    if raw:
        host, _, port = raw.rpartition(":")
        if host and port.isdigit():
            return host, int(port)
    return DEFAULT_PROXY


_guard_installed = False


def enable_guard() -> tuple[str, int]:
    """Fail-closed : apres cet appel, seul le proxy SOCKS5 est joignable."""
    global _guard_installed
    host, port = proxy_addr()
    if _guard_installed:
        return host, port
    orig_connect = socket.socket.connect
    orig_connect_ex = socket.socket.connect_ex

    def _allowed(address):
        try:
            h, p = address[0], int(address[1])
        except (TypeError, ValueError, IndexError):
            return False
        return h in ("127.0.0.1", "::1") and p == port

    def guarded_connect(self, address):
        if not _allowed(address):
            raise BlockedByPolicy(
                "connexion directe refusee: %r (seul le proxy SOCKS5 %s:%d est autorise)"
                % (address, host, port))
        return orig_connect(self, address)

    def guarded_connect_ex(self, address):
        if not _allowed(address):
            raise BlockedByPolicy(
                "connexion directe refusee: %r (seul le proxy SOCKS5 %s:%d est autorise)"
                % (address, host, port))
        return orig_connect_ex(self, address)

    socket.socket.connect = guarded_connect          # type: ignore[method-assign]
    socket.socket.connect_ex = guarded_connect_ex    # type: ignore[method-assign]
    _guard_installed = True
    return host, port


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProxyError("connexion SOCKS5 fermee par le proxy")
        buf += chunk
    return buf


def _is_ipv4(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


_REP = {
    1: "echec general du proxy",
    2: "connexion non autorisee par la politique du proxy",
    3: "reseau injoignable",
    4: "hote injoignable",
    5: "connexion refusee",
    6: "TTL expire",
    7: "commande non supportee",
    8: "type d'adresse non supporte",
}


def _socks_open(host: str, port: int, timeout: float) -> socket.socket:
    """Ouvre un tunnel SOCKS5 vers (host, port) ; host peut etre un nom (ATYP 3)."""
    phost, pport = proxy_addr()
    try:
        sock = socket.create_connection((phost, pport), timeout)
    except OSError as e:
        raise ProxyError("proxy SOCKS5 %s:%d injoignable: %s" % (phost, pport, e)) from e
    sock.settimeout(timeout)
    try:
        sock.sendall(b"\x05\x01\x00")            # SOCKS5, 1 methode, no-auth
        if _recv_exact(sock, 2) != b"\x05\x00":
            raise ProxyError("handshake SOCKS5 refuse (methode non supportee)")
        if _is_ipv4(host):
            dest = b"\x01" + socket.inet_aton(host)
        elif ":" in host:
            try:
                dest = b"\x04" + socket.inet_pton(socket.AF_INET6, host)
            except OSError as e:
                raise ProxyError("IPv6 invalide: %s" % host) from e
        else:
            name = host.encode("idna")
            if len(name) > 255:
                raise ProxyError("nom d'hote trop long pour SOCKS5")
            dest = b"\x03" + bytes([len(name)]) + name
        sock.sendall(b"\x05\x01\x00" + dest + struct.pack("!H", port))
        head = _recv_exact(sock, 4)
        if head[0] != 5:
            raise ProxyError("reponse SOCKS5 invalide")
        if head[1] != 0:
            raise ProxyError("SOCKS5: %s" % _REP.get(head[1], "code %d" % head[1]))
        atyp = head[3]
        if atyp == 1:
            _recv_exact(sock, 6)
        elif atyp == 4:
            _recv_exact(sock, 18)
        elif atyp == 3:
            ln = _recv_exact(sock, 1)[0]
            _recv_exact(sock, ln + 2)
        else:
            raise ProxyError("type d'adresse de retour inconnu")
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


class Response:
    __slots__ = ("status", "headers", "body", "url", "elapsed")

    def __init__(self, status, headers, body, url, elapsed):
        self.status = status
        self.headers = headers
        self.body = body
        self.url = url
        self.elapsed = elapsed

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self):
        try:
            return json.loads(self.text())
        except ValueError:
            return None


def _decode_chunked(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    while True:
        j = data.find(b"\r\n", i)
        if j < 0:
            break
        try:
            size = int(data[i:j].split(b";")[0].strip() or b"0", 16)
        except ValueError:
            break
        if size == 0:
            break
        start = j + 2
        out += data[start:start + size]
        i = start + size + 2
    return bytes(out)


def _read_response(sock: socket.socket, max_bytes: int) -> tuple[int, dict, bytes]:
    raw = bytearray()
    while b"\r\n\r\n" not in raw and len(raw) < 65536:
        chunk = sock.recv(8192)
        if not chunk:
            break
        raw += chunk
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        raise ProxyError("reponse HTTP tronquee (en-tetes illisibles)")
    head = bytes(raw[:sep]).decode("latin-1")
    rest = bytearray(raw[sep + 4:])
    lines = head.split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ProxyError("statut HTTP illisible: %r" % lines[0][:80])
    status = int(parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    chunked = "chunked" in headers.get("transfer-encoding", "").lower()
    while len(rest) < max_bytes:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        rest += chunk
    body = bytes(rest)
    if chunked:
        body = _decode_chunked(body)
    if headers.get("content-encoding", "").lower() == "gzip":
        try:
            body = gzip.decompress(body)
        except OSError:
            pass
    return status, headers, body[:max_bytes]


def request(url: str, *, headers: dict | None = None, timeout: float = 20.0,
            max_bytes: int = 2_000_000, redirects: int = 3) -> Response:
    """GET une URL a travers le proxy SOCKS5 (redirections suivies)."""
    hdrs = {"User-Agent": UA, "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip", "Connection": "close"}
    if headers:
        hdrs.update(headers)
    seen = 0
    current = url
    started = time.monotonic()
    while True:
        sp = urlsplit(current)
        if sp.scheme not in ("http", "https") or not sp.hostname:
            raise ProxyError("URL refusee (schema ou hote): %r" % current[:120])
        port = sp.port or (443 if sp.scheme == "https" else 80)
        path = sp.path or "/"
        if sp.query:
            path += "?" + sp.query
        t0 = time.monotonic()
        try:
            sock = _socks_open(sp.hostname, port, timeout)
            try:
                if sp.scheme == "https":
                    ctx = ssl.create_default_context()
                    sock = ctx.wrap_socket(sock, server_hostname=sp.hostname)
                host_header = sp.hostname if sp.port is None else "%s:%d" % (sp.hostname, port)
                req = ["GET %s HTTP/1.1" % path, "Host: %s" % host_header]
                req += ["%s: %s" % (k, v) for k, v in hdrs.items()]
                sock.sendall(("\r\n".join(req) + "\r\n\r\n").encode("latin-1"))
                status, rh, body = _read_response(sock, max_bytes)
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
        except (ProxyError, OSError) as e:
            _trace(sp.hostname, None, t0, 0, e)
            raise
        _trace(sp.hostname, status, t0, len(body))
        if status in (301, 302, 303, 307, 308) and "location" in rh and seen < redirects:
            current = urljoin(current, rh["location"])
            seen += 1
            continue
        return Response(status, rh, body, current, time.monotonic() - started)


def fetch_json(url: str, **kw):
    """GET + parse JSON ; renvoie (Response, objet|None)."""
    r = request(url, **kw)
    return r, r.json()


# --- DNS over HTTPS (par le meme proxy) ------------------------------------
_DNS_TYPE = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15,
             "TXT": 16, "AAAA": 28, "CAA": 257}


def doh(name: str, rtype: str = "A", timeout: float = 15.0) -> dict | None:
    """Resout (name, rtype) via DoH derriere Tor ; None si les deux DoH echouent."""
    rtype = rtype.upper()
    urls = (
        "https://cloudflare-dns.com/dns-query?name=%s&type=%s" % (quote(name), quote(rtype)),
        "https://dns.google/resolve?name=%s&type=%s" % (quote(name), quote(rtype)),
    )
    for u in urls:
        try:
            r = request(u, headers={"Accept": "application/dns-json"},
                        timeout=timeout, max_bytes=500_000)
        except (ProxyError, OSError):
            continue
        if r.status == 200:
            obj = r.json()
            if isinstance(obj, dict):
                return obj
    return None


def doh_records(name: str, rtype: str = "A") -> list[str] | None:
    """Renvoie les valeurs de Answer pour (name, rtype), None si DoH indisponible."""
    obj = doh(name, rtype)
    if obj is None:
        return None
    want = _DNS_TYPE.get(rtype.upper())
    out = []
    for ans in obj.get("Answer", []) or []:
        if want is None or ans.get("type") == want:
            data = ans.get("data")
            if data is not None:
                out.append(str(data))
    return out
