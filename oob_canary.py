#!/usr/bin/env python3
"""
oob_canary.py — Yerlesik Self-Hosted OOB (Out-of-Band / Kor Zafiyet) Kanarya Dinleyicisi.

Blind SSRF, Blind XXE, Blind XSS ve asenkron geri donusleri kanitlamak icin dis ucuncu
taraf servise ihtiyac duymadan (varsayilan olarak yalnizca loopback 127.0.0.1 uzerinde)
yerel HTTP ve istege bagli UDP DNS geri donus dinleyicisi baslatir.

Her prob jetonu HMAC-SHA256 ile imzalanir ve eslesen kanitlar SQLite WAL veritabaninda
saklanir. Yalnizca Python 3 standart kutuphanesi kullanir.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import hmac
import json
import os
import secrets
import socketserver
import sqlite3
import threading
import time
import urllib.parse

APP_DIR = os.path.dirname(os.path.abspath(__file__))


def _default_db_path():
    custom = os.environ.get("WSS_OOB_DB", "").strip()
    return custom or os.path.join(APP_DIR, "data", "oob_canary.sqlite3")


def _connect(db_path=None):
    path = db_path or _default_db_path()
    d = os.path.dirname(path) or "."
    if not os.path.isdir(d):
        os.makedirs(d, mode=0o700, exist_ok=True)
    if os.name != "nt" and not os.path.exists(path):
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS oob_hits ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " scan_id TEXT NOT NULL,"
        " module TEXT NOT NULL,"
        " token TEXT NOT NULL,"
        " protocol TEXT NOT NULL,"
        " source_ip TEXT NOT NULL,"
        " path TEXT NOT NULL,"
        " raw_meta_json TEXT NOT NULL,"
        " received_at INTEGER NOT NULL)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_oob_scan ON oob_hits(scan_id, received_at)")
    conn.commit()
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return conn


def _parse_dns_qname(packet):
    """Minimal RFC 1035 DNS sorgusundan QNAME etiketlerini okur."""
    if not isinstance(packet, (bytes, bytearray)) or len(packet) < 13:
        return ""
    idx = 12
    labels = []
    while idx < len(packet):
        length = packet[idx]
        if length == 0:
            break
        if length & 0xC0 or idx + 1 + length > len(packet):
            return ""
        labels.append(packet[idx + 1:idx + 1 + length].decode("ascii", errors="ignore"))
        idx += 1 + length
        if len(labels) > 20:
            break
    return ".".join(labels)


class OOBCanaryManager:
    """HMAC imzali OOB kanarya jetonlari uretir, yerel HTTP/DNS dinleyicilerini yonetir."""

    def __init__(self, db_path=None, secret_key=None):
        self.db_path = db_path or _default_db_path()
        self._secret = (secret_key or os.environ.get("WSS_OOB_SECRET") or secrets.token_hex(32)).encode("utf-8")
        self._lock = threading.Lock()
        self._http_server = None
        self._http_thread = None
        self._http_port = None
        self._dns_server = None
        self._dns_thread = None
        self._dns_port = None

    def _safe_segment(self, text, max_len=24):
        cleaned = "".join(ch for ch in str(text or "") if ch.isalnum() or ch in ("-", "_"))
        return (cleaned or "x")[:max_len]

    def mint_token(self, scan_id, module, param=""):
        """<scan_id>.<module>.<param_hash8>.<sig12> biciminde HMAC imzali jeton uretir."""
        sid = self._safe_segment(scan_id, 24)
        mod = self._safe_segment(module, 16)
        phash = hashlib.sha256(str(param or "").encode("utf-8")).hexdigest()[:8]
        body = f"{sid}.{mod}.{phash}"
        sig = hmac.new(self._secret, body.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
        return f"{body}.{sig}"

    def verify_token(self, token):
        """Jeton imzasini sabit zamanli olarak dogrular; (scan_id, module, param_hash) veya None doner."""
        parts = str(token or "").strip().split(".")
        if len(parts) < 4:
            return None
        for i in range(0, len(parts) - 3):
            sid, mod, phash, sig = parts[i], parts[i + 1], parts[i + 2], parts[i + 3]
            body = f"{sid}.{mod}.{phash}"
            expected = hmac.new(self._secret, body.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
            if hmac.compare_digest(sig.lower(), expected):
                return {"scan_id": sid, "module": mod, "param_hash": phash, "token": f"{body}.{sig}"}
        return None

    def _record_hit(self, verified, protocol, source_ip, path, meta=None):
        if not verified:
            return False
        conn = _connect(self.db_path)
        try:
            conn.execute(
                "INSERT INTO oob_hits (scan_id, module, token, protocol, source_ip, path, raw_meta_json, received_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    verified["scan_id"],
                    verified["module"],
                    verified["token"],
                    protocol,
                    str(source_ip or "")[:64],
                    str(path or "")[:300],
                    json.dumps(meta or {}, ensure_ascii=False)[:1024],
                    int(time.time()),
                ),
            )
            conn.commit()
            return True
        finally:
            conn.close()

    def start_http(self, port=0, bind_host=None):
        host = (bind_host or os.environ.get("WSS_OOB_BIND_HOST") or "127.0.0.1").strip() or "127.0.0.1"
        mgr = self

        class _CanaryHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _handle(self):
                parsed = urllib.parse.urlparse(self.path)
                candidates = [parsed.path.strip("/").split("/")[0]]
                qs = urllib.parse.parse_qs(parsed.query)
                for vals in qs.values():
                    candidates.extend(vals)
                host_hdr = (self.headers.get("Host") or "").split(":")[0]
                if host_hdr:
                    candidates.append(host_hdr)
                verified = None
                for cand in candidates:
                    verified = mgr.verify_token(cand)
                    if verified:
                        break
                if verified:
                    mgr._record_hit(
                        verified, "http", self.client_address[0], parsed.path,
                        {"method": self.command, "user_agent": (self.headers.get("User-Agent") or "")[:120]},
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"ok")
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_GET(self): self._handle()
            def do_POST(self): self._handle()
            def do_HEAD(self): self._handle()

        with self._lock:
            if self._http_server is not None:
                return {"success": True, "host": host, "port": self._http_port, "already_running": True}
            srv = ThreadingHTTPServer((host, int(port)), _CanaryHandler)
            self._http_server = srv
            self._http_port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self._http_thread = t
            return {"success": True, "host": host, "port": self._http_port, "url": f"http://{host}:{self._http_port}"}

    def start_dns(self, port=0, bind_host=None):
        host = (bind_host or os.environ.get("WSS_OOB_BIND_HOST") or "127.0.0.1").strip() or "127.0.0.1"
        mgr = self

        class _UDPHandler(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                qname = _parse_dns_qname(data)
                verified = mgr.verify_token(qname)
                if verified:
                    mgr._record_hit(verified, "dns", self.client_address[0], qname, {"qname": qname[:180]})
                if len(data) >= 2:
                    # Minimal NXDOMAIN/NOERROR header yaniti
                    resp = data[:2] + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + data[12:]
                    try:
                        sock.sendto(resp, self.client_address)
                    except OSError:
                        pass

        with self._lock:
            if self._dns_server is not None:
                return {"success": True, "host": host, "port": self._dns_port, "already_running": True}
            srv = socketserver.ThreadingUDPServer((host, int(port)), _UDPHandler)
            self._dns_server = srv
            self._dns_port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self._dns_thread = t
            return {"success": True, "host": host, "port": self._dns_port}

    def stop(self):
        with self._lock:
            if self._http_server is not None:
                self._http_server.shutdown()
                self._http_server.server_close()
                self._http_server = None
                self._http_port = None
            if self._dns_server is not None:
                self._dns_server.shutdown()
                self._dns_server.server_close()
                self._dns_server = None
                self._dns_port = None
        return {"success": True, "stopped": True}

    def poll_hits(self, scan_id=None, limit=100):
        if not os.path.isfile(self.db_path):
            return []
        conn = _connect(self.db_path)
        try:
            if scan_id:
                rows = conn.execute(
                    "SELECT scan_id, module, token, protocol, source_ip, path, raw_meta_json, received_at "
                    "FROM oob_hits WHERE scan_id = ? ORDER BY id DESC LIMIT ?",
                    (scan_id, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT scan_id, module, token, protocol, source_ip, path, raw_meta_json, received_at "
                    "FROM oob_hits ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                try:
                    item["meta"] = json.loads(item.pop("raw_meta_json", "{}"))
                except ValueError:
                    item["meta"] = {}
                out.append(item)
            return out
        finally:
            conn.close()

    def status(self):
        return {
            "http_running": self._http_server is not None,
            "http_port": self._http_port,
            "dns_running": self._dns_server is not None,
            "dns_port": self._dns_port,
            "db_path": self.db_path,
        }


OOB_MANAGER = OOBCanaryManager()
