"""Captura passiva de tráfego para Windows usando WinDivert em modo SNIFF.

Não altera DNS, não redireciona, não bloqueia e não reinjeta pacotes.
"""
from __future__ import annotations

import ctypes
import ipaddress
import socket
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone

from .store import (record_observed_domain, remember_domain_ip, domain_for_ip,
                    record_network_batch)


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _valid_domain(value: str) -> str:
    value = str(value).strip().rstrip(".").lower()
    if not value or len(value) > 253 or "." not in value:
        return ""
    if any(not label or len(label) > 63 for label in value.split(".")):
        return ""
    if any(not (c.isalnum() or c == "-") for c in value.replace(".", "")):
        return ""
    return value


def parse_dns_payload(payload: bytes, tcp: bool = False):
    """Retorna (nome_consultado, tipo, resposta, pares_ip_ttl)."""
    if not payload:
        return None
    wire = payload
    if tcp:
        if len(wire) < 2:
            return None
        size = int.from_bytes(wire[:2], "big")
        if size <= 0 or len(wire) < size + 2:
            return None  # segmento TCP incompleto; não tenta adivinhar
        wire = wire[2:2 + size]
    try:
        from dnslib import DNSRecord, QTYPE
        msg = DNSRecord.parse(wire)
        if not msg.questions:
            return None
        q = msg.questions[0]
        domain = _valid_domain(str(q.qname))
        if not domain:
            return None
        qtype = QTYPE.get(q.qtype, str(q.qtype))
        pairs = []
        if msg.header.qr:
            for rr in list(msg.rr) + list(msg.auth) + list(msg.ar):
                if rr.rtype in (QTYPE.A, QTYPE.AAAA):
                    pairs.append((domain, str(rr.rdata), int(rr.ttl)))
        return domain, qtype, bool(msg.header.qr), pairs
    except Exception:
        return None


def extract_tls_sni(data: bytes) -> str:
    """Extrai SNI de um ClientHello TLS completo presente no buffer recebido."""
    if not data or len(data) < 9:
        return ""
    # Pode haver dados antes do registro TLS em casos de coalescência; procurar record type 0x16.
    start = data.find(b"\x16\x03")
    if start < 0 or len(data) < start + 9:
        return ""
    record_len = int.from_bytes(data[start + 3:start + 5], "big")
    record_end = start + 5 + record_len
    if record_len < 4 or len(data) < record_end:
        return ""
    handshake = data[start + 5:record_end]
    if handshake[0] != 0x01:
        return ""
    hello_len = int.from_bytes(handshake[1:4], "big")
    body = handshake[4:4 + hello_len]
    if len(body) < hello_len or len(body) < 34:
        return ""
    pos = 34  # legacy_version + random
    if pos >= len(body): return ""
    sid_len = body[pos]; pos += 1 + sid_len
    if pos + 2 > len(body): return ""
    cipher_len = int.from_bytes(body[pos:pos+2], "big"); pos += 2 + cipher_len
    if pos >= len(body): return ""
    comp_len = body[pos]; pos += 1 + comp_len
    if pos + 2 > len(body): return ""
    ext_len = int.from_bytes(body[pos:pos+2], "big"); pos += 2
    end = min(len(body), pos + ext_len)
    while pos + 4 <= end:
        ext_type = int.from_bytes(body[pos:pos+2], "big")
        ext_size = int.from_bytes(body[pos+2:pos+4], "big")
        ext = body[pos+4:pos+4+ext_size]
        if len(ext) < ext_size:
            return ""
        if ext_type == 0 and len(ext) >= 5:
            list_len = int.from_bytes(ext[0:2], "big")
            cursor = 2
            while cursor + 3 <= min(len(ext), 2 + list_len):
                name_type = ext[cursor]
                name_len = int.from_bytes(ext[cursor+1:cursor+3], "big")
                name = ext[cursor+3:cursor+3+name_len]
                if name_type == 0 and len(name) == name_len:
                    try:
                        return _valid_domain(name.decode("ascii"))
                    except UnicodeDecodeError:
                        return ""
                cursor += 3 + name_len
        pos += 4 + ext_size
    return ""


class ProcessMapper:
    """Correlação best-effort entre endpoint local e PID via tabela de sockets do Windows."""
    def __init__(self, refresh_seconds=5.0):
        self.refresh_seconds = refresh_seconds
        self.last_refresh = 0.0
        self.endpoints = {}
        self.names = {}

    def lookup(self, ip, port):
        now = time.monotonic()
        if now - self.last_refresh >= self.refresh_seconds:
            self._refresh(now)
        pid = self.endpoints.get((str(ip), int(port)), 0)
        if not pid:
            try:
                normalized = str(ipaddress.ip_address(ip))
                pid = self.endpoints.get((normalized, int(port)), 0)
            except Exception:
                pass
        if not pid:
            return 0, ""
        if pid not in self.names:
            try:
                import psutil
                self.names[pid] = psutil.Process(pid).name()
            except Exception:
                self.names[pid] = ""
        return pid, self.names.get(pid, "")

    def _refresh(self, now):
        self.last_refresh = now
        try:
            import psutil
            found = {}
            for conn in psutil.net_connections(kind="inet"):
                if conn.pid and conn.laddr:
                    found[(str(conn.laddr.ip), int(conn.laddr.port))] = int(conn.pid)
            self.endpoints = found
        except Exception:
            # A captura continua mesmo se o Windows não permitir enumerar processos.
            self.endpoints = {}


class WindowsCaptureService:
    def __init__(self):
        self.running = False
        self.error = ""
        self.status = "Parado"
        self._handle = None
        self._thread = None
        self._lock = threading.RLock()
        self._processes = ProcessMapper()
        self._pending = defaultdict(lambda: [0, 0, ""])
        self._last_flush = time.monotonic()
        self._tls_buffers = {}
        self.packet_count = 0

    def start(self):
        if self.running:
            return
        if sys.platform != "win32":
            raise RuntimeError("A captura WinDivert desta versão funciona somente no Windows.")
        if not is_admin():
            raise PermissionError("Execute INICIAR_VIGIADNS.bat e aceite a solicitação de administrador do Windows.")
        try:
            import pydivert
        except Exception as exc:
            raise RuntimeError("PyDivert não está instalado. Execute INICIAR_VIGIADNS.bat novamente. Detalhe: " + str(exc))
        # SNIFF é essencial: o driver entrega uma cópia ao VigiaDNS e deixa o pacote original seguir.
        self._handle = pydivert.WinDivert("true", flags=pydivert.Flag.SNIFF)
        try:
            self._handle.open()
        except Exception as exc:
            self._handle = None
            raise RuntimeError("Não foi possível abrir a captura WinDivert. Verifique privilégios, driver e antivírus. Detalhe: " + str(exc))
        self.error = ""
        self.running = True
        self.status = "Captura passiva ativa — IPv4/IPv6, TCP/UDP, todas as portas"
        self._thread = threading.Thread(target=self._run, name="VigiaDNS-Capture", daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False
        handle = self._handle
        self._handle = None
        if handle:
            try: handle.close()
            except Exception: pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._flush()
        self.status = "Parado"

    def _run(self):
        try:
            while self.running and self._handle is not None:
                try:
                    packet = self._handle.recv()
                except Exception as exc:
                    if self.running:
                        self.error = str(exc)
                    break
                if packet is None:
                    continue
                try:
                    self._process(packet)
                except Exception as exc:
                    # Um pacote malformado nunca deve interromper a captura inteira.
                    self.error = "Falha ao analisar pacote: " + str(exc)
                if time.monotonic() - self._last_flush >= 3.0:
                    self._flush()
        finally:
            self._flush()
            self.running = False
            if not self.error:
                self.status = "Parado"

    def _process(self, packet):
        self.packet_count += 1
        outbound = bool(getattr(packet, "is_outbound", False))
        src = str(getattr(packet, "src_addr", ""))
        dst = str(getattr(packet, "dst_addr", ""))
        src_port = int(getattr(packet, "src_port", 0) or 0)
        dst_port = int(getattr(packet, "dst_port", 0) or 0)
        tcp_obj = getattr(packet, "tcp", None)
        udp_obj = getattr(packet, "udp", None)
        protocol = "TCP" if tcp_obj is not None else ("UDP" if udp_obj is not None else "IP")
        local_ip, local_port = (src, src_port) if outbound else (dst, dst_port)
        remote_ip, remote_port = (dst, dst_port) if outbound else (src, src_port)
        pid, process_name = self._processes.lookup(local_ip, local_port) if local_port else (0, "")
        direction = "Saída" if outbound else "Entrada"
        domain = domain_for_ip(remote_ip)
        try:
            size = len(packet.raw)
        except Exception:
            size = 0
        key = (remote_ip, remote_port, protocol, direction, process_name or "", pid, domain or "")
        bucket = self._pending[key]
        bucket[0] += 1
        bucket[1] += size
        bucket[2] = bucket[2] or datetime.now(timezone.utc).isoformat(timespec="milliseconds")

        payload = bytes(getattr(packet, "payload", b"") or b"")
        if protocol in ("UDP", "TCP") and (src_port == 53 or dst_port == 53):
            parsed = parse_dns_payload(payload, tcp=(protocol == "TCP"))
            if parsed:
                qname, qtype, is_response, pairs = parsed
                record_observed_domain(qname, "DNS", f"DNS {protocol} observado")
                for d, ip, ttl in pairs:
                    remember_domain_ip(d, ip, ttl)
        if protocol == "TCP" and payload:
            self._inspect_tls(payload, (src, src_port, dst, dst_port), remote_ip)

    def _inspect_tls(self, payload, key, remote_ip):
        now = time.monotonic()
        # Remove buffers antigos para limitar memória.
        for k, item in list(self._tls_buffers.items()):
            if now - item[1] > 12:
                self._tls_buffers.pop(k, None)
        if key not in self._tls_buffers and not (payload.startswith(b"\x16\x03") or b"\x16\x03" in payload[:8]):
            return
        buf, _ = self._tls_buffers.get(key, (bytearray(), now))
        if len(buf) < 65536:
            buf.extend(payload[:max(0, 65536-len(buf))])
        self._tls_buffers[key] = (buf, now)
        sni = extract_tls_sni(bytes(buf))
        if sni:
            record_observed_domain(sni, "TLS-SNI", f"SNI visível em conexão para {remote_ip}")
            remember_domain_ip(sni, remote_ip, 3600)
            self._tls_buffers.pop(key, None)
        elif len(buf) >= 65536:
            self._tls_buffers.pop(key, None)

    def _flush(self):
        if not self._pending:
            self._last_flush = time.monotonic()
            return
        now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        rows = []
        with self._lock:
            for key, counts in self._pending.items():
                remote_ip, remote_port, protocol, direction, process_name, pid, domain = key
                first_seen = counts[2] or now
                rows.append((remote_ip, remote_port, protocol, direction, process_name, pid,
                             domain, first_seen, now, counts[0], counts[1]))
            self._pending.clear()
        record_network_batch(rows)
        self._last_flush = time.monotonic()
