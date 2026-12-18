"""Interceptação de DNS via WinDivert (modo usado quando a porta 53 está ocupada).

Em vez de subir um servidor DNS em outra porta e redirecionar pacotes (o que
exige tradução bidirecional e pode entrar em laço com o próprio encaminhamento),
o interceptor observa as consultas DNS que SAEM do computador:

* consulta permitida  -> é reinjetada sem alteração (o Windows segue normal);
* consulta bloqueada  -> o pacote é descartado e uma resposta de bloqueio
  forjada é entregue ao aplicativo que perguntou;
* resposta com CNAME para rastreador -> substituída por resposta de bloqueio.

Propriedades de segurança:
* não altera nenhuma configuração do Windows (nada para restaurar);
* fail-open: se o processo morrer ou o handle fechar, o driver deixa de
  desviar pacotes e o DNS volta a fluir normalmente;
* qualquer erro ao analisar um pacote resulta em reinjeção do original.

Também pega aplicativos com DNS fixo (8.8.8.8, etc.) e DNS IPv6, que
escapam do bloqueio por configuração de adaptador. Limite: DNS sobre TCP e
DNS criptografado (DoH/DoT) não são inspecionados.
"""
import ipaddress
import socket
import struct
import sys
import threading

from .dns_logic import inspect_query, inspect_response
from .store import classify, record_event

# Sintaxe compatível com WinDivert 1.4 (empacotado no pydivert 2.1.0) e 2.x: sem o campo "loopback",
# que só existe na 2.x e causava WinError 87. Loopback é descartado por endereço (filtro e código).
OUT_FILTERS = (
    'outbound and udp.DstPort == 53 and ((ip and ip.DstAddr != 127.0.0.1) or (ipv6 and ipv6.DstAddr != ::1))',
    'outbound and udp.DstPort == 53',
)
IN_FILTERS = (
    'inbound and udp.SrcPort == 53 and ((ip and ip.SrcAddr != 127.0.0.1) or (ipv6 and ipv6.SrcAddr != ::1))',
    'inbound and udp.SrcPort == 53',
)


def _checksum(data):
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_udp_datagram(src, dst, sport, dport, payload):
    """Monta um datagrama IP+UDP completo (IPv4 ou IPv6) com checksums válidos."""
    src_ip, dst_ip = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if src_ip.version != dst_ip.version:
        raise ValueError('Endereços de famílias diferentes.')
    udp_len = 8 + len(payload)
    udp = struct.pack('!HHHH', sport, dport, udp_len, 0) + payload
    if src_ip.version == 4:
        pseudo = src_ip.packed + dst_ip.packed + struct.pack('!BBH', 0, socket.IPPROTO_UDP, udp_len)
    else:
        pseudo = src_ip.packed + dst_ip.packed + struct.pack('!IxxxB', udp_len, socket.IPPROTO_UDP)
    csum = _checksum(pseudo + udp) or 0xFFFF
    udp = udp[:6] + struct.pack('!H', csum) + udp[8:]
    if src_ip.version == 4:
        header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + udp_len, 0, 0x4000, 64, socket.IPPROTO_UDP, 0,
                             src_ip.packed, dst_ip.packed)
        header = header[:10] + struct.pack('!H', _checksum(header)) + header[12:]
    else:
        header = struct.pack('!IHBB16s16s', 0x60000000, udp_len, socket.IPPROTO_UDP, 64,
                             src_ip.packed, dst_ip.packed)
    return header + udp


def forge_reply_datagram(query_src, query_dst, query_sport, query_dport, reply_wire):
    """Resposta de DNS indo do servidor consultado de volta ao aplicativo."""
    return build_udp_datagram(query_dst, query_src, query_dport, query_sport, reply_wire)


class DnsInterceptor:
    def __init__(self, classify_fn=classify, recorder=record_event):
        self.classify = classify_fn
        self.record = recorder
        self.running = False
        self.error = ''
        self.stats = {'queries': 0, 'blocked': 0, 'cloaked': 0}
        self._handles = []
        self._threads = []

    # ---- ciclo de vida -------------------------------------------------
    def start(self):
        if self.running:
            return
        if sys.platform != 'win32':
            raise RuntimeError('A interceptação WinDivert funciona somente no Windows.')
        from .capture import is_admin
        if not is_admin():
            raise PermissionError('A interceptação exige executar como administrador.')
        try:
            import pydivert
        except Exception as exc:
            raise RuntimeError(f'PyDivert indisponível: {exc}')
        handles, errors = [], []
        try:
            for candidates in (OUT_FILTERS, IN_FILTERS):
                handle = None
                for expr in candidates:  # tenta o filtro completo; se o driver recusar, o simples
                    try:
                        # prioridade -10: a captura passiva (prioridade 0) enxerga o pacote antes.
                        handle = pydivert.WinDivert(expr, priority=-10)
                        handle.open()
                        break
                    except Exception as exc:
                        errors.append(f'{expr!r}: {exc}')
                        handle = None
                if handle is None:
                    raise RuntimeError('; '.join(errors))
                handles.append(handle)
        except Exception as exc:
            for handle in handles:
                try:
                    handle.close()
                except Exception:
                    pass
            raise RuntimeError('Não foi possível abrir a interceptação WinDivert (driver, antivírus ou '
                               f'privilégios). Detalhe: {exc}')
        self._handles = handles
        self.error = ''
        self.running = True
        self._threads = [
            threading.Thread(target=self._loop, args=(handles[0], True), name='VigiaDNS-Intercept-Out', daemon=True),
            threading.Thread(target=self._loop, args=(handles[1], False), name='VigiaDNS-Intercept-In', daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    def stop(self):
        self.running = False
        handles, self._handles = self._handles, []
        for handle in handles:
            try:
                handle.close()  # fail-open: o tráfego volta a fluir sem desvio
            except Exception:
                pass
        for thread in self._threads:
            if thread.is_alive():
                thread.join(timeout=2.0)
        self._threads = []

    def alive(self):
        return self.running and all(t.is_alive() for t in self._threads)

    # ---- laço de pacotes -----------------------------------------------
    def _loop(self, handle, outbound):
        import pydivert
        try:
            while self.running:
                try:
                    packet = handle.recv(65575)
                except Exception as exc:
                    if self.running:
                        self.error = f'Interceptação encerrada: {exc}'
                    break
                try:
                    forged = self._decide(packet, outbound)
                except Exception:
                    forged = None  # qualquer falha de análise => deixa passar
                try:
                    if forged is not None:
                        reply = pydivert.Packet(forged, packet.interface, pydivert.Direction.INBOUND)
                        handle.send(reply)
                    else:
                        handle.send(packet)
                except Exception as exc:
                    try:
                        handle.send(packet)  # se a injeção da resposta falhou, devolve o original
                    except Exception:
                        pass
                    if self.running:
                        self.error = f'Falha ao injetar pacote: {exc}'
        finally:
            self.running = False

    def _decide(self, packet, outbound):
        """Retorna o datagrama forjado (bytes) ou None para reinjetar o original."""
        if packet.udp is None:
            return None
        payload = bytes(packet.payload or b'')
        if not payload:
            return None
        src, dst = str(packet.src_addr), str(packet.dst_addr)
        if ipaddress.ip_address(src).is_loopback or ipaddress.ip_address(dst).is_loopback:
            return None  # tráfego do próprio servidor local: não interferir
        sport, dport = int(packet.src_port), int(packet.dst_port)
        if outbound:
            result = inspect_query(payload, self.classify)
            if result is None:
                return None
            action, qname, qtype, reason, reply = result
            self.stats['queries'] += 1
            if action == 'blocked':
                self.stats['blocked'] += 1
                self.record(qname, qtype, 'blocked', f'{reason} · interceptado', None, client=(src, sport))
                return forge_reply_datagram(src, dst, sport, dport, reply)
            self.record(qname, qtype, 'allowed', f'{reason} · interceptado', None)
            return None
        result = inspect_response(payload, self.classify)
        if result is None:
            return None
        qname, qtype, target, reason, reply = result
        self.stats['cloaked'] += 1
        self.record(qname, qtype, 'blocked', f'CNAME disfarçado → {target} ({reason})', None)
        # a resposta forjada mantém a origem (servidor DNS) e o destino (aplicativo) originais
        return build_udp_datagram(src, dst, sport, dport, reply)
