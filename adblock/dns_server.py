import socket
import threading
import time

from dnslib import DNSRecord, QTYPE, RCODE
from dnslib.server import BaseResolver, DNSLogger, DNSServer, TCPServer, UDPServer

from .dns_logic import DOH_CANARY, build_block_reply, find_cloaked
from .store import classify, record_event

DEFAULT_UPSTREAMS = ('1.1.1.1', '8.8.8.8', '9.9.9.9')

# Nomes que só a rede local sabe resolver; mandar isso a um DNS público
# quebraria impressoras, NAS, roteador (router.lan) e domínios corporativos.
LOCAL_SUFFIXES = ('local', 'lan', 'home', 'internal', 'localdomain', 'home.arpa', 'corp', 'intranet',
                  'private', 'localhost', 'in-addr.arpa', 'ip6.arpa')


def is_local_name(qname):
    if '.' not in qname:
        return True  # nome simples (ex.: "meu-pc"): só DNS local resolve
    return any(qname == s or qname.endswith('.' + s) for s in LOCAL_SUFFIXES)


def _udp_query(wire, upstream, timeout, port=53):
    family = socket.AF_INET6 if ':' in upstream else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((upstream, port))
        sock.send(wire)
        deadline = time.monotonic() + timeout
        while True:
            data = sock.recv(65535)
            if data[:2] == wire[:2]:  # confere o ID da consulta
                return data
            if time.monotonic() > deadline:
                raise socket.timeout('resposta com ID diferente')


def _tcp_query(wire, upstream, timeout, port=53):
    family = socket.AF_INET6 if ':' in upstream else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((upstream, port))
        sock.sendall(len(wire).to_bytes(2, 'big') + wire)
        header = _recv_exact(sock, 2)
        return _recv_exact(sock, int.from_bytes(header, 'big'))


def _recv_exact(sock, size):
    buf = b''
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError('conexão encerrada pelo servidor DNS')
        buf += chunk
    return buf


class FilterResolver(BaseResolver):
    def __init__(self, upstreams=DEFAULT_UPSTREAMS, timeout=2.5, local_upstreams=None,
                 classify_fn=classify, recorder=record_event, upstream_port=53):
        self.upstreams = tuple(upstreams)
        self.timeout = timeout
        self.upstream_port = upstream_port
        self.local_upstreams = local_upstreams or (lambda: [])
        self.classify = classify_fn
        self.record = recorder
        self._preferred = None
        # Cache de respostas liberadas (respeita o TTL, teto de 5 min):
        # sem ele, cada consulta repetida ia ao upstream de novo.
        self._cache = {}
        self._cache_lock = threading.Lock()
        self._cache_max = 5000

    def _cache_get(self, key):
        now = time.monotonic()
        with self._cache_lock:
            item = self._cache.get(key)
            if not item:
                return None
            expires, reply = item
            if now >= expires:
                del self._cache[key]
                return None
            return reply

    def _cache_put(self, key, reply):
        ttls = [rr.ttl for rr in reply.rr] + [rr.ttl for rr in reply.auth]
        if not ttls:
            return
        ttl = min(min(ttls), 300)
        if ttl <= 0:
            return
        with self._cache_lock:
            if len(self._cache) >= self._cache_max:
                self._cache.clear()
            self._cache[key] = (time.monotonic() + ttl, reply)

    def _forward(self, wire, qname):
        candidates = []
        if is_local_name(qname):
            candidates.extend(self.local_upstreams())
        ordered = list(self.upstreams)
        if self._preferred in ordered:  # começa pelo último que funcionou
            ordered.remove(self._preferred)
            ordered.insert(0, self._preferred)
        candidates.extend(ordered)
        last_error = None
        for upstream in dict.fromkeys(candidates):
            try:
                data = _udp_query(wire, upstream, self.timeout, self.upstream_port)
                if len(data) > 2 and data[2] & 0x02:  # TC: resposta cortada, repete por TCP
                    data = _tcp_query(wire, upstream, self.timeout, self.upstream_port)
                if upstream in self.upstreams:
                    self._preferred = upstream
                return data, upstream
            except (OSError, ConnectionError) as exc:
                last_error = exc
        raise last_error or OSError('nenhum DNS de saída disponível')

    def resolve(self, request, handler):
        qname = str(request.q.qname).rstrip('.').lower()
        qtype = QTYPE.get(request.q.qtype, str(request.q.qtype))
        start = time.perf_counter()
        client = tuple(getattr(handler, 'client_address', ())[:2]) or None

        def ms():
            return (time.perf_counter() - start) * 1000

        if qname == DOH_CANARY:
            self.record(qname, qtype, 'blocked', 'Canário DoH (Firefox): DNS criptografado automático desativado', ms(), client=client)
            return build_block_reply(request, canary=True)
        action, reason = self.classify(qname)
        if action == 'blocked':
            self.record(qname, qtype, 'blocked', reason, ms(), client=client)
            return build_block_reply(request)
        cache_key = (qname, request.q.qtype, request.q.qclass)
        cached = self._cache_get(cache_key)
        if cached is not None:
            reply = DNSRecord.parse(cached.pack())
            reply.header.id = request.header.id
            self.record(qname, qtype, 'allowed', 'Cache local', ms())
            return reply
        try:
            wire, upstream = self._forward(request.pack(), qname)
            reply = DNSRecord.parse(wire)
        except Exception as exc:
            self.record(qname, qtype, 'error', f'{type(exc).__name__}: {exc}', ms())
            failure = request.reply()
            failure.header.rcode = RCODE.SERVFAIL
            return failure
        cloaked = find_cloaked(reply, self.classify)
        if cloaked:
            target, why = cloaked
            self.record(qname, qtype, 'blocked', f'CNAME disfarçado → {target} ({why})', ms(), client=client)
            return build_block_reply(request)
        self._cache_put(cache_key, reply)
        self.record(qname, qtype, 'allowed', f'Encaminhado para {upstream}', ms())
        return reply


class UDPServer6(UDPServer):
    address_family = socket.AF_INET6


class TCPServer6(TCPServer):
    address_family = socket.AF_INET6


class DnsFilterService:
    def __init__(self):
        self.servers = []
        self.running = False
        self.listen_addresses = []
        self.listen_port = None
        self.mode = None
        self.skipped = []

    @staticmethod
    def can_bind(address, port=53):
        family = socket.AF_INET6 if ':' in str(address) else socket.AF_INET
        probes = []
        try:
            for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                probe = socket.socket(family, kind)
                probes.append(probe)
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
                probe.bind((address, int(port)))
            return True, ''
        except OSError as exc:
            return False, str(exc)
        finally:
            for probe in probes:
                probe.close()

    def start(self, addresses=('127.0.0.1',), port=53, upstreams=DEFAULT_UPSTREAMS, mode='loopback',
              local_upstreams=None, optional=(), upstream_port=53):
        """addresses: obrigatórios (falha se algum estiver ocupado).
        optional: ex. ('::1',) — usados se a porta estiver livre; senão ficam em self.skipped."""
        if self.running:
            return
        addresses = list(dict.fromkeys(str(a) for a in addresses))
        if not addresses:
            raise RuntimeError('Nenhum endereço local para iniciar o DNS.')
        unavailable = []
        for address in addresses:
            ok, error = self.can_bind(address, port)
            if not ok:
                unavailable.append(f'{address}:{port} ({error})')
        if unavailable:
            raise RuntimeError('Não foi possível reservar todos os endereços DNS: ' + '; '.join(unavailable))
        self.skipped = []
        for address in optional:
            ok, error = self.can_bind(address, port)
            if ok:
                addresses.append(str(address))
            else:
                self.skipped.append(f'{address}:{port} ({error})')
        resolver = FilterResolver(upstreams=upstreams, local_upstreams=local_upstreams, upstream_port=upstream_port)
        logger = DNSLogger(log='-request,-reply,-truncated,-error', prefix=False)  # sem spam no console
        started = []
        try:
            for address in addresses:
                for tcp in (False, True):
                    if ':' in address:
                        cls = TCPServer6 if tcp else UDPServer6
                    else:
                        cls = TCPServer if tcp else UDPServer
                    server = DNSServer(resolver, port=int(port), address=address, tcp=tcp, logger=logger, server=cls)
                    server.start_thread()
                    started.append(server)
        except Exception as exc:
            self._close(started)
            raise RuntimeError(f'Falha ao iniciar o DNS local: {exc}') from exc
        self.servers = started
        self.running = True
        self.listen_addresses = addresses
        self.listen_port = int(port)
        self.mode = mode

    @staticmethod
    def _close(servers):
        for server in servers:
            try:
                server.stop()  # encerra o laço de atendimento
            except Exception:
                pass
            try:
                server.server.server_close()  # libera a porta (sem isso, reativar falhava "porta ocupada")
            except Exception:
                pass

    def alive(self):
        return self.running and all(getattr(s, 'thread', None) and s.thread.is_alive() for s in self.servers)

    def stop(self):
        self._close(self.servers)
        self.servers = []
        self.running = False
        self.listen_addresses = []
        self.listen_port = None
        self.mode = None
