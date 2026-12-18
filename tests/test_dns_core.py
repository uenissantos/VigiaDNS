import socket
import struct
import threading
import unittest

from tests import conftest_env  # noqa: F401
from dnslib import DNSRecord, DNSHeader, RR, QTYPE, A, CNAME, RCODE
from adblock import dns_logic, interceptor
from adblock.dns_server import DnsFilterService, FilterResolver, is_local_name


def classify(name):
    if name == 'tracker.net' or name.endswith('.tracker.net'):
        return 'blocked', 'lista'
    if name.endswith('doubleclick.net'):
        return 'blocked', 'regra'
    return 'allowed', 'ok'


def csum_ok(data):
    if len(data) % 2:
        data += b'\0'
    t = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return t == 0xFFFF


class LogicTests(unittest.TestCase):
    def test_block_reply_types(self):
        for qt, expect in (('A', '0.0.0.0'), ('AAAA', '::')):
            q = DNSRecord.question('x.doubleclick.net', qt)
            r = DNSRecord.parse(dns_logic.build_block_reply(q).pack())
            self.assertEqual([str(x.rdata) for x in r.rr], [expect])
            self.assertEqual(r.header.id, q.header.id)
        r = DNSRecord.parse(dns_logic.build_block_reply(DNSRecord.question('x.doubleclick.net', 'HTTPS')).pack())
        self.assertEqual((r.header.rcode, len(r.rr)), (RCODE.NOERROR, 0))

    def test_canary_and_inspect(self):
        res = dns_logic.inspect_query(DNSRecord.question('use-application-dns.net').pack(), classify)
        self.assertEqual(DNSRecord.parse(res[4]).header.rcode, RCODE.NXDOMAIN)
        self.assertEqual(dns_logic.inspect_query(DNSRecord.question('ads.doubleclick.net').pack(), classify)[0], 'blocked')
        self.assertEqual(dns_logic.inspect_query(DNSRecord.question('example.com').pack(), classify)[0], 'allowed')
        self.assertIsNone(dns_logic.inspect_query(b'lixo', classify))

    def test_cname_cloaking(self):
        q = DNSRecord.question('metrics.site.com')
        r = q.reply()
        r.add_answer(RR('metrics.site.com', QTYPE.CNAME, rdata=CNAME('edge.tracker.net'), ttl=60))
        r.add_answer(RR('edge.tracker.net', QTYPE.A, rdata=A('9.9.9.9'), ttl=60))
        found = dns_logic.inspect_response(r.pack(), classify)
        self.assertEqual(found[2], 'edge.tracker.net')
        self.assertEqual([str(x.rdata) for x in DNSRecord.parse(found[4]).rr], ['0.0.0.0'])
        ok = q.reply()
        ok.add_answer(RR('metrics.site.com', QTYPE.A, rdata=A('1.2.3.4'), ttl=60))
        self.assertIsNone(dns_logic.inspect_response(ok.pack(), classify))

    def test_local_names(self):
        for n in ('impressora', 'router.lan', '1.0.168.192.in-addr.arpa', 'pc.home.arpa'):
            self.assertTrue(is_local_name(n), n)
        self.assertFalse(is_local_name('example.com'))


class PacketTests(unittest.TestCase):
    def test_ipv4_checksums_and_forge(self):
        payload = DNSRecord.question('a.doubleclick.net').pack()
        raw = interceptor.build_udp_datagram('10.0.0.5', '8.8.8.8', 50000, 53, payload)
        self.assertTrue(csum_ok(raw[:20]))
        pseudo = socket.inet_aton('10.0.0.5') + socket.inet_aton('8.8.8.8') + struct.pack('!BBH', 0, 17, len(raw) - 20)
        self.assertTrue(csum_ok(pseudo + raw[20:]))
        self.assertEqual(struct.unpack('!H', raw[2:4])[0], len(raw))
        back = interceptor.forge_reply_datagram('10.0.0.5', '8.8.8.8', 50000, 53, b'resp')
        self.assertEqual(socket.inet_ntoa(back[12:16]), '8.8.8.8')
        self.assertEqual(struct.unpack('!HH', back[20:24]), (53, 50000))

    def test_ipv6_checksum(self):
        raw = interceptor.build_udp_datagram('fe80::1', '2001:4860:4860::8888', 50001, 53, b'abc')
        src, dst = socket.inet_pton(socket.AF_INET6, 'fe80::1'), socket.inet_pton(socket.AF_INET6, '2001:4860:4860::8888')
        udp = raw[40:]
        pseudo = src + dst + struct.pack('!IxxxB', len(udp), 17)
        self.assertTrue(csum_ok(pseudo + udp))
        self.assertEqual(struct.unpack('!H', raw[4:6])[0], len(udp))


class FakeUpstream(threading.Thread):
    """DNS 'externo' de teste: responde 9.9.9.9 para qualquer nome, CNAME para rastreador em cname.site.com."""
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.seen = []

    def run(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            q = DNSRecord.parse(data)
            name = str(q.q.qname).rstrip('.')
            self.seen.append(name)
            r = q.reply()
            if name == 'cname.site.com':
                r.add_answer(RR(name, QTYPE.CNAME, rdata=CNAME('x.tracker.net'), ttl=60))
            r.add_answer(RR(name if name != 'cname.site.com' else 'x.tracker.net', QTYPE.A, rdata=A('9.9.9.9'), ttl=60))
            self.sock.sendto(r.pack(), addr)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from adblock import store
        store.init_db()
        store.add_domain('blocklist', 'tracker.net')

    def test_end_to_end(self):
        up = FakeUpstream(); up.start()
        svc = DnsFilterService()
        port = 15353
        svc.start(['127.0.0.1'], port=port, upstreams=['127.0.0.1'], upstream_port=up.port, optional=('::1',))
        try:
            def ask(name, qt='A'):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(3)
                    s.sendto(DNSRecord.question(name, qt).pack(), ('127.0.0.1', port))
                    return DNSRecord.parse(s.recvfrom(4096)[0])
            self.assertEqual([str(x.rdata) for x in ask('ads.doubleclick.net').rr], ['0.0.0.0'])
            self.assertEqual([str(x.rdata) for x in ask('ads.doubleclick.net', 'AAAA').rr], ['::'])
            self.assertEqual([str(x.rdata) for x in ask('example.org').rr], ['9.9.9.9'])
            self.assertEqual([str(x.rdata) for x in ask('cname.site.com').rr], ['0.0.0.0'])  # CNAME disfarçado
            self.assertNotIn('ads.doubleclick.net', up.seen)  # bloqueado nunca vai ao upstream
            self.assertEqual(ask('use-application-dns.net').header.rcode, RCODE.NXDOMAIN)
            self.assertTrue(svc.alive())
        finally:
            svc.stop()
        # após parar, a porta precisa estar livre de novo (bug antigo: socket ficava aberto)
        ok, err = DnsFilterService.can_bind('127.0.0.1', port)
        self.assertTrue(ok, err)
        svc.start(['127.0.0.1'], port=port, upstreams=['127.0.0.1'], upstream_port=up.port)
        svc.stop()


if __name__ == '__main__':
    unittest.main()


class ResolverCacheTests(unittest.TestCase):
    def test_second_query_uses_cache(self):
        from adblock.dns_server import FilterResolver
        calls = []

        def fake_forward(wire, qname):
            calls.append(qname)
            req = DNSRecord.parse(wire)
            reply = req.reply()
            reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A('93.184.216.34'), ttl=120))
            return reply.pack(), '1.1.1.1'

        resolver = FilterResolver(classify_fn=lambda d: ('allowed', 'ok'),
                                  recorder=lambda *a, **k: None)
        resolver._forward = fake_forward
        req = DNSRecord.question('example.com', 'A')
        first = resolver.resolve(req, None)
        second = resolver.resolve(DNSRecord.question('example.com', 'A'), None)
        self.assertEqual(len(calls), 1)
        self.assertEqual([str(x.rdata) for x in second.rr], ['93.184.216.34'])
