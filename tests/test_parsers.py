import unittest
from adblock.capture import parse_dns_payload, extract_tls_sni
try:
    from dnslib import DNSRecord
except ImportError:
    DNSRecord = None

class ParserTests(unittest.TestCase):
    @unittest.skipIf(DNSRecord is None, "dnslib será instalado pelo INICIAR_VIGIADNS.bat")
    def test_dns_query(self):
        wire = DNSRecord.question("example.com", "A").pack()
        parsed = parse_dns_payload(wire)
        self.assertEqual(parsed[0], "example.com")
        self.assertEqual(parsed[1], "A")
        self.assertFalse(parsed[2])

    @unittest.skipIf(DNSRecord is None, "dnslib será instalado pelo INICIAR_VIGIADNS.bat")
    def test_dns_tcp_framing(self):
        wire = DNSRecord.question("example.org", "AAAA").pack()
        parsed = parse_dns_payload(len(wire).to_bytes(2, "big") + wire, tcp=True)
        self.assertEqual(parsed[0], "example.org")
        self.assertEqual(parsed[1], "AAAA")

    def test_tls_sni(self):
        host = b"example.com"
        server_name = b"\x00" + len(host).to_bytes(2, "big") + host
        names = len(server_name).to_bytes(2, "big") + server_name
        ext = b"\x00\x00" + len(names).to_bytes(2, "big") + names
        body = (b"\x03\x03" + bytes(range(32)) + b"\x00" + b"\x00\x02\x13\x01" +
                b"\x01\x00" + len(ext).to_bytes(2, "big") + ext)
        handshake = b"\x01" + len(body).to_bytes(3, "big") + body
        record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
        self.assertEqual(extract_tls_sni(record), "example.com")

if __name__ == "__main__":
    unittest.main()
