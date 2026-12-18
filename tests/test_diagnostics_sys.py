import json
import socket
import threading
import unittest
import urllib.request
import urllib.error

from tests import conftest_env  # noqa: F401
from adblock import diagnostics, system_dns, store
from adblock.diagnostics import run_diagnostic

LOCAL = {'mode': 'loopback', 'addresses': ['127.0.0.1'], 'ipv6_loopback': True, 'interceptor': False}


def make_env(adapters, lookup, extra=None, seen='blocked', direct=('0.0.0.0',)):
    return {'flush': lambda: True, 'adapters': lambda: adapters, 'extra': lambda: extra or {'Smart': 1},
            'lookup_system': lookup, 'lookup_direct': lambda a, n, q='A': list(direct), 'seen': (lambda n: seen) if not callable(seen) else seen}


GOOD = [{'Alias': 'Wi-Fi', 'Servers': ['127.0.0.1'], 'Servers6': ['::1'], 'IPv4': '192.168.0.2'}]


class DiagnosticTests(unittest.TestCase):
    def test_all_good(self):
        r = run_diagnostic(LOCAL, make_env(GOOD, lambda n, f: ['0.0.0.0']))
        self.assertTrue(r['ok'], r)

    def test_user_scenario_ipv6_leak_and_external_answer(self):
        # filtro local OK, mas o Windows recebe IP real e há DNS IPv6 do roteador
        bad = [{'Alias': 'Wi-Fi', 'Servers': ['127.0.0.1'], 'Servers6': ['2804:14d::1'], 'IPv4': '192.168.0.2'}]
        r = run_diagnostic(LOCAL, make_env(bad, lambda n, f: ['142.251.132.46'], seen=None,
                                           extra={'Smart': None, 'Cache': [{'Name': 'doubleclick.net', 'Data': '142.251.132.46'}]}))
        self.assertFalse(r['ok'])
        ids = {c['id']: c['status'] for c in r['checks']}
        self.assertEqual(ids['local_server'], 'PASS')
        self.assertEqual(ids['windows_probe'], 'FAIL')
        self.assertEqual(ids['adapters_v6'], 'WARN')
        self.assertTrue({'enable_interceptor', 'reapply_dns', 'disable_parallel', 'flush'} <= set(r['repairs']))
        self.assertTrue(any('IPv6' in c for c in r['causes']))

    def test_parallel_leak_detected_when_filter_saw_query(self):
        calls = {'n': 0}

        def lookup(name, fam):
            calls['n'] += 1
            return ['0.0.0.0'] if 'vigiadns-probe' not in name or calls['n'] % 2 else ['1.2.3.4']
        r = run_diagnostic(LOCAL, make_env(GOOD, lookup, seen='blocked'))
        self.assertFalse(r['ok'])
        self.assertIn('disable_parallel', r['repairs'])

    def test_windows_returns_name_error_for_blocked_domain_is_pass(self):
        # cenário real do usuário: filtro bloqueou, mas o Windows entrega lista vazia (sem 0.0.0.0)
        r = run_diagnostic(LOCAL, make_env(GOOD, lambda n, f: [], seen='blocked'))
        self.assertTrue(r['ok'], r)

    def test_empty_answer_without_filter_seeing_it_is_fail(self):
        r = run_diagnostic(LOCAL, make_env(GOOD, lambda n, f: [], seen=None))
        self.assertFalse(r['ok'])

    def test_interceptor_filters_use_no_windivert2_only_fields(self):
        from adblock import interceptor
        for expr in interceptor.OUT_FILTERS + interceptor.IN_FILTERS:
            self.assertNotIn('loopback', expr)

    def test_interceptor_covers_ipv6(self):
        bad = [{'Alias': 'Wi-Fi', 'Servers': ['127.0.0.1'], 'Servers6': ['2804:14d::1'], 'IPv4': '1.1.1.1'}]
        ctx = dict(LOCAL, interceptor=True, ipv6_loopback=False)
        r = run_diagnostic(ctx, make_env(bad, lambda n, f: ['0.0.0.0']))
        self.assertTrue(r['ok'])
        self.assertEqual([c for c in r['checks'] if c['id'] == 'adapters_v6'][0]['status'], 'PASS')

    def test_interceptor_only_mode_has_no_local_server_check_fail(self):
        ctx = {'mode': 'interceptor', 'addresses': [], 'ipv6_loopback': False, 'interceptor': True}
        r = run_diagnostic(ctx, make_env([{'Alias': 'Eth', 'Servers': ['8.8.8.8'], 'Servers6': [], 'IPv4': '1.1.1.1'}],
                                         lambda n, f: ['0.0.0.0']))
        self.assertTrue(r['ok'])

    def test_real_lookup_helpers(self):
        self.assertEqual(diagnostics.system_lookup('localhost', socket.AF_INET), ['127.0.0.1'])


class SystemDnsPure(unittest.TestCase):
    def test_clean_servers(self):
        self.assertEqual(system_dns.clean_servers(['127.0.0.1', '::1', 'fec0:0:0:ffff::1%1', '8.8.8.8',
                                                   'fe80::1%12', 'lixo', '192.168.0.2'], own_ips={'192.168.0.2'}),
                         ['8.8.8.8', 'fe80::1'])

    def test_backup_entry_never_stores_our_own_address(self):
        t = {'Index': 4, 'Alias': 'Wi-Fi', 'Servers': ['127.0.0.1'], 'Servers6': ['::1'], 'Static4': True,
             'Static6': True, 'IPv4': '127.0.0.1', 'OwnIPv4': '192.168.0.2'}
        e = system_dns._backup_entry(t)
        self.assertEqual((e['Servers'], e['Static4'], e['Static6']), ([], False, False))  # volta ao automático
        t2 = dict(t, Servers=['1.1.1.1'], Static4=True)
        e2 = system_dns._backup_entry(t2)
        self.assertEqual((e2['Servers'], e2['Static4']), (['1.1.1.1'], True))

    def test_original_servers_from_backup(self):
        system_dns._save_backup({'adapters': [{'Index': 1, 'Servers': ['192.168.0.1'], 'Servers6': []}], 'policy': None})
        try:
            self.assertEqual(system_dns.original_servers(), ['192.168.0.1'])
            old = [{'Index': 1, 'Servers': ['192.168.0.1']}]  # formato v0.4
            system_dns.BACKUP.write_text(json.dumps(old), encoding='utf-8')
            self.assertEqual(system_dns._load_backup()['adapters'], old)
        finally:
            system_dns.BACKUP.unlink(missing_ok=True)

    def test_targets(self):
        ads = [{'Index': 1, 'Alias': 'A', 'IPv4': '192.168.0.2', 'Servers': ['1.1.1.1']},
               {'Index': 2, 'Alias': 'VPN', 'IPv4': '', 'Servers': []}]
        self.assertEqual(len(system_dns.choose_dns_targets(ads)['targets']), 2)  # todas as interfaces
        self.assertEqual(len(system_dns.interface_targets(ads)['targets']), 1)


class PanelSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from http.server import ThreadingHTTPServer
        from adblock import web_ui
        store.init_db()
        cls.web = web_ui
        try:
            cls.srv = ThreadingHTTPServer(('127.0.0.1', web_ui.PORT), web_ui.Handler)
        except OSError:
            raise unittest.SkipTest('porta 8765 ocupada')
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def req(self, path, method='GET', headers=None, body=b'{}'):
        h = {'Host': f'127.0.0.1:{self.web.PORT}'}
        h.update(headers or {})
        r = urllib.request.Request(f'http://127.0.0.1:{self.web.PORT}{path}', data=body if method == 'POST' else None,
                                   headers=h, method=method)
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_state_and_page(self):
        code, raw = self.req('/api/state')
        self.assertEqual(code, 200)
        self.assertIn('protection', json.loads(raw))
        self.assertEqual(self.req('/')[0], 200)

    def test_csrf_and_rebinding_blocked(self):
        self.assertEqual(self.req('/api/blocking/disable', 'POST')[0], 403)  # sem cabeçalho próprio
        self.assertEqual(self.req('/api/blocking/disable', 'POST', {'X-VigiaDNS': '1', 'Origin': 'https://evil.example'})[0], 403)
        self.assertEqual(self.req('/api/state', headers={'Host': 'evil.example'})[0], 403)  # DNS rebinding
        code, raw = self.req('/api/domain/allow', 'POST', {'X-VigiaDNS': '1'}, b'{"domain":"ok.example"}')
        self.assertEqual(code, 200)
        self.req('/api/domain/reblock', 'POST', {'X-VigiaDNS': '1'}, b'{"domain":"ok.example"}')


if __name__ == '__main__':
    unittest.main()
