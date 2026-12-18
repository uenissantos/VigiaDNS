import os
import socket
import unittest

from tests import conftest_env  # noqa: F401
from adblock import attribution, store


class AttributionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        store.init_db()

    def test_pid_from_udp_port_finds_own_socket(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
            self.assertEqual(attribution.pid_for_client('127.0.0.1', port), os.getpid())

    def test_direct_process_wins_over_log(self):
        att = attribution.Attributor(pid_lookup=lambda ip, port: 100, name_lookup=lambda pid: {100: 'chrome.exe'}.get(pid, ''),
                                     etw=lambda: {'ads.example': 200}, own_pid=1)
        self.assertEqual(att([(0, 'ads.example', ('127.0.0.1', 5000))]), {0: 'chrome.exe'})

    def test_svchost_resolved_through_dns_client_log(self):
        names = {100: 'svchost.exe', 200: 'firefox.exe'}
        calls = []
        att = attribution.Attributor(pid_lookup=lambda ip, port: 100, name_lookup=lambda pid: names.get(pid, ''),
                                     etw=lambda: calls.append(1) or {'ads.example': 200}, own_pid=1)
        out = att([(0, 'ads.example', ('127.0.0.1', 5000)), (1, 'other.example', ('127.0.0.1', 5000))])
        self.assertEqual(out[0], 'firefox.exe')
        self.assertEqual(out[1], attribution.GENERIC_LABEL)  # svchost sem correspondência no log
        self.assertEqual(len(calls), 1)  # uma única leitura do log por lote

    def test_unknown_process_is_empty_and_own_pid_ignored(self):
        att = attribution.Attributor(pid_lookup=lambda ip, port: None, name_lookup=lambda pid: '', etw=lambda: {}, own_pid=1)
        self.assertEqual(att([(0, 'x.example', ('127.0.0.1', 1))]), {})
        att2 = attribution.Attributor(pid_lookup=lambda ip, port: 1, name_lookup=lambda pid: 'python.exe', etw=lambda: {}, own_pid=1)
        self.assertEqual(att2([(0, 'x.example', ('127.0.0.1', 1))]), {})

    def test_store_saves_process_and_groups_blocked_by_domain(self):
        store.set_process_resolver(lambda items: {i: 'chrome.exe' for i, _d, _c in items})
        try:
            store.record_event('a.tracker.example', 'A', 'blocked', 'lista', 1.0, client=('127.0.0.1', 5000))
            store.record_event('a.tracker.example', 'A', 'blocked', 'lista', 1.0, client=('127.0.0.1', 5000))
            store.record_event('b.tracker.example', 'A', 'blocked', 'lista', 1.0, client=('127.0.0.1', 5001))
            store.record_event('ok.example', 'A', 'allowed', 'ok', 1.0, client=('127.0.0.1', 5002))
            store.flush_events()
        finally:
            store.set_process_resolver(None)
        rows = [dict(r) for r in store.blocked_events(10)]
        self.assertEqual([r['domain'] for r in rows[:2]], ['b.tracker.example', 'a.tracker.example'])  # mais recente primeiro
        self.assertEqual(rows[1]['n'], 2)
        self.assertEqual(rows[0]['process'], 'chrome.exe')
        self.assertNotIn('ok.example', [r['domain'] for r in rows])
        self.assertTrue(all('process' in dict(r) for r in store.recent_events(5)))

    def test_resolver_failure_does_not_lose_events(self):
        def boom(items):
            raise RuntimeError('x')
        store.set_process_resolver(boom)
        try:
            store.record_event('safe.tracker.example', 'A', 'blocked', 'lista', 1.0, client=('127.0.0.1', 1))
            store.flush_events()
        finally:
            store.set_process_resolver(None)
        self.assertIn('safe.tracker.example', [r['domain'] for r in store.blocked_events(50)])


if __name__ == '__main__':
    unittest.main()
