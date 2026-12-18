import json
import threading
import time
import unittest
import urllib.request

from tests import conftest_env  # noqa: F401
from adblock import protection, store


class AsyncProtectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        store.init_db()

    def test_start_enable_returns_immediately_with_progress_and_reports_error(self):
        prot = protection.Protection()

        def slow_fail():
            prot._step('Lendo adaptadores de rede…')
            time.sleep(0.4)
            raise RuntimeError('falha de teste')
        prot.enable = slow_fail
        done = []
        t0 = time.monotonic()
        prot.start_enable(on_done=done.append)
        self.assertLess(time.monotonic() - t0, 0.2)            # o clique não espera a operação
        self.assertTrue(prot.status()['busy'])                  # o painel vê "em andamento"
        with self.assertRaises(RuntimeError):                   # segundo clique é recusado, não duplica
            prot.start_enable()
        for _ in range(50):
            if not prot.busy:
                break
            time.sleep(0.05)
        st = prot.status()
        self.assertEqual((st['busy'], done), ('', [False]))
        self.assertIn('falha de teste', st['last_error'])

    def test_start_disable_success_message(self):
        prot = protection.Protection()
        prot.disable = lambda: 'DNS original restaurado.'
        prot.start_disable()
        for _ in range(50):
            if not prot.busy:
                break
            time.sleep(0.05)
        self.assertEqual(prot.status()['message'], 'DNS original restaurado.')


class PanelApi(unittest.TestCase):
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

    def get(self, path):
        r = urllib.request.Request(f'http://127.0.0.1:{self.web.PORT}{path}', headers={'Host': f'127.0.0.1:{self.web.PORT}'})
        return json.loads(urllib.request.urlopen(r, timeout=5).read())

    def test_state_only_computes_requested_tab(self):
        store.record_event('x.tracker.example', 'A', 'blocked', 'lista')
        store.flush_events()
        blocked = self.get('/api/state?tab=blocked')
        self.assertEqual(blocked['tab'], 'blocked')
        self.assertTrue(blocked['blocked'])
        self.assertEqual((blocked['domains'], blocked['flows'], blocked['events']), ([], [], []))
        events = self.get('/api/state?tab=events')
        self.assertTrue(events['events'])
        self.assertEqual(events['blocked'], [])
        self.assertEqual(self.get('/api/state?tab=lixo')['tab'], 'blocked')  # aba inválida cai no padrão
        self.assertIn('busy', self.get('/api/state')['protection'])


if __name__ == '__main__':
    unittest.main()
