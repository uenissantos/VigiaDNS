import unittest
from tests import conftest_env  # noqa: F401
from adblock import store, policy


class PolicyStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        store.init_db()

    def test_precedence_allow_over_block_and_cache_invalidates(self):
        self.assertTrue(policy.classify_domain('ads.doubleclick.net')[0])
        store.add_domain('allowlist', 'doubleclick.net')
        blocked, reason = policy.classify_domain('ads.doubleclick.net')
        self.assertFalse(blocked)
        self.assertEqual(reason, 'Liberado manualmente')
        store.remove_domain('allowlist', 'doubleclick.net')
        self.assertTrue(policy.classify_domain('ads.doubleclick.net')[0])

    def test_custom_block_and_underscore_names_do_not_raise(self):
        store.add_domain('blocklist', 'tracker.example')
        self.assertEqual(store.classify('x.tracker.example')[0], 'blocked')
        store.remove_domain('blocklist', 'tracker.example')
        self.assertEqual(store.classify('_dmarc.example.com')[0], 'allowed')
        self.assertNotIn('indisponível', store.classify('_sip._tcp.example.com')[1])

    def test_remote_list_is_used_after_replace(self):
        store.replace_remote_domains('leve', {'remote-ads.example'}, 'test')
        self.assertTrue(policy.classify_domain('a.remote-ads.example')[0])
        self.assertIn('HaGeZi', policy.classify_domain('remote-ads.example')[1])

    def test_maximo_profile_is_valid_and_has_list_file(self):
        from adblock import list_updater
        self.assertIn('maximo', policy.PROFILES)
        self.assertIn('maximo', list_updater.PROFILE_FILES)
        self.assertIn('maximo', list_updater.MIN_ENTRIES)
        policy.save_settings(profile='maximo')
        try:
            self.assertEqual(policy.get_settings()['profile'], 'maximo')
            self.assertTrue(policy.classify_domain('x.doubleclick.net')[0])
        finally:
            policy.save_settings(profile='leve')

    def test_doh_blocking_default_on_and_can_disable(self):
        # Padrão novo: bloquear DoH ligado (navegador não contorna o filtro).
        self.assertTrue(policy.classify_domain('dns.google')[0])
        policy.save_settings(block_doh=False)
        try:
            self.assertFalse(policy.classify_domain('dns.google')[0])
        finally:
            policy.save_settings(block_doh=True)

    def test_observed_does_not_overwrite_blocked_status(self):
        store.record_event('flip.example', 'A', 'blocked', 'x')
        store.flush_events()
        store.set_filter_active(False)
        store.record_observed_domain('flip.example', 'TLS-SNI', 'sni')
        store.flush_events()
        row = [r for r in store.discovered_domains(1000) if r['domain'] == 'flip.example'][0]
        self.assertEqual(row['last_action'], 'blocked')
        self.assertEqual(row['query_count'], 2)

    def test_dns_observation_skipped_when_filter_active(self):
        store.set_filter_active(True)
        try:
            store.record_observed_domain('dup.example', 'DNS', 'dns')
            store.flush_events()
            self.assertNotIn('dup.example', [r['domain'] for r in store.discovered_domains(1000)])
        finally:
            store.set_filter_active(False)


if __name__ == '__main__':
    unittest.main()
