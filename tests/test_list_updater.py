import unittest
from adblock.list_updater import _parse_domains

class ListUpdaterTests(unittest.TestCase):
    def test_plain_domain_list_is_validated_and_deduplicated(self):
        rows = ['# HaGeZi test list', '||invalid-wildcard.example^', 'not a domain']
        rows.extend(f'host{i}.example.com' for i in range(10050))
        rows.append('host1.example.com')
        parsed = _parse_domains(('\n'.join(rows)).encode(), 'leve')
        self.assertEqual(len(parsed), 10050)
        self.assertIn('host1.example.com', parsed)

    def test_rejects_too_small_download(self):
        with self.assertRaises(ValueError):
            _parse_domains(b'ads.example.com\n', 'leve')

if __name__ == '__main__':
    unittest.main()

class ProfileFilesTests(unittest.TestCase):
    def test_profiles_combine_main_and_extra_lists(self):
        from adblock.list_updater import PROFILE_FILES
        for profile, files in PROFILE_FILES.items():
            self.assertGreaterEqual(len(files), 3, profile)
            self.assertTrue(all(f.endswith('-onlydomains.txt') for f in files))
