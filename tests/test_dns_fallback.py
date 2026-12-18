import unittest
from adblock.system_dns import choose_dns_targets, interface_targets

class DnsFallbackPlanTests(unittest.TestCase):
    def setUp(self):
        self.adapters = [
            {"Index": 7, "Alias": "Wi-Fi", "IPv4": "192.168.1.20", "Servers": ["192.168.1.1"]},
            {"Index": 12, "Alias": "Ethernet", "IPv4": "10.0.0.5", "Servers": []},
        ]

    def test_primary_plan_uses_loopback_for_all_adapters(self):
        plan = choose_dns_targets(self.adapters)
        self.assertEqual(plan["mode"], "loopback")
        self.assertEqual([x["IPv4"] for x in plan["targets"]], ["127.0.0.1", "127.0.0.1"])

    def test_fallback_uses_each_adapter_address(self):
        plan = interface_targets(self.adapters)
        self.assertEqual(plan["mode"], "interface")
        self.assertEqual([x["IPv4"] for x in plan["targets"]], ["192.168.1.20", "10.0.0.5"])

if __name__ == "__main__":
    unittest.main()
