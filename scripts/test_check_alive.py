import unittest

from scripts.check_alive import is_mobile


class MobileProtocolFilterTests(unittest.TestCase):
    def test_accepts_tcp_configs_on_nonstandard_ports(self):
        self.assertTrue(is_mobile({"port": 2006, "scheme": "vless"}))
        self.assertTrue(is_mobile({"port": 10443, "scheme": "trojan"}))

    def test_excludes_udp_configs_even_on_standard_ports(self):
        self.assertFalse(is_mobile({"port": 443, "scheme": "hysteria2"}))
        self.assertFalse(is_mobile({"port": 2006, "scheme": "tuic"}))


if __name__ == "__main__":
    unittest.main()
