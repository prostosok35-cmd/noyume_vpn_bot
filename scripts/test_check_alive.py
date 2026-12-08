import unittest

from scripts.check_alive import exit_label, is_mobile, node_connected


class MobileProtocolFilterTests(unittest.TestCase):
    def test_accepts_tcp_configs_on_nonstandard_ports(self):
        self.assertTrue(is_mobile({"port": 2006, "scheme": "vless"}))
        self.assertTrue(is_mobile({"port": 10443, "scheme": "trojan"}))

    def test_excludes_udp_configs_even_on_standard_ports(self):
        self.assertFalse(is_mobile({"port": 443, "scheme": "hysteria2"}))
        self.assertFalse(is_mobile({"port": 2006, "scheme": "tuic"}))


class CheckHostResultTests(unittest.TestCase):
    """check-host отдаёт успех словарём с time, а не None.

    Пока успех считался как `value[0] is None`, «узлы РФ не видят» срабатывало
    на каждом адресе и фильтр по России молча не работал.
    """

    def test_success_is_address_with_time(self):
        self.assertTrue(node_connected([{"address": "1.1.1.1", "time": 0.0024}]))

    def test_failure_and_pending(self):
        self.assertFalse(node_connected([{"error": "Connection timed out"}]))
        self.assertFalse(node_connected([]))
        self.assertIsNone(node_connected(None))


class ExitLabelTests(unittest.TestCase):
    """Страна выхода в имени не должна спорить с флагом страны входа."""

    def test_prefixes_exit_country(self):
        self.assertEqual(
            exit_label("NL", "🇪🇪 Estonia [*CIDR] VK"),
            "🇳🇱 NL — выход · 🇪🇪 Estonia [*CIDR] VK",
        )

    def test_empty_country_keeps_name(self):
        self.assertEqual(exit_label("", "сервер"), "сервер")

    def test_does_not_duplicate_prefix(self):
        once = exit_label("DE", "Германия")
        self.assertEqual(exit_label("DE", once), once)


if __name__ == "__main__":
    unittest.main()
