import unittest

import os
import tempfile
import urllib.parse

from app.checker import EGRESS_SOURCES, _egress_code, _trace_fields
from scripts.check_alive import (
    _log_reason,
    alive_line,
    exit_label,
    is_mobile,
    node_connected,
)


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


class AliveLineTests(unittest.TestCase):
    """В логе пула должен быть виден адрес выжившего, а не только количество."""

    def test_includes_host_port_and_latency(self):
        self.assertEqual(
            alive_line(
                {
                    "parsed": {"host": "api.example.com", "port": 443},
                    "latency": 812,
                }
            ),
            "api.example.com:443 — 812 мс",
        )

    def test_without_latency_keeps_address(self):
        self.assertEqual(
            alive_line({"parsed": {"host": "1.2.3.4", "port": 80}, "latency": None}),
            "1.2.3.4:80",
        )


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


class EgressCountryTests(unittest.TestCase):
    """Страна выхода: основной geo-API и запасные, если первый не ответил."""

    def test_ip_api_payload(self):
        self.assertEqual(_egress_code({"countryCode": "nl"}, "countryCode"), "NL")

    def test_ipwho_payload(self):
        self.assertEqual(
            _egress_code({"success": True, "country_code": "de"}, "country_code"),
            "DE",
        )

    def test_cloudflare_trace_payload(self):
        data = _trace_fields("fl=1\nip=1.2.3.4\nloc=fi\ntls=off\n")
        self.assertEqual(_egress_code(data, "loc"), "FI")

    def test_failed_or_malformed_payload_is_empty(self):
        self.assertEqual(
            _egress_code({"success": False, "country_code": "US"}, "country_code"),
            "",
        )
        self.assertEqual(_egress_code({"status": "fail"}, "countryCode"), "")
        self.assertEqual(_egress_code(None, "countryCode"), "")

    def test_sources_are_independent_and_plain_http(self):
        hosts = {urllib.parse.urlsplit(url).hostname for url, _, _ in EGRESS_SOURCES}
        self.assertGreaterEqual(len(hosts), 3)
        self.assertTrue(all(url.startswith("http://") for url, _, _ in EGRESS_SOURCES))


class ResolvedServerTests(unittest.TestCase):
    """sing-box на Android не резолвит имена — адрес узла отдаём IP-литералом."""

    def test_hostname_replaced_with_ip(self):
        from app import checker as module

        original = module._ipv4
        module._ipv4 = lambda host, port=None: "9.9.9.9"
        try:
            item = module._with_resolved_server(
                {"type": "vless", "server": "api.example.com"}
            )
        finally:
            module._ipv4 = original
        self.assertEqual(item["server"], "9.9.9.9")

    def test_ip_address_left_untouched(self):
        from app import checker as module

        item = module._with_resolved_server({"type": "vless", "server": "1.2.3.4"})
        self.assertEqual(item["server"], "1.2.3.4")


class LogReasonTests(unittest.TestCase):
    """Диагностика должна показывать причину, а не только «HTTP 502»."""

    def _reason(self, text: str) -> str:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", delete=False, suffix=".log"
        ) as handle:
            handle.write(text)
            path = handle.name
        try:
            return _log_reason(path)
        finally:
            os.unlink(path)

    def test_prefers_error_line(self):
        reason = self._reason(
            "INFO start service\n"
            "2026-12-08 04:20:00 ERROR [123] outbound/vless: dial failed: i/o timeout\n"
        )
        self.assertIn("i/o timeout", reason)

    def test_falls_back_to_tail_without_error_word(self):
        reason = self._reason(
            "INFO sing-box started\n"
            "INFO [55] connection: dial tcp 1.2.3.4:443: connect: connection reset\n"
        )
        self.assertIn("connection reset", reason)


if __name__ == "__main__":
    unittest.main()
