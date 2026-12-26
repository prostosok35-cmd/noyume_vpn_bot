import asyncio
import unittest

import os
import tempfile
import urllib.parse

from app.checker import EGRESS_SOURCES, _egress_code, _trace_fields
from app.parser import parse_uri
from scripts.check_alive import (
    _ip24,
    _log_reason,
    alive_line,
    auth_headers,
    best_source_uris,
    candidate_key,
    check_items,
    exit_label,
    is_mobile,
    known_subnets,
    node_connected,
    pool_url,
    retry_key,
    select_candidates,
)


class AuthHeaderTests(unittest.TestCase):
    """Служебный токен должен уходить заголовком, а не в query string."""

    def test_token_is_bearer_header(self):
        self.assertEqual(auth_headers("secret"), {"Authorization": "Bearer secret"})

    def test_token_not_in_url(self):
        headers = auth_headers("secret")
        self.assertNotIn("secret", " ".join(headers.keys()))


class WsHostHeaderTests(unittest.TestCase):
    """WS без host должен получать Host = SNI, иначе белый шлюз отдаёт 502."""

    def test_missing_host_uses_sni(self):
        item = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@185.178.208.140:443"
            "?security=tls&type=ws&sni=cubeland.top&path=%2Fapi%2Fv2%2Fclient%2Fsession"
            "%2Fconnect&fp=firefox&alpn=http%2F1.1#test"
        )
        self.assertIsNotNone(item)
        self.assertEqual(
            item["outbound"]["transport"]["headers"]["Host"], "cubeland.top"
        )

    def test_explicit_host_wins(self):
        item = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@api.example.com:443"
            "?security=tls&type=ws&sni=front.example.com&host=api.example.com"
            "&path=%2Fsession#test"
        )
        self.assertIsNotNone(item)
        self.assertEqual(
            item["outbound"]["transport"]["headers"]["Host"], "api.example.com"
        )

    def test_raw_is_plain_tcp(self):
        item = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@46.243.235.0:443"
            "?security=reality&type=raw&sni=api-maps.yandex.ru&pbk=test&sid=01"
            "&flow=xtls-rprx-vision#test"
        )
        self.assertIsNotNone(item)
        self.assertNotIn("transport", item["outbound"])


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


class PrefilterRetryTests(unittest.TestCase):
    """Повтор отвергнутых идёт по знакомым сетям, а не по всему списку."""

    def test_ip24_only_for_ip_literals(self):
        self.assertEqual(_ip24("82.202.180.133"), "82.202.180")
        self.assertEqual(_ip24("api.example.com"), "")

    def test_known_subnets_resolves_host(self):
        from scripts import check_alive as module

        original = module._ipv4
        module._ipv4 = lambda host, port=None: (
            "82.202.180.133" if "example" in host else ""
        )
        try:
            subnets = known_subnets(
                [
                    "vless://12345678-1234-1234-1234-123456789012@api.example.com:443?security=tls&sni=x#x",
                    "vless://12345678-1234-1234-1234-123456789012@1.2.3.4:443?security=tls&sni=x#x",
                ]
            )
        finally:
            module._ipv4 = original
        self.assertIn("82.202.180", subnets)
        self.assertIn("1.2.3", subnets)

    def test_retry_key_prefers_familiar_subnet(self):
        base = {
            "host": "82.202.180.133",
            "port": 443,
            "scheme": "vless",
            "outbound": {"tls": {"server_name": "gosuslugi.ru"}},
            "uri": "vless://id@82.202.180.133:443?security=tls&sni=gosuslugi.ru#x",
        }
        other = dict(base, host="5.5.5.5")
        self.assertEqual(retry_key(base, {"82.202.180"})[0], 0)
        self.assertEqual(retry_key(other, {"82.202.180"})[0], 1)


class PoolScopeUrlTests(unittest.TestCase):
    def test_phone_scope_adds_query(self):
        self.assertEqual(
            pool_url("https://site/alive", "phone"),
            "https://site/alive?pool=phone",
        )
        self.assertEqual(
            pool_url("https://site/alive?x=1", "phone"),
            "https://site/alive?x=1&pool=phone",
        )
        self.assertEqual(pool_url("https://site/alive", "all"), "https://site/alive")


class TlsRetryTests(unittest.TestCase):
    """Конфиг, упавший на обычном TLS, получает один шанс с другим вариантом."""

    class FakeChecker:
        def __init__(self):
            self.variants = []

        async def check(self, outbound, variant=None):
            self.variants.append(variant)
            if variant == "chrome-fragment":
                return True, 42, None
            return False, None, "handshake"

    def test_retries_once_with_variant(self):
        checker = self.FakeChecker()
        alive = asyncio.run(
            check_items(
                checker,
                [{"outbound": {"type": "vless"}}],
                "тест",
                variant_retry="chrome-fragment",
            )
        )
        self.assertEqual(len(alive), 1)
        self.assertEqual(checker.variants, [None, "chrome-fragment"])


class WhitelistOrderTests(unittest.TestCase):
    """Порядок проверки — по замерам белых списков 2026 года.

    Сентябрь 2026: через белый список прошли только конфиги с настоящим TLS
    на 443, без TLS — 0. Декабрь 2026: решает адрес назначения, поэтому
    CDN WebSocket+TLS на 443 — такой же рабочий класс, а не мусор в хвосте
    (21.12.2026 рабочим был именно он); без TLS и не-443 — позже.
    """

    def test_reality_ru_sni_before_cdn_ws(self):
        reality = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@1.2.3.4:443"
            "?security=reality&type=tcp&sni=vk.com&pbk=k&sid=01#reality"
        )
        cdn = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@cdn.example.com:443"
            "?security=tls&type=ws&sni=cdn.example.com&path=%2Fws#cdn"
        )
        self.assertIsNotNone(reality)
        self.assertIsNotNone(cdn)
        self.assertLess(candidate_key(reality), candidate_key(cdn))

    def test_ru_sni_before_foreign_sni(self):
        ru = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@1.2.3.4:443"
            "?security=reality&type=tcp&sni=max.ru&pbk=k&sid=01#ru"
        )
        foreign = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@1.2.3.4:443"
            "?security=reality&type=tcp&sni=www.microsoft.com&pbk=k&sid=01#foreign"
        )
        self.assertLess(candidate_key(ru), candidate_key(foreign))

    def test_tls_before_no_tls(self):
        tls = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@1.2.3.4:443"
            "?security=tls&type=tcp&sni=vk.com#tls"
        )
        plain = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@1.2.3.4:443"
            "?security=none&type=tcp#plain"
        )
        self.assertLess(candidate_key(tls), candidate_key(plain))

    def test_443_before_other_port(self):
        p443 = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@1.2.3.4:443"
            "?security=reality&type=tcp&sni=vk.com&pbk=k&sid=01#a"
        )
        other = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@1.2.3.4:8443"
            "?security=reality&type=tcp&sni=vk.com&pbk=k&sid=01#b"
        )
        self.assertLess(candidate_key(p443), candidate_key(other))

    def test_plain_ws_is_last(self):
        plain_ws = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@1.2.3.4:80"
            "?security=none&type=ws&host=vk.com&path=%2F#ws"
        )
        reality = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@1.2.3.4:443"
            "?security=reality&type=grpc&sni=vk.com&pbk=k&sid=01#r"
        )
        self.assertLess(candidate_key(reality), candidate_key(plain_ws))

    def test_cdn_ws_tls_443_before_other_port(self):
        """Живой WS+TLS на 443 не должен стоять после Reality на 9881."""
        ws = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@91.215.41.126:443"
            "?security=tls&type=ws&sni=www.bluecanyongear.com&path=%2Fapi#ws"
        )
        grpc = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@176.108.243.97:9881"
            "?security=reality&type=grpc&sni=dl.google.com&pbk=k&sid=01#grpc"
        )
        self.assertLess(candidate_key(ws), candidate_key(grpc))

    def test_ru_sni_8443_before_foreign_443(self):
        """Российское имя важнее порта: 8443 с adfstat.yandex.ru раньше чужого 443."""
        ru8443 = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@1.2.3.4:8443"
            "?security=reality&type=tcp&sni=adfstat.yandex.ru&pbk=k&sid=01#ru"
        )
        foreign443 = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@5.6.7.8:443"
            "?security=reality&type=tcp&sni=www.cloudflare.com&pbk=k&sid=01#abroad"
        )
        self.assertIsNotNone(ru8443)
        self.assertIsNotNone(foreign443)
        self.assertLess(candidate_key(ru8443), candidate_key(foreign443))

    def test_cdn_ws_tls_before_no_tls(self):
        ws = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@91.215.41.126:443"
            "?security=tls&type=ws&sni=www.bluecanyongear.com&path=%2Fapi#ws"
        )
        plain = parse_uri(
            "vless://00000000-0000-4000-8000-000000000000@91.215.41.126:443"
            "?security=none&type=tcp#plain"
        )
        self.assertLess(candidate_key(ws), candidate_key(plain))


class SourceSelectionTests(unittest.TestCase):
    """Квота источника и дедуп не должны терять свежий рабочий класс."""

    def test_best_source_uris_ranks_before_quota(self):
        plain = (
            "vless://00000000-0000-4000-8000-000000000000@1.2.3.4:443"
            "?security=none&type=tcp#plain"
        )
        good = (
            "vless://00000000-0000-4000-8000-000000000000@91.215.41.126:443"
            "?security=tls&type=ws&sni=www.bluecanyongear.com&path=%2Fapi#good"
        )
        self.assertEqual(best_source_uris([plain, good], 1), [good])

    def test_select_candidates_keeps_better_class_for_same_endpoint(self):
        plain = (
            "vless://00000000-0000-4000-8000-000000000000@91.215.41.126:443"
            "?security=none&type=tcp#plain"
        )
        good = (
            "vless://00000000-0000-4000-8000-000000000000@91.215.41.126:443"
            "?security=tls&type=ws&sni=www.bluecanyongear.com&path=%2Fapi#good"
        )
        chosen = select_candidates([plain, good], set())
        self.assertEqual(len(chosen), 1)
        self.assertEqual(chosen[0]["uri"], good)


if __name__ == "__main__":
    unittest.main()
