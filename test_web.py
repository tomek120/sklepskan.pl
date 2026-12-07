import subprocess
import unittest
from ipaddress import ip_network
from unittest.mock import patch
from bs4 import BeautifulSoup
import app as web
import network
import scan_worker
from company import MAX_CONTEXT, MAX_OBSERVATIONS, extract_nips, short_context
from scanner import MAX_LINK_TEXT, MAX_REPORT_LINKS, collect_links

from network import outcome

BASE = "http://127.0.0.1:5000"


def sample_report():
    checks = {
        name: outcome("unknown", message="Brak danych")
        for name in ["domain_age", "tls", "mx", "spf", "dmarc", "legal_links"]
    }
    return dict(
        technical_host="example.com",
        started_at="2026-11-12",
        final_url="https://example.com",
        checks=checks,
        seller=outcome("unknown", message="Nie ustalono sprzedawcy"),
        pages=[],
        findings=[],
        foreign_identifiers=[],
        limitations=["Bez JavaScript."],
    )


class WebTests(unittest.TestCase):
    def setUp(self):
        web.app.config["TESTING"] = True
        self.client = web.app.test_client()
        response = self.client.get("/", base_url=BASE)
        soup = BeautifulSoup(response.data, "html.parser")
        self.token = soup.find("meta", attrs={"name": "csrf-token"})["content"]

    def post(self, data):
        return self.client.post(
            "/analyze", base_url=BASE, json=data, headers={"X-CSRF-Token": self.token}
        )

    def test_form_and_assets(self):
        for path in ["/", "/static/style.css", "/static/app.js"]:
            with self.client.get(path, base_url=BASE) as response:
                self.assertEqual(response.status_code, 200)

    def test_missing_token(self):
        self.assertEqual(
            self.client.post(
                "/analyze", base_url=BASE, json={"address": "example.com"}
            ).status_code,
            403,
        )

    def test_bad_address(self):
        for address in ["", [], None, "x" * 2049]:
            self.assertEqual(self.post({"address": address}).status_code, 400)

    def test_foreign_host(self):
        self.assertEqual(
            self.client.get("/", base_url="http://evil.example:5000").status_code, 400
        )

    def test_busy(self):
        web.scan_lock.acquire()
        try:
            self.assertEqual(self.post({"address": "example.com"}).status_code, 429)
        finally:
            web.scan_lock.release()

    def test_public_scan_interval(self):
        # Druga poprawna próba nie uruchamia kolejnego procesu od razu.
        with (
            patch.object(web, "public_mode", True),
            patch.object(web, "next_scan_at", 0.0),
            patch.object(web, "client_next_scan_at", {}),
            patch.object(web, "run_public_scan", return_value=sample_report()) as scan,
        ):
            self.assertEqual(self.post({"address": "example.com"}).status_code, 200)
            response = self.post({"address": "example.com"})
            self.assertEqual(response.status_code, 429)
            self.assertGreater(int(response.headers["Retry-After"]), 0)
            scan.assert_called_once_with("example.com")

    def test_client_interval_after_global_interval(self):
        # Po globalnej przerwie inny klient może rozpocząć analizę.
        with (
            patch.object(web, "next_scan_at", 0.0),
            patch.object(web, "client_next_scan_at", {}),
            patch.object(web.time, "monotonic", side_effect=[100, 110, 110]),
        ):
            for address, expected in [("192.0.2.1", 0), ("192.0.2.1", 50), ("192.0.2.2", 0)]:
                with web.app.test_request_context(environ_base={"REMOTE_ADDR": address}):
                    self.assertEqual(web.scan_delay(), expected)

    def test_forwarded_address_requires_trusted_proxy(self):
        with web.app.test_request_context(
            headers={"X-Forwarded-For": "192.0.2.1, [2001:db8::1]:443"},
            environ_base={"REMOTE_ADDR": "192.0.2.2"},
        ):
            self.assertEqual(web.client_address(), "192.0.2.2")
            with patch.object(web, "trust_azure_proxy", True):
                self.assertEqual(web.client_address(), "2001:db8::1")

    def test_password_required_for_protected_site_and_analysis(self):
        with patch.object(web, "access_password", "haslo-testowe"):
            response = self.client.get("/", base_url=BASE)
            self.assertEqual(response.status_code, 401)
            self.assertIn("Basic", response.headers["WWW-Authenticate"])
            self.assertEqual(self.post({"address": "example.com"}).status_code, 401)
            self.assertEqual(
                self.client.get("/", base_url=BASE, auth=("sklepskan", "haslo-testowe")).status_code,
                200,
            )

    def test_report_size_limit(self):
        with patch.object(scan_worker, "MAX_REPORT_BYTES", 10):
            self.assertEqual(scan_worker.encode_report({"a": 0}), b'{"a":0}')
            self.assertIsNone(scan_worker.encode_report({"name": "Za długie"}))

    def test_configured_network_is_blocked(self):
        with patch.object(network, "BLOCKED_NETWORKS", (ip_network("8.8.8.0/24"),)):
            self.assertFalse(network.public_address("8.8.8.8"))
            self.assertTrue(network.public_address("1.1.1.1"))

    def test_report_link_and_evidence_limits(self):
        anchors = [
            f'<a href="/kontakt/{index}">Kontakt {"a" * MAX_LINK_TEXT}</a>'
            for index in range(MAX_REPORT_LINKS + 1)
        ]
        soup = BeautifulSoup("".join(anchors), "html.parser")
        links = collect_links(soup, "https://example.com/")
        self.assertEqual(len(links), MAX_REPORT_LINKS)
        self.assertEqual(len(links[0]["text"]), MAX_LINK_TEXT)

        blocks = [f"NIP {index:010}" for index in range(MAX_OBSERVATIONS + 1)]
        evidence, warnings = extract_nips(soup, "https://example.com/", blocks, [])
        self.assertEqual(len(evidence) + len(warnings), MAX_OBSERVATIONS)
        self.assertLessEqual(len(short_context("a" * 1000, 400, 800)), MAX_CONTEXT)

    def test_public_scan_timeout_releases_lock(self):
        # Po przekroczeniu czasu formularz dostaje błąd JSON i blokada się zwalnia.
        with (
            patch.object(web, "public_mode", True),
            patch.object(web, "next_scan_at", 0.0),
            patch.object(web, "client_next_scan_at", {}),
            patch.object(
                web,
                "run_public_scan",
                side_effect=subprocess.TimeoutExpired("scan_worker.py", 135),
            ),
        ):
            response = self.post({"address": "example.com"})
        self.assertEqual(response.status_code, 504)
        self.assertIn("limit czasu", response.json["error"])
        self.assertFalse(web.scan_lock.locked())

    def test_success_and_escaping(self):
        report = sample_report()
        report["technical_host"] = "<script>alert(1)</script>"
        report["internal_test_marker"] = "Dane wewnętrzne skanera"
        report["findings"] = [
            dict(
                nip="5170441148",
                checksum_valid=True,
                vat=outcome("found", {"name": "Firma", "vat_status": "Czynny"}),
                evidence=[],
            )
        ]
        with patch.object(web, "analyze_shop", return_value=report):
            response = self.post({"address": "example.com"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/html")
        html = response.get_data(as_text=True)
        self.assertIn("Czynny", html)
        self.assertNotIn("Dane wewnętrzne skanera", html)
        parsed = BeautifulSoup(html, "html.parser")
        self.assertIsNone(parsed.select_one("script, pre, #download, [download]"))

    def test_no_html(self):
        with patch.object(web, "analyze_shop", return_value=sample_report()):
            response = self.post({"address": "example.com"})
        self.assertIn("analiza NIP nie została wykonana", response.get_data(as_text=True))

    def test_validation_releases_lock(self):
        with patch.object(web, "analyze_shop", side_effect=ValueError("bad")):
            self.assertEqual(self.post({"address": "bad"}).status_code, 400)
        self.assertFalse(web.scan_lock.locked())

    def test_failure_releases_lock(self):
        with (
            patch.object(web, "analyze_shop", side_effect=RuntimeError("secret")),
            self.assertLogs(web.app.logger, level="ERROR"),
        ):
            response = self.post({"address": "example.com"})
        self.assertEqual(response.status_code, 500)
        self.assertNotIn("secret", response.json["error"])
        self.assertFalse(web.scan_lock.locked())


if __name__ == "__main__":
    unittest.main()
