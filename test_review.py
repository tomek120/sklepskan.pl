"""Przypadki regresyjne dodane podczas uproszczenia i przeglądu zabezpieczeń."""

import contextlib
import io
import json
import time
import unittest
from pathlib import Path
from urllib.parse import urlsplit
from unittest.mock import patch

from bs4 import BeautifulSoup

import app as web
import company
import main
import network
import scanner
from test_main import FakeConnection, FakeResponse, URL, NIP, OTHER

FIXTURES = Path(__file__).parent / "tests" / "fixtures"
BASE = "http://127.0.0.1:5000"


def fixture_fetch(url, deadline, kind="html", allowed_host=None):
    """Zastępuje tylko sieć. Odczyt HTML, NIP i logika skanera działają normalnie."""
    path = urlsplit(url).path
    files = {
        "/": "home.html",
        "/kontakt": "contact.html",
        "/regulamin": "terms.html",
        "/regulamin/": "terms.html",
    }
    if path in files:
        body = (FIXTURES / files[path]).read_bytes()
    else:
        body = ("<html><p>" + path + "</p></html>").encode()
    return network.outcome(
        "ok", {"body": body, "charset": "utf-8", "redirects": [url]}, url
    )


def fixture_json(url, deadline, allowed_host=None):
    if "/domain/" in url:
        payload = {
            "ldhName": "example.com",
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}
            ],
        }
    else:
        nip = urlsplit(url).path.rsplit("/", 1)[-1]
        name = "Firma Testowa sp. z o.o."
        if nip == OTHER:
            name = "Firma Płatnicza sp. z o.o."
        payload = {
            "result": {
                "subject": {"nip": nip, "name": name, "statusVat": "Czynny"},
                "requestId": "TEST",
            }
        }
    return network.outcome("ok", {"payload": payload}, url)


class FullFlowTests(unittest.TestCase):
    def test_form_to_real_parser_to_report(self):
        # Symulujemy granicę sieci. Nie podmieniamy analyze_shop ani parserów.
        client = web.app.test_client()
        page = client.get("/", base_url=BASE)
        soup = BeautifulSoup(page.data, "html.parser")
        token = soup.find("meta", attrs={"name": "csrf-token"})["content"]
        with (
            patch.object(scanner, "fetch_resource", side_effect=fixture_fetch) as fetch,
            patch.object(network, "fetch_json", side_effect=fixture_json),
            patch.object(company, "fetch_json", side_effect=fixture_json) as vat_fetch,
            patch.object(
                scanner, "check_dns", return_value=network.outcome("not_found")
            ),
            patch.object(scanner, "check_tls", return_value=network.outcome("ok")),
            patch.object(web, "render_template", wraps=web.render_template) as render_report,
        ):
            response = client.post(
                "/analyze",
                base_url=BASE,
                json={"address": URL},
                headers={"X-CSRF-Token": token},
            )
        self.assertEqual(response.status_code, 200)
        report = render_report.call_args.kwargs["report"]
        self.assertEqual(len(report["findings"]), 2)
        self.assertEqual(report["seller"]["data"]["candidate"], NIP)
        self.assertEqual(report["foreign_identifiers"][0]["identifier"], "DE260543043")
        self.assertEqual(report["checks"]["domain_age"]["status"], "ok")
        self.assertEqual(len(report["duplicates"]), 1)
        self.assertEqual(len(report["pages"]), 5)
        self.assertEqual(fetch.call_count, 6)  # start + 4 różne strony + 1 duplikat
        self.assertEqual(
            vat_fetch.call_count, 2
        )  # numer z HTML i JSON-LD sprawdzany raz
        self.assertIn("Firma Testowa", response.get_data(as_text=True))
        self.assertIn("Czynny", response.get_data(as_text=True))
        json.dumps(report)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            main.print_report(report)
            main.print_report(report, verbose=True)
        self.assertIn(NIP, output.getvalue())


class InputAndResourceTests(unittest.TestCase):
    def test_unicode_csrf_is_rejected_without_exception(self):
        client = web.app.test_client()
        client.get("/", base_url=BASE)
        response = client.post(
            "/analyze",
            base_url=BASE,
            json={"address": URL},
            headers={"X-CSRF-Token": "ąę"},
        )
        self.assertEqual(response.status_code, 403)

    def test_oversized_form_is_json_error(self):
        client = web.app.test_client()
        response = client.post("/analyze", base_url=BASE, json={"address": "a" * 5000})
        self.assertEqual(response.status_code, 413)
        self.assertIn("error", response.json)

    def test_azure_platform_address_is_blocked(self):
        self.assertFalse(network.public_address("168.63.129.16"))

    def test_foreign_html_is_text_in_report(self):
        from test_web import sample_report

        client = web.app.test_client()
        page = client.get("/", base_url=BASE)
        soup = BeautifulSoup(page.data, "html.parser")
        token = soup.find("meta", attrs={"name": "csrf-token"})["content"]
        report = sample_report()
        report["findings"] = [
            {
                "nip": NIP,
                "checksum_valid": True,
                "vat": network.outcome(
                    "found",
                    {"name": "<img src=x onerror=alert(1)>", "vat_status": "Czynny"},
                ),
                "evidence": [
                    {
                        "source": URL,
                        "context": "<script>alert(1)</script>",
                        "role": "unknown",
                    }
                ],
            }
        ]
        with patch.object(web, "analyze_shop", return_value=report):
            response = client.post(
                "/analyze",
                base_url=BASE,
                json={"address": URL},
                headers={"X-CSRF-Token": token},
            )
        parsed = BeautifulSoup(response.data, "html.parser")
        self.assertEqual(parsed.find_all(["script", "img"]), [])
        self.assertIn("<script>alert(1)</script>", parsed.get_text())

    def test_scoped_ipv6_url_is_rejected(self):
        with self.assertRaises(ValueError):
            network.normalize_url("http://[fe80::1%25eth0]/")

    def test_both_nat64_ranges_are_blocked(self):
        for value in ["64:ff9b::7f00:1", "64:ff9b:1::7f00:1"]:
            self.assertFalse(network.public_address(value))

    def test_expired_budget_does_not_open_socket(self):
        with patch.object(network.socket, "socket") as sock:
            result = network.fetch_resource(URL, time.monotonic() - 1)
        self.assertEqual(result["status"], "timeout")
        sock.assert_not_called()

    def test_invalid_length_header_is_handled(self):
        response = FakeResponse(
            headers={"Content-Type": "text/html", "Content-Length": "wrong"}
        )
        with patch.object(
            network, "PinnedConnection", return_value=FakeConnection(response)
        ):
            result = network.fetch_resource(URL, time.monotonic() + 10)
        self.assertEqual(result["status"], "network_error")
        self.assertTrue(response.closed)

    def test_redirect_loop_stops(self):
        response = FakeResponse(302, {"Location": URL})
        with patch.object(
            network, "PinnedConnection", return_value=FakeConnection(response)
        ) as connect:
            result = network.fetch_resource(URL, time.monotonic() + 10)
        self.assertEqual(result["status"], "redirect_error")
        self.assertEqual(connect.call_count, 1)

    def test_rdap_wrong_domain_is_rejected(self):
        response = network.outcome("ok", {"payload": {"ldhName": "other.com"}})
        with patch.object(network, "fetch_json", return_value=response):
            result = network.check_domain_age("example.com", time.monotonic() + 10)
        self.assertEqual(result["status"], "invalid_response")

    def test_json_retains_final_source_and_redirects(self):
        fetched = network.outcome(
            "ok",
            {"body": b'{"events": []}', "redirects": ["a", "b"]},
            "https://registry.example/",
        )
        with patch.object(network, "fetch_resource", return_value=fetched):
            result = network.fetch_json(URL, time.monotonic() + 10)
        self.assertEqual(result["source"], fetched["source"])
        self.assertEqual(result["data"]["redirects"], ["a", "b"])

    def test_line_breaks_inside_same_paragraph(self):
        soup = BeautifulSoup("<p>NIP: 517\n044\n11\n48</p>", "html.parser")
        items, _ = company.extract_nips(soup, URL)
        self.assertEqual(items[0]["nip"], NIP)

    def test_cli_json_export_never_overwrites_file(self):
        import sys
        import tempfile
        from test_web import sample_report

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "raport.json"
            arguments = ["main.py", URL, "--json", str(path)]
            with (
                patch.object(sys, "argv", arguments),
                patch.object(main, "analyze_shop", return_value=sample_report()),
                patch.object(main, "print_report"),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(main.main(), 0)
                original = path.read_bytes()
                self.assertEqual(main.main(), 1)
                self.assertEqual(path.read_bytes(), original)

    def test_lowercase_nip_prefix(self):
        self.assertTrue(company.is_valid_nip("pl517-044-11-48"))

    def test_comments_do_not_become_company_data(self):
        soup = BeautifulSoup(
            "<!-- Sprzedawca NIP 5170441148 --><p>NIP 8522666251</p>", "html.parser"
        )
        items, _ = company.extract_nips(soup, URL)
        self.assertEqual([item["nip"] for item in items], [OTHER])
        self.assertEqual(items[0]["role"], "unknown")

    def test_many_nested_tags_do_not_require_python_recursion(self):
        html = "<div>" * 1200 + "<p>NIP 5170441148</p>" + "</div>" * 1200
        items, _ = company.extract_nips(BeautifulSoup(html, "html.parser"), URL)
        self.assertEqual(items[0]["nip"], NIP)

    def test_rate_limit_stops_other_registry_requests(self):
        grouped = {
            NIP: [{"context": "", "role": "seller_declared"}],
            OTHER: [{"context": "", "role": "unknown"}],
        }
        with patch.object(
            scanner, "get_vat_company", return_value=network.outcome("rate_limited")
        ) as get:
            findings = scanner.check_companies(grouped, False, time.monotonic() + 10)
        self.assertEqual(get.call_count, 1)
        self.assertEqual(
            [item["vat"]["status"] for item in findings], ["rate_limited", "skipped"]
        )

    def test_lookup_limit(self):
        grouped = {
            NIP: [{"context": "", "role": "seller_declared"}],
            OTHER: [{"context": "", "role": "unknown"}],
        }
        with (
            patch.object(scanner, "MAX_VAT_LOOKUPS", 1),
            patch.object(
                scanner, "get_vat_company", return_value=network.outcome("not_found")
            ) as get,
        ):
            findings = scanner.check_companies(grouped, False, time.monotonic() + 10)
        self.assertEqual(get.call_count, 1)
        self.assertEqual(findings[1]["vat"]["status"], "skipped")

    def test_duplicate_jsonld_ids_not_duplicated(self):
        data = '<script type="application/ld+json">[{"vatID":"DE260543043"},{"vatID":"DE260543043"}]</script>'
        items = company.extract_german_vat_ids(BeautifulSoup(data, "html.parser"), URL)
        self.assertEqual(len(items), 1)


if __name__ == "__main__":
    unittest.main()
