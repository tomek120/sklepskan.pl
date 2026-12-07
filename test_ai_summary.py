"""Sprawdza podsumowania bez połączenia z API i bez prawdziwego klucza."""

import io
import json
import unittest
from collections import OrderedDict, deque
from unittest.mock import patch

from bs4 import BeautifulSoup

import ai_summary
import app as web
from network import outcome
from test_web import BASE, sample_report


class SummaryTests(unittest.TestCase):
    def test_api_receives_only_controlled_facts(self):
        report = sample_report()
        report["final_url"] = "https://example.com/?private=example"
        report["checks"]["tls"] = outcome("ok", message="Tekst pochodzący ze strony")
        report["pages"] = [{"status": "ok"}]
        facts, important = ai_summary.report_facts(report)
        provider_response = {
            "status": "completed",
            "output": [{
                "type": "message",
                "content": [{"type": "output_text", "text": '{"facts":["tls"]}'}],
            }],
        }
        with patch.object(ai_summary, "build_opener") as opener:
            opener.return_value.open.return_value = io.BytesIO(
                json.dumps(provider_response).encode()
            )
            result = ai_summary.select_facts(facts, important, "test-fixture", "test-model")
        request = opener.return_value.open.call_args.args[0]
        payload = json.loads(request.data)
        self.assertEqual(request.full_url, "https://api.openai.com/v1/responses")
        self.assertFalse(payload["store"])
        self.assertNotIn("example.com", payload["input"])
        self.assertNotIn("Tekst pochodzący ze strony", payload["input"])
        self.assertEqual(result, [("tls", "Skaner zweryfikował certyfikat TLS.")])

    def test_conflict_and_missing_data_stay_visible(self):
        report = sample_report()
        report["seller"] = outcome("ambiguous")
        report["checks"]["tls"] = outcome("tls_invalid")
        facts, important = ai_summary.report_facts(report)
        with patch.object(ai_summary, "request_selection", return_value=["age"]):
            selected = ai_summary.select_facts(facts, important, "test-fixture", "test-model")
        self.assertEqual([key for key, _ in selected], ["page", "tls", "seller", "age"])
        self.assertNotIn("vat", facts)

    def test_unknown_fact_is_rejected(self):
        with patch.object(ai_summary, "request_selection", return_value=["nieznany"]):
            with self.assertRaises(ai_summary.SummaryUnavailable):
                ai_summary.select_facts({"tls": "Fakt z raportu"}, [], "test-fixture", "test-model")


class SummaryWebTests(unittest.TestCase):
    def setUp(self):
        self.client = web.app.test_client()
        for name, value in (
            ("summary_key", "test-fixture"),
            ("summary_reports", OrderedDict()),
            ("summary_attempts", deque()),
        ):
            option = patch.object(web, name, value)
            option.start()
            self.addCleanup(option.stop)

    def scan(self, client):
        page = client.get("/", base_url=BASE)
        token = BeautifulSoup(page.data, "html.parser").select_one('[name="csrf-token"]')["content"]
        headers = {"X-CSRF-Token": token}
        with patch.object(web, "analyze_shop", return_value=sample_report()):
            response = client.post("/analyze", base_url=BASE, json={"address": "example.com"}, headers=headers)
        self.assertEqual(response.status_code, 200)
        prompt = BeautifulSoup(response.data, "html.parser").select_one("[data-summary-id]")
        return headers, prompt

    def summary(self, client, headers, report_id):
        return client.post("/summary", base_url=BASE, json={"report_id": report_id}, headers=headers)

    def test_disabled_feature_leaves_report_available(self):
        with patch.object(web, "summary_key", ""):
            headers, prompt = self.scan(self.client)
            self.assertIsNone(prompt)
            self.assertEqual(self.summary(self.client, headers, "x" * 32).status_code, 404)

    def test_session_csrf_and_cached_html(self):
        headers, prompt = self.scan(self.client)
        report_id = prompt["data-summary-id"]
        other_client = web.app.test_client()
        other_headers, _ = self.scan(other_client)
        self.assertEqual(self.summary(self.client, {}, report_id).status_code, 403)
        self.assertEqual(self.summary(other_client, other_headers, report_id).status_code, 404)
        with patch.object(ai_summary, "request_selection", return_value=["tls"]) as model:
            for _ in range(2):
                response = self.summary(self.client, headers, report_id)
                self.assertEqual(response.status_code, 200)
                self.assertIn('href="#report-tls"', response.get_data(as_text=True))
            model.assert_called_once()

    def test_api_failure_and_hourly_limit(self):
        headers, prompt = self.scan(self.client)
        report_id = prompt["data-summary-id"]
        with (
            patch.object(web, "SUMMARY_HOURLY_LIMIT", 1),
            patch.object(ai_summary, "request_selection", side_effect=ai_summary.SummaryUnavailable) as model,
        ):
            response = self.summary(self.client, headers, report_id)
            self.assertEqual(response.status_code, 503)
            self.assertIn("Raport pozostaje dostępny", response.json["error"])
            self.assertEqual(self.summary(self.client, headers, report_id).status_code, 429)
            model.assert_called_once()

    def test_expired_report_never_calls_model(self):
        headers, prompt = self.scan(self.client)
        report_id = prompt["data-summary-id"]
        web.summary_reports[report_id].expires = 0
        with patch.object(ai_summary, "request_selection") as model:
            self.assertEqual(self.summary(self.client, headers, report_id).status_code, 404)
            model.assert_not_called()
