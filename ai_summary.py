"""Wybór najważniejszych faktów z raportu przez model AI."""

import json
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

API_URL = "https://api.openai.com/v1/responses"
DEFAULT_MODEL = "gpt-4.1-mini"
MAX_SELECTED_FACTS = 3


class SummaryUnavailable(Exception):
    """Usługa nie zwróciła poprawnego wyboru faktów."""


class NoRedirect(HTTPRedirectHandler):
    """Zatrzymuje przekierowania, aby klucz API trafiał tylko do OpenAI."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def report_facts(report):
    """Zamienia statusy raportu na zdania bez cytatów, adresów i danych firm."""
    checks = report["checks"]
    facts = {}
    important = []
    if not any(page["status"] == "ok" for page in report["pages"]):
        facts["page"] = "Nie udało się pobrać treści strony do analizy."
        important.append("page")

    age = checks["domain_age"]
    days = age["data"].get("age_days")
    facts["age"] = "Nie ustalono wieku domeny."
    if age["status"] == "ok" and type(days) is int and days >= 0:
        facts["age"] = f"Wiek domeny według rejestru wynosi {days} dni."

    tls = checks["tls"]["status"]
    facts["tls"] = {
        "ok": "Skaner zweryfikował certyfikat TLS.",
        "tls_invalid": "Weryfikacja certyfikatu TLS nie powiodła się.",
    }.get(tls, "Nie udało się potwierdzić poprawności certyfikatu TLS.")
    if tls == "tls_invalid":
        important.append("tls")

    seller = report["seller"]
    facts["seller"] = {
        "declared": "Treść strony wskazuje kandydata na sprzedawcę.",
        "ambiguous": "Źródła wskazują różnych sprzedawców lub zawierają sprzeczne informacje o ich roli.",
    }.get(seller["status"], "Nie ustalono jednoznacznie, kto jest sprzedawcą.")
    if seller["status"] == "ambiguous":
        important.append("seller")
    if seller["status"] == "declared":
        candidate = seller["data"].get("candidate")
        vat = next(
            (item["vat"] for item in report["findings"] if item["nip"] == candidate),
            None,
        )
        facts["vat"] = "Nie potwierdzono statusu VAT deklarowanego sprzedawcy."
        if vat and vat["status"] == "found":
            facts["vat"] = {
                "Czynny": "NIP przypisany na stronie sprzedawcy ma w wykazie VAT status czynny.",
                "Zwolniony": "NIP przypisany na stronie sprzedawcy ma w wykazie VAT status zwolniony.",
                "Niezarejestrowany": "NIP przypisany na stronie sprzedawcy ma w wykazie VAT status niezarejestrowany.",
            }.get(vat["data"].get("vat_status"), facts["vat"])

    legal = checks["legal_links"]
    if legal["status"] == "ok":
        facts["legal"] = "W pobranych danych nie wykryto odnośnika do regulaminu."
        if legal["data"].get("Regulamin"):
            facts["legal"] = "Wykryto odnośnik do regulaminu. Jego treść wymaga osobnego sprawdzenia."
    return facts, important


def request_selection(facts, api_key, model):
    """Wysyła tylko gotowe fakty i odbiera listę ich identyfikatorów."""
    payload = {
        "model": model,
        "store": False,
        "max_output_tokens": 256,
        "instructions": (
            "Wybierz od jednego do trzech identyfikatorów faktów najbardziej "
            "przydatnych kupującemu. Najpierw uwzględnij sprzeczności i braki danych. "
            "Uporządkuj fakty według znaczenia. Zwróć wyłącznie ich identyfikatory."
        ),
        "input": json.dumps(facts, ensure_ascii=False),
        "text": {
            "format": {
                "type": "json_schema",
                "name": "selection",
                "strict": True,
                "schema": {
                    "type": "object",
                    "properties": {
                        "facts": {"type": "array", "items": {"type": "string", "enum": list(facts)}},
                    },
                    "required": ["facts"],
                    "additionalProperties": False,
                },
            },
        },
    }
    request = Request(
        API_URL, data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
    )
    try:
        with build_opener(NoRedirect()).open(request, timeout=8) as response:
            data = response.read(32_769)
        if len(data) > 32_768:
            raise SummaryUnavailable
        result = json.loads(data)
        if result["status"] != "completed":
            raise SummaryUnavailable
        text = next(
            part["text"]
            for item in result["output"] if item["type"] == "message"
            for part in item["content"] if part["type"] == "output_text"
        )
        return json.loads(text)["facts"]
    except HTTPError as error:
        error.close()
        raise SummaryUnavailable from None
    except (HTTPException, OSError, ValueError, TypeError, KeyError, StopIteration):
        raise SummaryUnavailable from None


def select_facts(facts, important, api_key, model):
    """Sprawdza wybór AI i dopisuje istotne braki lub sprzeczności."""
    selected = request_selection(facts, api_key, model)
    if (
        not isinstance(selected, list)
        or not 1 <= len(selected) <= MAX_SELECTED_FACTS
        or any(not isinstance(key, str) or key not in facts for key in selected)
        or len(set(selected)) != len(selected)
    ):
        raise SummaryUnavailable
    keys = list(dict.fromkeys([*important, *selected]))[:4]
    return [(key, facts[key]) for key in keys]
