"""Serwer WWW SklepSkan. Lokalnie uruchom go poleceniem python app.py."""

import json
import os
import secrets
import subprocess
import sys
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from ipaddress import ip_address
from math import ceil
from pathlib import Path

from flask import Flask, jsonify, render_template, request, session

import ai_summary
from company import ROLE_LABELS
from network import MAX_URL_LENGTH
from scanner import analyze_shop
from scan_worker import RESOURCE_LIMIT

# Flask odbiera żądania przeglądarki. Skaner nie zależy od Flask.
app = Flask(__name__)
public_mode = os.environ.get("SKLEPSKAN_PUBLIC") == "1"
access_password = None
trust_azure_proxy = False
if public_mode:
    allowed_hosts = {
        host.strip().lower()
        for host in os.environ.get("SKLEPSKAN_ALLOWED_HOSTS", "").split(",")
        if host.strip()
    }
    app.secret_key = os.environ.get("SKLEPSKAN_SECRET_KEY", "").strip()
    if not allowed_hosts or len(app.secret_key) < 32:
        raise RuntimeError(
            "Ustaw SKLEPSKAN_ALLOWED_HOSTS i SKLEPSKAN_SECRET_KEY (co najmniej 32 znaki)."
        )
    access_password = os.environ.get("SKLEPSKAN_ACCESS_PASSWORD", "")
    if not access_password and os.environ.get("SKLEPSKAN_OPEN_ACCESS") != "1":
        raise RuntimeError("Ustaw SKLEPSKAN_ACCESS_PASSWORD przed udostępnieniem aplikacji.")
    if access_password and (len(access_password) < 32 or access_password == app.secret_key):
        raise RuntimeError(
            "Hasło dostępu musi mieć co najmniej 32 znaki i różnić się od klucza sesji."
        )
    trust_azure_proxy = os.environ.get("SKLEPSKAN_TRUST_AZURE_PROXY") == "1"
else:
    allowed_hosts = {"127.0.0.1:5000", "localhost:5000"}
    # Lokalnie każdorazowe uruchomienie tworzy nowy klucz sesji.
    app.secret_key = secrets.token_hex(32)

app.config.update(
    MAX_CONTENT_LENGTH=4096,  # Formularz ma najwyżej 4 KB.
    SESSION_COOKIE_HTTPONLY=True,  # JavaScript nie czyta ciasteczka sesji.
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=public_mode,
)
# Lock pozwala wykonać jedną analizę naraz w tym procesie serwera.
scan_lock = threading.Lock()
SCAN_INTERVAL_SECONDS = 10
CLIENT_INTERVAL_SECONDS = 60
PUBLIC_SCAN_TIMEOUT = 135
next_scan_at = 0.0
client_next_scan_at = {}
summary_key = os.environ.get("SKLEPSKAN_OPENAI_API_KEY", "").strip()
summary_model = os.environ.get("SKLEPSKAN_OPENAI_MODEL", "").strip() or ai_summary.DEFAULT_MODEL
summary_reports = OrderedDict()
summary_reports_lock = threading.Lock()
summary_lock = threading.Lock()
summary_attempts = deque()
SUMMARY_TTL = 300
SUMMARY_REPORT_LIMIT = 32
SUMMARY_HOURLY_LIMIT = 30


@dataclass
class SummaryReport:
    """Krótko przechowuje wybrane fakty i wynik dla jednej sesji."""

    owner: str
    expires: float
    facts: dict
    important: list
    selected: list | None = None


@app.before_request
def check_host():
    """Przyjmujemy żądania tylko pod adresami skonfigurowanymi dla serwera."""
    if request.host.lower() not in allowed_hosts:
        return "Niedozwolony adres serwera.", 400


@app.before_request
def check_access():
    """W trybie chronionym przeglądarka prosi o wspólne hasło dostępu."""
    if not access_password:
        return
    credentials = request.authorization
    if (
        credentials
        and credentials.type == "basic"
        and credentials.username == "sklepskan"
        and secrets.compare_digest(
            (credentials.password or "").encode("utf-8"), access_password.encode("utf-8")
        )
    ):
        return
    return (
        "Zaloguj się, aby użyć SklepSkan.",
        401,
        {"WWW-Authenticate": 'Basic realm="SklepSkan", charset="UTF-8"'},
    )


@app.after_request
def response_headers(response):
    """Nagłówki ograniczają przechowywanie raportów i ładowanie obcego kodu."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    return response


@app.errorhandler(413)
def form_too_large(error):
    """Ten sam czytelny format błędu także dla zbyt dużego żądania."""
    return jsonify(error="Formularz przekracza dozwolony rozmiar."), 413


@app.get("/")
def index():
    """GET /: przeglądarka prosi o formularz."""
    if "token" not in session:
        session["token"] = secrets.token_urlsafe(32)
    # Token CSRF wiąże wysłanie formularza z sesją, która pobrała stronę.
    return render_template("index.html", token=session["token"])


def valid_csrf():
    """Sprawdza, czy żądanie pochodzi z sesji, która pobrała formularz."""
    token = request.headers.get("X-CSRF-Token", "")
    expected = session.get("token", "")
    return bool(expected and token.isascii() and secrets.compare_digest(token, expected))


def remember_summary_report(report):
    """Przechowuje ograniczoną liczbę zestawów faktów pod losowymi identyfikatorami."""
    report_id = secrets.token_urlsafe(24)
    facts, important = ai_summary.report_facts(report)
    with summary_reports_lock:
        now = time.monotonic()
        while summary_reports and next(iter(summary_reports.values())).expires <= now:
            summary_reports.popitem(last=False)
        if len(summary_reports) >= SUMMARY_REPORT_LIMIT:
            summary_reports.popitem(last=False)
        summary_reports[report_id] = SummaryReport(
            session["token"], now + SUMMARY_TTL, facts, important
        )
    return report_id


def client_address():
    """Odczytuje adres klienta bez przyjmowania wpisów sprzed zaufanego proxy."""
    address = request.remote_addr
    if trust_azure_proxy and request.access_route:
        # Frontend Azure może dopisać port do ostatniego adresu IP w nagłówku.
        forwarded = request.access_route[-1]
        if forwarded.startswith("["):
            forwarded = forwarded[1:].partition("]")[0]
        elif forwarded.count(":") == 1:
            forwarded = forwarded.partition(":")[0]
        try:
            address = str(ip_address(forwarded))
        except ValueError:
            pass
    return address


def scan_delay():
    """Rezerwuje czas skanowania albo zwraca liczbę sekund do kolejnej próby."""
    global next_scan_at

    now = time.monotonic()
    client = client_address()
    available_at = max(next_scan_at, client_next_scan_at.get(client, 0.0))
    if now < available_at:
        return ceil(available_at - now)
    # Wygaszamy stare wpisy przy przyjęciu skanu. Globalny limit ogranicza ich liczbę.
    for key, expires in list(client_next_scan_at.items()):
        if expires <= now:
            del client_next_scan_at[key]
    client_next_scan_at[client] = now + CLIENT_INTERVAL_SECONDS
    next_scan_at = now + SCAN_INTERVAL_SECONDS
    return 0


class ScanResourceLimit(Exception):
    """Proces analizy przekroczył budżet pamięci lub rozmiar raportu."""


def run_public_scan(address):
    """Uruchamia skaner w osobnym procesie, który kończymy po upływie limitu."""
    result = subprocess.run(
        [sys.executable, str(Path(__file__).with_name("scan_worker.py"))],
        input=address,
        stdout=subprocess.PIPE,
        encoding="utf-8",
        timeout=PUBLIC_SCAN_TIMEOUT,
        # Proces potrzebuje ustawień sieci i TLS, bez klucza sesji i hasła.
        env={
            name: os.environ[name]
            for name in (
                "LD_LIBRARY_PATH",
                "SSL_CERT_FILE",
                "SSL_CERT_DIR",
                "SKLEPSKAN_BLOCKED_NETWORKS",
            )
            if name in os.environ
        },
    )
    if result.returncode == 2:
        raise ValueError("Niepoprawny adres sklepu.")
    if result.returncode == RESOURCE_LIMIT:
        raise ScanResourceLimit
    result.check_returncode()
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Proces skanera zwrócił niepoprawny raport.") from error


@app.post("/analyze")
def analyze():
    """Odbiera adres sklepu i zwraca gotowy fragment HTML raportu."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Niepoprawne dane formularza."), 400

    if not valid_csrf():
        return jsonify(error="Odśwież stronę i spróbuj ponownie."), 403

    address = data.get("address")
    if not isinstance(address, str) or not address.strip() or len(address) > MAX_URL_LENGTH:
        return jsonify(
            error="Podaj domenę lub adres sklepu (maksymalnie 2048 znaków)."
        ), 400
    if not scan_lock.acquire(blocking=False):
        return jsonify(error="Trwa już analiza. Poczekaj na jej zakończenie."), 429

    try:
        if public_mode:
            retry_after = scan_delay()
            if retry_after:
                return (
                    jsonify(error=f"Spróbuj ponownie za {retry_after} s."),
                    429,
                    {"Retry-After": str(retry_after)},
                )
            report = run_public_scan(address.strip())
        else:
            report = analyze_shop(address.strip())
        # Jinja zamienia znaki HTML z obcych źródeł na bezpieczny tekst (escaping).
        has_html = any(page["status"] == "ok" for page in report["pages"])
        summary_id = remember_summary_report(report) if summary_key else None
        return render_template(
            "report.html", report=report, roles=ROLE_LABELS, has_html=has_html,
            summary_id=summary_id,
        )
    except ValueError:
        return jsonify(
            error="Niepoprawny adres. Podaj np. sklep.pl lub https://sklep.pl."
        ), 400
    except subprocess.TimeoutExpired:
        return jsonify(error="Przekroczono limit czasu analizy."), 504
    except ScanResourceLimit:
        return jsonify(error="Raport przekracza limit rozmiaru lub pamięci analizy."), 422
    except Exception:
        # Szczegóły zostają w terminalu, nie ujawniamy ich w przeglądarce.
        app.logger.exception("Nie udało się wykonać analizy")
        return jsonify(
            error="Analiza nie powiodła się. Szczegóły błędu zapisano w terminalu."
        ), 500
    finally:
        # Blokadę trzeba zwolnić również po błędzie, inaczej kolejny skan nie ruszy.
        scan_lock.release()


@app.post("/summary")
def summarize():
    """Podsumowuje raport bieżącej sesji z limitem wywołań modelu."""
    if not summary_key:
        return jsonify(error="Podsumowanie AI jest wyłączone."), 404
    if not valid_csrf():
        return jsonify(error="Odśwież stronę i spróbuj ponownie."), 403
    data = request.get_json(silent=True)
    report_id = data.get("report_id") if isinstance(data, dict) else None
    if not isinstance(report_id, str) or len(report_id) != 32:
        return jsonify(error="Niepoprawny identyfikator raportu."), 400
    with summary_reports_lock:
        report = summary_reports.get(report_id)
        if not report or report.owner != session["token"] or report.expires <= time.monotonic():
            return jsonify(error="Raport wygasł lub jest niedostępny. Uruchom nowy skan."), 404
    if report.selected is not None:
        return render_template("summary.html", facts=report.selected)
    if not summary_lock.acquire(blocking=False):
        return jsonify(error="Trwa generowanie podsumowania. Spróbuj ponownie za chwilę."), 429
    try:
        if report.selected is None:
            now = time.monotonic()
            while summary_attempts and summary_attempts[0] <= now - 3600:
                summary_attempts.popleft()
            if len(summary_attempts) >= SUMMARY_HOURLY_LIMIT:
                return jsonify(error="Osiągnięto godzinowy limit podsumowań."), 429
            summary_attempts.append(now)
            report.selected = ai_summary.select_facts(
                report.facts, report.important, summary_key, summary_model
            )
        return render_template("summary.html", facts=report.selected)
    except ai_summary.SummaryUnavailable:
        return jsonify(error="Podsumowanie AI jest niedostępne. Raport pozostaje dostępny."), 503
    finally:
        summary_lock.release()


if __name__ == "__main__":
    # Nasłuch tylko na tym komputerze. To nie jest konfiguracja publicznego serwera.
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
