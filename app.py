"""Serwer WWW SklepSkan. Lokalnie uruchom go poleceniem python app.py."""

import json
import os
import secrets
import subprocess
import sys
import threading
import time
from math import ceil
from pathlib import Path

from flask import Flask, jsonify, render_template, request, session

from company import ROLE_LABELS
from scanner import analyze_shop

# Flask odbiera żądania przeglądarki. Skaner nie zależy od Flask.
app = Flask(__name__)
public_mode = os.environ.get("SKLEPSKAN_PUBLIC") == "1"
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
PUBLIC_SCAN_TIMEOUT = 135
next_scan_at = 0.0


@app.before_request
def check_host():
    """Przyjmujemy żądania tylko pod adresami skonfigurowanymi dla serwera."""
    if request.host.lower() not in allowed_hosts:
        return "Niedozwolony adres serwera.", 400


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


def run_public_scan(address):
    """Uruchamia skaner w osobnym procesie, który kończymy po upływie limitu."""
    result = subprocess.run(
        [sys.executable, str(Path(__file__).with_name("scan_worker.py"))],
        input=address,
        stdout=subprocess.PIPE,
        encoding="utf-8",
        timeout=PUBLIC_SCAN_TIMEOUT,
    )
    if result.returncode == 2:
        raise ValueError("Niepoprawny adres sklepu.")
    result.check_returncode()
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("Proces skanera zwrócił niepoprawny raport.") from error


@app.post("/analyze")
def analyze():
    """POST /analyze: odbieramy JSON, uruchamiamy skaner i zwracamy raport."""
    global next_scan_at

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Niepoprawne dane formularza."), 400

    token = request.headers.get("X-CSRF-Token", "")
    expected_token = session.get("token", "")
    # compare_digest dla str przyjmuje ASCII. Inny zapis odrzucamy przed porównaniem.
    if (
        not expected_token
        or not token.isascii()
        or not secrets.compare_digest(token, expected_token)
    ):
        return jsonify(error="Odśwież stronę i spróbuj ponownie."), 403

    address = data.get("address")
    if not isinstance(address, str) or not address.strip() or len(address) > 2048:
        return jsonify(
            error="Podaj domenę lub adres sklepu (maksymalnie 2048 znaków)."
        ), 400
    if not scan_lock.acquire(blocking=False):
        return jsonify(error="Trwa już analiza. Poczekaj na jej zakończenie."), 429

    try:
        if public_mode:
            # Wspólny limit chroni skaner także wtedy, gdy klient zmienia sesję.
            now = time.monotonic()
            if now < next_scan_at:
                retry_after = ceil(next_scan_at - now)
                return (
                    jsonify(error=f"Spróbuj ponownie za {retry_after} s."),
                    429,
                    {"Retry-After": str(retry_after)},
                )
            next_scan_at = now + SCAN_INTERVAL_SECONDS
            report = run_public_scan(address.strip())
        else:
            report = analyze_shop(address.strip())
        # Jinja zamienia znaki HTML z obcych źródeł na bezpieczny tekst (escaping).
        has_html = any(page["status"] == "ok" for page in report["pages"])
        html = render_template(
            "report.html", report=report, roles=ROLE_LABELS, has_html=has_html
        )
        return jsonify(html=html, report=report)
    except ValueError:
        return jsonify(
            error="Niepoprawny adres. Podaj np. sklep.pl lub https://sklep.pl."
        ), 400
    except subprocess.TimeoutExpired:
        return jsonify(error="Przekroczono limit czasu analizy."), 504
    except Exception:
        # Szczegóły zostają w terminalu, nie ujawniamy ich w przeglądarce.
        app.logger.exception("Nie udało się wykonać analizy")
        return jsonify(
            error="Analiza nie powiodła się. Szczegóły błędu zapisano w terminalu."
        ), 500
    finally:
        # Blokadę trzeba zwolnić również po błędzie, inaczej kolejny skan nie ruszy.
        scan_lock.release()


if __name__ == "__main__":
    # Nasłuch tylko na tym komputerze. To nie jest konfiguracja publicznego serwera.
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
