"""Lokalny serwer WWW. Uruchom: python app.py, otwórz http://127.0.0.1:5000."""

import secrets
import threading

from flask import Flask, jsonify, render_template, request, session

from company import ROLE_LABELS
from scanner import analyze_shop

# Flask odbiera żądania przeglądarki. Skaner nie zależy od Flask.
app = Flask(__name__)
# Losowy klucz podpisuje ciasteczko sesji; po restarcie odśwież stronę.
app.secret_key = secrets.token_hex(32)
app.config.update(
    MAX_CONTENT_LENGTH=4096,  # Formularz ma najwyżej 4 KB.
    SESSION_COOKIE_HTTPONLY=True,  # JavaScript nie czyta ciasteczka sesji.
    SESSION_COOKIE_SAMESITE="Strict",
)
# Lock pozwala wykonać jedną analizę naraz w tym procesie serwera.
scan_lock = threading.Lock()


@app.before_request
def local_requests_only():
    """Przed każdym żądaniem sprawdzamy, pod jakim adresem wywołano serwer."""
    if request.host not in ("127.0.0.1:5000", "localhost:5000"):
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


@app.post("/analyze")
def analyze():
    """POST /analyze: odbieramy JSON, uruchamiamy skaner i zwracamy raport."""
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
