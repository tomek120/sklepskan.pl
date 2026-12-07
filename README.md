# SklepSkan — sklepskan.pl

Lokalna aplikacja OSINT zbierająca publiczne informacje o sklepach internetowych. Raport pokazuje wyniki, źródła i ograniczenia analizy. Projekt portfolio w Pythonie; publiczne wdrożenie jest kolejnym etapem.

## Funkcje

- Wiek domeny z RDAP, weryfikacja TLS oraz obecność MX, SPF i DMARC.
- Wyszukiwanie odnośników do informacji o sklepie i analiza wybranych podstron.
- Wiele polskich NIP-ów, suma kontrolna, dane firm z wykazu VAT Ministerstwa Finansów.
- Rozpoznawanie deklarowanej roli sprzedawcy i operatora płatności na podstawie kontekstu.
- Wykrywanie niemieckich VAT ID bez weryfikacji rejestrowej.
- Strona we Flask, interfejs konsolowy i pobieranie raportu JSON.

## Uruchomienie w Windows / PowerShell

Wymagany Python 3.10+; wersję sprawdzono na Pythonie 3.12. Internet jest potrzebny do skanowania. W folderze projektu:

```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements-web.txt
.\venv\Scripts\python.exe app.py
```

Otwórz http://127.0.0.1:5000. Terminal pozostaje otwarty; zatrzymanie: Ctrl+C. Po restarcie odśwież formularz.

W Linux/macOS utwórz środowisko przez `python3 -m venv venv`, a zamiast `.\venv\Scripts\python.exe` używaj `./venv/bin/python`.

## Konsola i testy

```powershell
.\venv\Scripts\python.exe main.py mtuning.pl
.\venv\Scripts\python.exe main.py mtuning.pl --verbose
.\venv\Scripts\python.exe main.py mtuning.pl --skip-vat --json raport.json
.\venv\Scripts\python.exe -m unittest discover -s . -p "test_*.py" -v
```

Program nie nadpisuje istniejącego pliku JSON. Testy korzystają z kontrolowanych danych i nie odpytują publicznych API.

## Struktura

| Plik | Odpowiedzialność |
| --- | --- |
| `app.py` | Formularz, sesja, walidacja żądania i odpowiedź HTTP |
| `scanner.py` | Kolejne etapy analizy oraz jeden wspólny raport |
| `network.py` | HTTP, DNS, TLS, RDAP i kontrola adresów IP |
| `company.py` | HTML/JSON-LD, NIP, wykaz VAT i wskazówki roli firm |
| `main.py` | Wyświetlanie tego samego raportu w terminalu |
| `templates/`, `static/` | HTML, CSS i JavaScript strony |
| `test_*.py`, `tests/fixtures/` | Testy i przykładowe dane |

Przebieg działania wyjaśnia [JAK_DZIALA.md](JAK_DZIALA.md). Zakres sprawdzenia kodu i pozostałe ograniczenia opisuje [WERYFIKACJA.md](WERYFIKACJA.md).

## Ograniczenia

Raport nie potwierdza uczciwości sklepu ani związku firmy z domeną. Nie wykonuje JavaScript i analizuje najwyżej cztery dodatkowe unikalne strony. Dopasowania tekstowe mogą pomijać lub błędnie interpretować informacje. Błąd źródła nie oznacza braku danych, a obecność linku nie potwierdza poprawności dokumentu.

Aplikacja jest przeznaczona do lokalnej pracy. Przed publicznym wdrożeniem potrzebuje izolacji sieciowej, limitów użytkowników, twardego limitu czasu zadań i produkcyjnego serwera. Obecna blokada analiz działa tylko w jednym procesie.
