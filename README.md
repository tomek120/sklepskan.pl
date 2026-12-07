# SklepSkan — sklepskan.pl

Aplikacja OSINT zbierająca publiczne informacje o sklepach internetowych. Raport pokazuje wyniki, źródła i ograniczenia analizy. Projekt działa lokalnie i ma konfigurację wdrożenia na Azure App Service.

## Funkcje

- Wiek domeny z RDAP, weryfikacja TLS oraz obecność MX, SPF i DMARC.
- Wyszukiwanie odnośników do informacji o sklepie i analiza wybranych podstron.
- Wiele polskich NIP-ów, suma kontrolna, dane firm z wykazu VAT Ministerstwa Finansów.
- Rozpoznawanie deklarowanej roli sprzedawcy i operatora płatności na podstawie kontekstu.
- Wykrywanie niemieckich VAT ID bez weryfikacji rejestrowej.
- Strona we Flask i interfejs konsolowy z opcjonalnym zapisem raportu JSON.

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

## Azure App Service i domena

1. Utwórz **Web App** w subskrypcji Azure for Students. Wybierz publikowanie kodu, Linux i Python 3.12. Sprawdź w portalu cenę planu z obsługą własnej domeny i certyfikatu TLS, zanim utworzysz zasoby. Do pierwszego wdrożenia wybierz jedną instancję.
2. W ustawieniach aplikacji dodaj zmienne środowiskowe. W konfiguracji ogólnej ustaw **Startup Command** na `sh azure-start.sh` oraz włącz **HTTPS Only**.

   | Zmienna | Wartość |
   | --- | --- |
   | `SCM_DO_BUILD_DURING_DEPLOYMENT` | `true` |
   | `ENABLE_ORYX_BUILD` | `true` |
   | `SKLEPSKAN_ALLOWED_HOSTS` | Domyślna nazwa hosta skopiowana z portalu Azure, bez `https://` |
   | `SKLEPSKAN_SECRET_KEY` | Klucz wygenerowany lokalnie poleceniem `python -c "import secrets; print(secrets.token_hex(32))"`. Zapisz go w ustawieniach aplikacji Azure. |
   | `SKLEPSKAN_ACCESS_PASSWORD` | Wygeneruj drugim wywołaniem tego samego polecenia i zapisz tylko w Azure. Przeglądarka zapyta o użytkownika `sklepskan` i to hasło. |

3. Skonfiguruj logowanie GitHub Actions do Azure przez **OpenID Connect**. Utwórz poświadczenie federacyjne dla repozytorium `tomek120/sklepskan.pl` i gałęzi `main`. Tożsamości wdrożeniowej nadaj rolę **Website Contributor** w zakresie tej aplikacji. W GitHub przejdź do **Settings → Secrets and variables → Actions → Variables** i wpisz identyfikatory jako `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` oraz nazwę aplikacji jako `AZURE_WEBAPP_NAME`. Po zapisaniu kodu na `main` uruchom ręcznie workflow **Wdrożenie na Azure**. [Instrukcja OIDC w Microsoft Learn](https://learn.microsoft.com/azure/app-service/deploy-github-actions)
4. Otwórz domyślny adres HTTPS aplikacji. Sprawdź formularz i wykonaj analizę publicznej domeny. Sprawdź w raporcie, czy skaner pobrał HTML i dane DNS oraz RDAP. Jeśli Azure nie uruchomi aplikacji, zajrzyj do logów kompilacji i **Log stream** w portalu.
5. W aplikacji Azure otwórz **Custom domains** i dodaj `sklepskan.pl`. W strefie DNS cyber_Folks wpisz rekord `A` dla domeny głównej i rekord `TXT` dla `asuid` z wartościami podanymi przez Azure. Dla opcjonalnego `www.sklepskan.pl` dodaj też domenę w Azure, rekord `CNAME` dla `www` i rekord `TXT` dla `asuid.www`. Po weryfikacji powiąż certyfikat w Azure i dopisz potwierdzone hosty do `SKLEPSKAN_ALLOWED_HOSTS`, oddzielając je przecinkami. [Instrukcja domen i certyfikatów w Microsoft Learn](https://learn.microsoft.com/azure/app-service/app-service-web-tutorial-custom-domain)

Gunicorn dopuszcza jedną analizę naraz. Kolejna może ruszyć najwcześniej po 10 sekundach, a dla tego samego adresu klienta po 60 sekundach. Proces analizy ma do 135 sekund i w Linuksie do 256 MiB przestrzeni adresowej. Wewnętrzny raport ma limit 512 KiB. Te limity obowiązują w obrębie jednej instancji, dlatego przy skalowaniu potrzebny będzie współdzielony limit.

Przy pierwszym wdrożeniu zostaw logowanie z hasłem oraz **HTTPS Only**. W standardowym App Service możesz włączyć `SKLEPSKAN_TRUST_AZURE_PROXY=1` po sprawdzeniu, że cały ruch wchodzi przez frontend Azure i ostatni wpis w `X-Forwarded-For` pochodzi z tego frontendu. Bez tej opcji limit bierze adres bezpośredniego połączenia, więc użytkownicy wspólnego proxy mogą dzielić limit. Jeśli po weryfikacji chcesz udostępnić aplikację bez hasła, ustaw `SKLEPSKAN_OPEN_ACCESS=1` i usuń `SKLEPSKAN_ACCESS_PASSWORD`.

Skaner wymaga publicznego DNS oraz połączeń HTTP(S) do badanych domen i źródeł RDAP oraz VAT. Na pierwsze wdrożenie użyj App Service bez integracji z prywatną siecią i bez przypisanej tożsamości zarządzanej. Tożsamość GitHub Actions służy wyłącznie do wdrożenia. Jeśli dodasz integrację z siecią wirtualną, ogranicz ruch wychodzący regułami sieciowymi Azure. Dodatkowe zakresy IPv4 lub IPv6 możesz zablokować w aplikacji przez `SKLEPSKAN_BLOCKED_NETWORKS` jako listę CIDR oddzieloną przecinkami.

## Struktura

| Plik | Odpowiedzialność |
| --- | --- |
| `app.py` | Formularz, sesja, walidacja żądania i odpowiedź HTTP |
| `scan_worker.py` | Osobny proces analizy w trybie publicznym |
| `azure-start.sh` | Uruchomienie Gunicorna w Azure App Service |
| `scanner.py` | Kolejne etapy analizy oraz jeden wspólny raport |
| `network.py` | HTTP, DNS, TLS, RDAP i kontrola adresów IP |
| `company.py` | HTML/JSON-LD, NIP, wykaz VAT i wskazówki roli firm |
| `main.py` | Wyświetlanie tego samego raportu w terminalu |
| `templates/`, `static/` | HTML, CSS i JavaScript strony |
| `test_*.py`, `tests/fixtures/` | Testy i przykładowe dane |


## Ograniczenia

Raport nie potwierdza uczciwości sklepu ani związku firmy z domeną. Nie wykonuje JavaScript i analizuje najwyżej cztery dodatkowe unikalne strony. Dopasowania tekstowe mogą pomijać lub błędnie interpretować informacje. Błąd źródła nie oznacza braku danych, a obecność linku nie potwierdza poprawności dokumentu.

## Podsumowanie AI

Aby włączyć prototyp, ustaw `SKLEPSKAN_OPENAI_API_KEY` w środowisku aplikacji i uruchom ją ponownie. W Azure dodaj klucz w **Settings → Environment variables**. Opcjonalne `SKLEPSKAN_OPENAI_MODEL` wybiera model obsługujący ustrukturyzowane odpowiedzi. Domyślny model to `gpt-4.1-mini`.

Po skanie kliknij **Podsumuj z AI**. Do OpenAI trafiają wyłącznie krótkie fakty przygotowane z wyników skanera. Model wybiera fakty, a aplikacja pokazuje ich zweryfikowane identyfikatory jako odnośniki do sekcji raportu. Raport działa także bez klucza lub przy awarii usługi AI.

Podsumowanie można wygenerować w ciągu 5 minut od skanu w tej samej sesji. Na jednej instancji aplikacja wykonuje do 30 prób na godzinę i przechowuje do 32 zestawów faktów w pamięci. Ponowne odczytanie gotowego podsumowania nie wywołuje modelu. Żądania do API mogą naliczać koszty na koncie OpenAI.
