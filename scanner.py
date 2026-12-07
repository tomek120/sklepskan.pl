"""Skaner: organizuje pracę network.py i company.py, ale niczego nie wyświetla."""

import hashlib
import re
import time
from urllib.parse import unquote, urljoin, urlsplit
from zoneinfo import ZoneInfoNotFoundError
from bs4 import BeautifulSoup
from network import (
    check_dns,
    check_domain_age,
    check_tls,
    fetch_resource,
    normalize_url,
    outcome,
    plain,
    registrable_domain,
    utc_now,
)
from company import (
    MAX_VAT_LOOKUPS,
    compare_name,
    extract_german_vat_ids,
    extract_nips,
    get_vat_company,
    is_valid_nip,
    polish_date,
    summarize_seller,
    structured_identifiers,
    text_blocks,
)


MAX_EXTRA_PAGES = 4
MAX_REPORT_LINKS = 100
MAX_LINK_TEXT = 240


SCAN_SECONDS = 120


LEGAL_PATTERNS = {
    "Regulamin": r"\b(?:regulamin\w*|terms|warunki[\s-]+sprzedazy)\b",
    "Polityka prywatności": r"\b(?:prywatn\w*|privacy|rodo|gdpr)\b",
    "Zwroty / odstąpienie": r"\b(?:zwrot\w*|odstapien\w*|returns|refund\w*)\b",
    "Kontakt": r"\b(?:kontakt\w*|contact|skontaktuj\w*)\b",
    "Reklamacje": r"\b(?:reklamacj\w*|rekojmi\w*|complaint\w*|warranty)\b",
    "Dostawa i płatności": r"\b(?:dostaw\w*|wysyl\w*|platnos\w*|shipping|delivery|payment)\b",
}


def page_soup(page):
    charset = page["data"].get("charset")
    try:
        return BeautifulSoup(page["data"]["body"], "html.parser", from_encoding=charset)
    except LookupError:
        return BeautifulSoup(page["data"]["body"], "html.parser")


def collect_links(soup, base_url):
    base_tag = soup.find("base", href=True)
    if base_tag:
        base_url = urljoin(base_url, base_tag["href"])
    links = {}
    for tag in soup.find_all("a", href=True):
        raw = tag["href"].strip()
        if not raw or raw.startswith("#"):
            continue
        try:
            url = normalize_url(urljoin(base_url, raw))
        except ValueError:
            continue
        text = tag.get_text(" ", strip=True)
        searchable = plain(text + " " + unquote(urlsplit(url).path))
        labels = []
        for label, pattern in LEGAL_PATTERNS.items():
            if re.search(pattern, searchable):
                labels.append(label)
        if re.search(
            r"\b(?:o[\s-]+nas|about|informacje[\s-]+o[\s-]+(?:sklepie|firmie)|informacje[\s-]+prawne|legal|impressum)\b",
            searchable,
        ):
            labels.append("O firmie")
        if labels:
            item = links.setdefault(
                url, {"url": url, "text": text[:MAX_LINK_TEXT], "labels": []}
            )
            item["labels"] = sorted(set(item["labels"] + labels))
            if len(links) >= MAX_REPORT_LINKS:
                break
    return list(links.values())


def rank_company_pages(links, base_url):
    """Kolejność pobierania i jej powód, również dla przyszłego interfejsu WWW."""
    priorities = {
        "Kontakt": 0,
        "Regulamin": 1,
        "O firmie": 2,
        "Polityka prywatności": 3,
    }
    candidates = []
    seen = {base_url}
    for link in links:
        url = link["url"]
        if url in seen or urlsplit(url).hostname != urlsplit(base_url).hostname:
            continue
        labels = []
        for label in link["labels"]:
            if label in priorities:
                labels.append(label)
        if not labels:
            continue
        label = min(labels, key=priorities.get)
        text = plain(link.get("text", "") + " " + unquote(urlsplit(url).path))
        # Ogólne FAQ i newsletter mają mniejszą wartość niż dane firmy.
        secondary = bool(re.search(r"\b(?:faq|newsletter)\b", text))
        candidates.append(
            {
                "url": url,
                "text": link.get("text", ""),
                "category": label,
                "priority": priorities[label] + (10 if secondary else 0),
                "reason": "Dopasowany link: " + label,
                "secondary": secondary,
            }
        )
        seen.add(url)
    return sorted(candidates, key=lambda item: item["priority"])


def content_fingerprint(page):
    """Identyczna odpowiedź HTML nie wymaga powtórnej analizy."""
    return hashlib.sha256(page["data"]["body"]).hexdigest()


def page_details(page):
    """Metadane do raportu; bez dużej zawartości HTML."""
    details = dict(page)
    details.pop("data", None)
    return details


def fetch_company_pages(page, soup, links, final_url, deadline, report):
    """Pobiera wybrane podstrony i zapisuje pokrycie analizy w raporcie."""
    host = urlsplit(final_url).hostname
    pages = [(page, soup)]
    seen = {final_url}
    fingerprints = {content_fingerprint(page): final_url}
    candidates = rank_company_pages(links, final_url)
    report["page_selection"] = candidates
    attempts = 0
    for candidate in candidates:
        candidate["status"] = "not_fetched"
    for candidate in candidates:
        # Duplikaty nie zajmują limitu analizy. Liczba żądań też ma limit.
        if len(pages) >= MAX_EXTRA_PAGES + 1 or attempts >= MAX_EXTRA_PAGES * 2:
            break
        sub_url = candidate["url"]
        if sub_url in seen:
            candidate["status"] = "duplicate_url"
            continue
        attempts += 1
        fetched = fetch_resource(sub_url, deadline, allowed_host=host)
        seen.add(sub_url)
        candidate["status"] = fetched["status"]
        if fetched["status"] != "ok":
            report["pages"].append(page_details(fetched))
            continue
        fingerprint = content_fingerprint(fetched)
        duplicate_of = fingerprints.get(fingerprint)
        if fetched["source"] in seen and fetched["source"] != sub_url:
            duplicate_of = fetched["source"]
        seen.add(fetched["source"])
        if duplicate_of:
            candidate["status"] = "duplicate"
            report["duplicates"].append(
                {"source": sub_url, "duplicate_of": duplicate_of}
            )
            continue
        fingerprints[fingerprint] = fetched["source"]
        pages.append((fetched, page_soup(fetched)))
    return pages


def new_report(url):
    """Zwykły słownik: może go odczytać strona, konsola i zapis JSON."""
    return {
        "schema_version": 2,
        "started_at": utc_now(),
        "input_url": url,
        "checks": {},
        "pages": [],
        "links": [],
        "page_selection": [],
        "duplicates": [],
        "scope": {"max_extra_pages": MAX_EXTRA_PAGES, "javascript": False},
        "findings": [],
        "foreign_identifiers": [],
        "extraction_warnings": [],
        "limitations": [
            "Analiza ograniczona do strony startowej i wybranych podstron; bez wykonywania JavaScript.",
            "Raport uwzględnia do 100 odnośników oraz do 100 obserwacji każdego rodzaju na stronę.",
            "Nazwy i role w HTML/JSON-LD są deklaracjami autora strony.",
            "Brak danych nie oznacza zagrożenia; poprawny TLS lub NIP nie gwarantuje uczciwości.",
            "Każdy unikalny polski NIP sprawdzamy raz; ponowne uruchomienie zużywa limit API.",
            "Wykrywanie zagranicznych VAT ID obejmuje format niemiecki DE; bez weryfikacji rejestrowej.",
        ],
    }


def technical_checks(host, domain, deadline):
    """Każda kontrola zwraca status, dane, źródło, opis i czas sprawdzenia."""
    checks = {
        "domain_age": check_domain_age(host, deadline),
        "tls": check_tls(host, deadline),
    }
    if domain:
        checks["mx"] = check_dns(domain, "MX", deadline)
        checks["spf"] = check_dns(domain, "TXT", deadline, "v=spf1")
        checks["dmarc"] = check_dns(domain, "TXT", deadline, "v=DMARC1")
    else:
        for name in ("mx", "spf", "dmarc"):
            checks[name] = outcome(
                "unknown", message="Nie ustalono domeny do analizy poczty."
            )
    return checks


def collect_company_evidence(pages, report):
    """Grupuje obserwacje według NIP-u: jeden numer może mieć wiele źródeł."""
    grouped = {}
    for page, soup in pages:
        report["pages"].append(
            {
                "source": page["source"],
                "status": "ok",
                "checked_at": page["checked_at"],
                "redirects": page["data"].get("redirects", []),
            }
        )
        # Kosztowne przygotowanie HTML wykonujemy raz dla obu formatów numerów.
        blocks = text_blocks(soup)
        identifiers = structured_identifiers(soup)
        evidence, warnings = extract_nips(soup, page["source"], blocks, identifiers)
        foreign = extract_german_vat_ids(soup, page["source"], blocks, identifiers)
        report["extraction_warnings"].extend(warnings)
        for item in foreign:
            if item not in report["foreign_identifiers"]:
                report["foreign_identifiers"].append(item)
        for item in evidence:
            nip = item.pop("nip")
            if nip not in grouped:
                grouped[nip] = []
            if item not in grouped[nip]:
                grouped[nip].append(item)
    return grouped


def seller_first(grouped):
    """Kandydaci sprzedawcy mają pierwszeństwo przy ograniczonym limicie API."""
    sellers = []
    others = []
    for nip in sorted(grouped):
        roles = []
        for evidence in grouped[nip]:
            roles.append(evidence["role"])
        if "seller_declared" in roles:
            sellers.append(nip)
        else:
            others.append(nip)
    return sellers + others


def check_companies(grouped, skip_vat, deadline):
    """Waliduje NIP-y, odpytuje wykaz VAT i porównuje nazwę ze źródłem."""
    findings = []
    lookups = 0
    rate_limited = False
    try:
        checked_date = polish_date()
    except ZoneInfoNotFoundError:
        checked_date = None

    for nip in seller_first(grouped):
        evidence = grouped[nip]
        valid = is_valid_nip(nip)
        if not valid:
            vat = outcome(
                "invalid", message="Niepoprawna suma kontrolna; nie odpytano API."
            )
        elif skip_vat:
            vat = outcome(
                "skipped", message="Sprawdzanie VAT wyłączone opcją --skip-vat."
            )
        elif checked_date is None:
            vat = outcome(
                "error", message="Brak strefy Europe/Warsaw; zainstaluj tzdata."
            )
        elif rate_limited or lookups >= MAX_VAT_LOOKUPS:
            vat = outcome(
                "skipped",
                message="Osiągnięto limit zapytań lub API ograniczyło dostęp.",
            )
        else:
            vat = get_vat_company(nip, checked_date, deadline)
            lookups += 1
            rate_limited = vat["status"] == "rate_limited"
        findings.append(
            {
                "nip": nip,
                "checksum_valid": valid,
                "evidence": evidence,
                "vat": vat,
                "name_comparison": compare_name(vat["data"].get("name"), evidence),
            }
        )
    return findings


def analyze_shop(user_input, skip_vat=False):
    """Główny przebieg: adres → sieć → HTML → firmy → raport. Bez print()."""
    url = normalize_url(user_input)
    report = new_report(url)
    # monotonic mierzy upływ czasu; zmiana zegara systemowego go nie przestawia.
    # To budżet między operacjami, a nie gwarantowane przerwanie całego zadania.
    deadline = time.monotonic() + SCAN_SECONDS
    page = fetch_resource(url, deadline)
    final_url = url
    if page["status"] == "ok":
        final_url = page["source"]
    host = urlsplit(final_url).hostname
    domain = registrable_domain(host)
    report.update(
        {
            "final_url": final_url,
            "technical_host": host,
            "registrable_domain": domain,
            "redirects": page["data"].get("redirects", []),
        }
    )
    report["checks"] = technical_checks(host, domain, deadline)

    if page["status"] != "ok":
        report["pages"].append(page_details(page))
        report["checks"]["legal_links"] = outcome(
            "unknown", source=url, message="Nie pobrano strony startowej."
        )
        report["seller"] = outcome("unknown", message="Brak HTML do analizy podmiotów.")
    else:
        soup = page_soup(page)
        links = collect_links(soup, final_url)
        report["links"] = links
        legal_links = {}
        for label in LEGAL_PATTERNS:
            legal_links[label] = []
            for link in links:
                if label in link["labels"]:
                    legal_links[label].append(link["url"])
        report["checks"]["legal_links"] = outcome(
            "ok",
            legal_links,
            final_url,
            "Dopasowano odnośniki; nie oceniono poprawności dokumentów.",
        )
        pages = fetch_company_pages(page, soup, links, final_url, deadline, report)
        grouped = collect_company_evidence(pages, report)
        report["findings"] = check_companies(grouped, skip_vat, deadline)
        report["seller"] = summarize_seller(report["findings"])
    report["finished_at"] = utc_now()
    return report
