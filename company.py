"""Odczytywanie identyfikatorów firm i sprawdzanie polskiego wykazu VAT."""

import copy
import json
import re
from datetime import datetime
from itertools import islice
from urllib.parse import urlencode, urlsplit
from zoneinfo import ZoneInfo
from bs4 import Comment, NavigableString
from network import (
    fetch_json,
    outcome,
    plain,
)


MAX_VAT_LOOKUPS = 10
MAX_OBSERVATIONS = 100
MAX_CONTEXT = 600


VAT_BASE = "https://wykazpodatnikowvat.mf.gov.pl/api"


# Te same opisy roli są używane w konsoli i na stronie.
ROLE_LABELS = {
    "seller_declared": "tekst sugeruje sprzedawcę (deklaracja)",
    "payment_declared": "tekst sugeruje operatora płatności (deklaracja)",
    "ambiguous": "niejednoznaczny kontekst",
    "unknown": "rola nieustalona",
}


def normalize_nip(value):
    """Usuwa odstępy, myślniki i opcjonalny prefiks PL."""
    text = str(value).upper()
    text = re.sub(r"[\s\-\u2010-\u2015]", "", text)
    return text.removeprefix("PL")


def is_valid_nip(value):
    """Sprawdza zapis i sumę kontrolną. Nie sprawdza istnienia firmy."""
    nip = normalize_nip(value)
    if not re.fullmatch(r"[0-9]{10}", nip) or len(set(nip)) == 1:
        return False

    # Pierwsze 9 cyfr mnożymy przez ustalone wagi.
    weights = [6, 5, 7, 2, 3, 4, 5, 6, 7]
    total = 0
    for index in range(9):
        total += int(nip[index]) * weights[index]

    # Ostatnia cyfra jest cyfrą kontrolną. Reszta 10 nigdy do niej nie pasuje.
    return total % 11 == int(nip[9])


# Szukamy etykiety NIP/VAT ID i całego ciągu cyfr po niej.
# Grupa number przechowuje znaleziony numer; [0-9] dopuszcza tylko cyfry ASCII.
# Nie ucinamy 11-cyfrowego ciągu do 10 cyfr, bo mógłby udawać poprawny NIP.
NIP_PATTERN = re.compile(
    r"\b(?:NIP(?:[\s-]*UE)?(?:\s*/\s*VAT\s*ID)?|VAT\s*ID)\b"
    r"\s*[:=]?\s*(?:PL\s*:?\s*)?"
    r"(?P<number>[0-9](?:[ \t\u00a0\-\u2010-\u2015]*[0-9])*)"
    r"(?![\w]|[ \t\u00a0\-\u2010-\u2015]*[0-9])",
    re.IGNORECASE,
)


BLOCK_TAGS = {
    "p",
    "div",
    "section",
    "article",
    "footer",
    "header",
    "li",
    "tr",
    "dt",
    "dd",
    "address",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "blockquote",
}


# Etykiety spotykane w listach HTML typu <dt>NIP</dt><dd>numer</dd>.
DEFINITION_LABEL = (
    r"(?:NIP(?:\s*/\s*VAT\s*ID)?|VAT(?:\s*ID)?|Numer VAT|USt[.-]?\s*IdNr[.]?"
    r"|Sprzedawca|Właściciel sklepu|Operator(?: płatności)?)\s*:?"
)


def text_blocks(soup):
    """Zwraca osobne akapity. Nie skleja cyfr z odległych części strony."""
    # Kopia pozwala usunąć skrypty bez zmieniania oryginalnego HTML.
    root = copy.deepcopy(soup)
    for tag in root.find_all(["script", "style", "noscript", "template"]):
        tag.decompose()
    for tag in root.find_all(attrs={"hidden": True}):
        if tag.parent:
            tag.decompose()

    # W listach definicji etykieta i numer bywają w osobnych dt oraz dd.
    for tag in root.find_all("dd"):
        previous = tag.find_previous_sibling()
        if previous is not None and previous.name == "dt":
            label = previous.get_text(" ", strip=True)
            if re.fullmatch(DEFINITION_LABEL, label, re.IGNORECASE):
                tag.insert(0, label + " ")

    blocks = []
    parts = []
    previous_block = None
    for node in root.descendants:
        if not isinstance(node, NavigableString) or isinstance(node, Comment):
            continue
        text = re.sub(r"\s+", " ", str(node)).strip()
        if not text:
            continue
        parent = node.find_parent(list(BLOCK_TAGS))
        if parent is None:
            parent = root
        if parent is not previous_block and parts:
            blocks.append(" ".join(parts))
            parts = []
        parts.append(text)
        previous_block = parent
    if parts:
        blocks.append(" ".join(parts))
    return blocks


def structured_identifiers(soup):
    """Jeden wspólny odczyt taxID/vatID z danych JSON-LD dla PL i DE."""
    identifiers = []
    for script in soup.find_all(
        "script", attrs={"type": re.compile(r"^application/ld\+json$", re.I)}
    ):
        try:
            payload = json.loads(script.string or script.get_text())
        except (ValueError, TypeError, RecursionError):
            continue

        # Lista działa jak stos: zdejmujemy jeden obiekt i odkładamy jego dzieci.
        # Dzięki temu nie potrzebujemy funkcji wywołującej samą siebie.
        pending = [payload]
        while pending:
            node = pending.pop()
            if isinstance(node, list):
                pending.extend(node)
            elif isinstance(node, dict):
                for value in node.values():
                    if isinstance(value, (dict, list)):
                        pending.append(value)
                for field in ("taxID", "vatID"):
                    value = node.get(field)
                    if isinstance(value, str):
                        name = node.get("name")
                        if not isinstance(name, str):
                            name = None
                        context = json.dumps(
                            {
                                field: value[:MAX_CONTEXT],
                                "name": name[:MAX_CONTEXT] if name else None,
                            },
                            ensure_ascii=False,
                        )
                        identifiers.append({"value": value, "context": context[:MAX_CONTEXT]})
                        if len(identifiers) >= MAX_OBSERVATIONS:
                            return identifiers
    return identifiers


def short_context(text, start, end, margin=220):
    """Krótki cytat wokół numeru; granice przesuwamy, aby nie ucinać słów."""
    start = max(0, start - margin)
    end = min(len(text), end + margin)
    # Na granicy długiego słowa rozszerzamy cytat najwyżej o 30 znaków.
    earliest = max(0, start - 30)
    latest = min(len(text), end + 30)
    while start > earliest and not text[start - 1].isspace():
        start -= 1
    while end < latest and not text[end].isspace():
        end += 1
    end = min(end, start + MAX_CONTEXT - 2)
    context = text[start:end]
    if start > 0:
        context = "…" + context
    if end < len(text):
        context += "…"
    return context


def declared_role(context):
    """Prosta reguła tekstowa: słowa wskazują rolę, ale jej nie potwierdzają."""
    text = plain(context)
    seller = bool(
        re.search(r"\b(?:sprzedawca|sprzedawcy|sprzedawce|wlasciciel\s+sklepu)\b", text)
    )
    payment = bool(
        re.search(
            r"\b(?:operator\w*\s+platnos\w*|dostawc\w*\s+uslug\s+platniczych|instytucj\w*\s+platnicz\w*)\b",
            text,
        )
    )
    if seller and payment:
        return "ambiguous"
    if seller:
        return "seller_declared"
    if payment:
        return "payment_declared"
    return "unknown"


def adjacent_company_context(blocks, index):
    """Połącz kompletny NIP z bezpośrednią, poprzedzającą deklaracją firmy.

    Nie skleja cyfr między akapitami. Dopuszcza tylko NIP na początku bloku,
    bez poprzedniego NIP-u i z jednoznaczną etykietą w maks. dwóch blokach.
    Nie łączy dowolnego tekstu z całej strony.
    """
    block = blocks[index]
    if not NIP_PATTERN.match(block) or index == 0:
        return block, False
    previous = blocks[index - 1]
    label = r"(?:sprzedawca|wlasciciel\s+sklepu|operator\s+platnosci)"
    if len(previous) > 400 or NIP_PATTERN.search(previous):
        return block, False
    # Np. <p>Sprzedawca – Podwysocki sp.j., adres...</p><p>NIP ...</p>
    if re.match(r"^" + label + r"(?:\s*[:–—-]\s*|\s+)[A-Z0-9]", plain(previous), re.I):
        if declared_role(previous) in ("seller_declared", "payment_declared"):
            return previous + " | " + block, True
    # Np. <p>Sprzedawca:</p><p>PAN SADZONKA SPÓŁKA ...</p><p>NIP ...</p>
    if index >= 2 and re.fullmatch(label + r"\s*[:–—-]?", plain(blocks[index - 2])):
        # Krótki blok musi wyglądać jak nazwa firmy; nie dowolny nagłówek.
        legal_form = r"\b(?:spolka|sp\s*[.]|s[.]\s*a[.])"
        if re.search(legal_form, plain(previous)):
            return blocks[index - 2] + " | " + previous + " | " + block, True
    return block, False


def extract_nips(soup, source, blocks=None, identifiers=None):
    """Zbiera wszystkie etykietowane NIP-y, źródła i ostrożne wskazówki roli."""
    evidence = []
    warnings = []
    if blocks is None:
        blocks = text_blocks(soup)
    if identifiers is None:
        identifiers = structured_identifiers(soup)
    for index, block in enumerate(blocks):
        remaining = MAX_OBSERVATIONS - len(evidence) - len(warnings)
        if remaining <= 0:
            break
        combined_block, adjacent = adjacent_company_context(blocks, index)
        matches = list(islice(NIP_PATTERN.finditer(block), remaining + 1))
        # Nadmiarowe dopasowanie oznacza, że nie przypisujemy roli z całego bloku.
        matched_nips = {normalize_nip(match.group("number")) for match in matches}
        has_single_nip = len(matches) <= remaining and len(matched_nips) == 1
        for match in matches[:remaining]:
            raw = match.group("number")
            nip = normalize_nip(raw)
            context = short_context(block, match.start(), match.end())
            if len(nip) != 10:
                warnings.append(
                    {
                        "source": source,
                        "context": context,
                        "message": "Odrzucono niejednoznaczny ciąg cyfr przy etykiecie NIP/VAT ID.",
                    }
                )
                continue
            # Do analizy roli używaj całego lokalnego bloku. Skrót służy tylko
            # do wyświetlania. W bloku z różnymi NIP-ami nie przypisuj roli firmie.
            use_full_block = has_single_nip and len(block) <= 5000
            analysis_context = combined_block if use_full_block else context
            role = declared_role(analysis_context) if use_full_block else "ambiguous"
            if adjacent and use_full_block:
                context = analysis_context[:MAX_CONTEXT]
            item = {
                "nip": nip,
                "source": source,
                "context": context,
                "analysis_context": analysis_context,
                "kind": "html",
                "role": role,
                "role_basis": "Rola wynika ze słów w lokalnym fragmencie strony, nie z rejestru.",
            }
            if not use_full_block:
                item["role_basis"] = (
                    "Kilka NIP-ów lub zbyt długi fragment; nie przypisano roli."
                )
            if item not in evidence:
                evidence.append(item)
    # JSON-LD to deklaracja autora strony, nie niezależny rejestr.
    for entry in identifiers:
        if len(evidence) + len(warnings) >= MAX_OBSERVATIONS:
            break
        nip = normalize_nip(entry["value"])
        if not re.fullmatch(r"[0-9]{10}", nip):
            continue
        item = {
            "nip": nip,
            "source": source,
            "context": entry["context"],
            "kind": "json_ld",
            "role": "unknown",
            "role_basis": "Dane strukturalne zadeklarowane przez stronę.",
        }
        if item not in evidence:
            evidence.append(item)
    return evidence, warnings


def extract_german_vat_ids(soup, source, blocks=None, identifiers=None):
    """Wykrywa deklarowany VAT DE + 9 cyfr; bez potwierdzenia w rejestrze.

    Celowo nie stosuje polskiej sumy kontrolnej ani API MF. Inne kraje
    wymagają osobnych formatów i osobnej obsługi.
    """
    pattern = re.compile(
        r"\b(?:NIP|(?:numer\s+)?VAT(?:\s+(?:ID|number|registration\s+number))?"
        r"|USt[.-]?\s*IdNr[.]?)\s*:?\s*"
        r"DE\s*(?P<number>[0-9](?:[ \t.\-]*[0-9])*)"
        r"(?!\w|[ \t.\-]*[0-9])",
        re.IGNORECASE,
    )
    if blocks is None:
        blocks = text_blocks(soup)
    if identifiers is None:
        identifiers = structured_identifiers(soup)
    items = []
    for block in blocks:
        for match in pattern.finditer(block):
            digits = re.sub(r"[ \t.\-]", "", match.group("number"))
            if len(digits) != 9:
                continue
            context = short_context(block, match.start(), match.end())
            item = {
                "identifier": "DE" + digits,
                "country": "DE",
                "source": source,
                "context": context,
                "verification_status": "not_checked",
                "message": "Wykryto format niemieckiego VAT ID. Nie sprawdzono rejestru ani przypisania do firmy.",
            }
            if item not in items:
                items.append(item)
                if len(items) >= MAX_OBSERVATIONS:
                    return items
    for entry in identifiers:
        normalized = re.sub(r"[\s.-]", "", entry["value"]).upper()
        if re.fullmatch(r"DE[0-9]{9}", normalized):
            item = {
                "identifier": normalized,
                "country": "DE",
                "source": source,
                "context": entry["context"],
                "verification_status": "not_checked",
                "message": "Numer z JSON-LD; deklaracja niepotwierdzona w rejestrze.",
            }
            if item not in items:
                items.append(item)
                if len(items) >= MAX_OBSERVATIONS:
                    return items
    return items


def polish_date():
    return datetime.now(ZoneInfo("Europe/Warsaw")).date().isoformat()


def validate_vat_payload(payload, nip, checked_date, source):
    """Sprawdza format odpowiedzi i zgodność NIP-u zanim użyjemy nazwy firmy."""
    data = {"requested_nip": nip, "checked_date": checked_date}
    if not isinstance(payload, dict) or not isinstance(payload.get("result"), dict):
        return outcome(
            "invalid_response", data, source, "Brak poprawnego obiektu result."
        )
    result = payload["result"]
    if "subject" not in result:
        return outcome(
            "invalid_response",
            data,
            source,
            "Brak pola subject; nie oznacza to braku firmy.",
        )
    request_id = result.get("requestId")
    data["request_id"] = request_id if isinstance(request_id, str) else None
    subject = result["subject"]
    if subject is None:
        return outcome(
            "not_found",
            data,
            source,
            "Brak podmiotu w wykazie na wskazany dzień; nie jest to dowód nieistnienia firmy.",
        )
    if not isinstance(subject, dict):
        return outcome(
            "invalid_response", data, source, "Niepoprawny typ danych podmiotu."
        )
    returned_nip = subject.get("nip")
    name = subject.get("name")
    if not isinstance(returned_nip, str) or normalize_nip(returned_nip) != nip:
        return outcome(
            "invalid_response",
            data,
            source,
            "NIP z odpowiedzi jest brakujący lub inny niż wysłany.",
        )
    if not isinstance(name, str) or not name.strip():
        return outcome(
            "invalid_response", data, source, "Brak nazwy podmiotu w odpowiedzi."
        )
    for field in ("statusVat", "workingAddress", "residenceAddress", "regon", "krs"):
        if subject.get(field) is not None and not isinstance(subject[field], str):
            return outcome(
                "invalid_response", data, source, "Nieoczekiwany typ pola: " + field
            )
    data.update(
        {
            "nip": nip,
            "name": name.strip(),
            "vat_status": subject.get("statusVat"),
            "working_address": subject.get("workingAddress"),
            "residence_address": subject.get("residenceAddress"),
            "regon": subject.get("regon"),
            "krs": subject.get("krs"),
        }
    )
    status = (
        "found"
        if data["vat_status"] in ("Czynny", "Zwolniony", "Niezarejestrowany")
        else "partial"
    )
    return outcome(
        status,
        data,
        source,
        "Dane podmiotu w wykazie VAT; nie potwierdzają jego związku z domeną.",
    )


def get_vat_company(nip, checked_date, deadline):
    """Pyta rejestr o jeden NIP. Skaner wywołuje ją raz na unikalny numer."""
    nip = normalize_nip(nip)
    if not is_valid_nip(nip):
        return outcome("invalid", message="Niepoprawny zapis lub suma kontrolna NIP-u.")
    source = VAT_BASE + "/search/nip/" + nip + "?" + urlencode({"date": checked_date})
    fetched = fetch_json(source, deadline, urlsplit(VAT_BASE).hostname)
    if fetched["status"] != "ok":
        return outcome(
            fetched["status"],
            {"requested_nip": nip, "checked_date": checked_date},
            source,
            fetched["message"],
        )
    return validate_vat_payload(fetched["data"]["payload"], nip, checked_date, source)


def normalize_company_name(text, expand_legal_form=False):
    normalized = re.sub(r"[^a-z0-9]+", " ", plain(text)).strip()
    if expand_legal_form:
        # Rozwijaj znany skrót, zamiast usuwać formę prawną lub stosować
        # podobieństwo tekstu, które mogłoby połączyć różne podmioty.
        normalized = re.sub(
            r"\b(?:sp|spolka)\s+z\s+(?:o\s+o|oo)\b",
            "spolka z ograniczona odpowiedzialnoscia",
            normalized,
        )
        normalized = re.sub(r"\bsp\s+j\b", "spolka jawna", normalized)
    return normalized


def compare_name(name, evidence):
    """Szuka nazwy w kontekście NIP-u, także po rozwinięciu skrótu sp. z o.o."""
    if not name:
        return "unknown"
    for expand in (False, True):
        expected = normalize_company_name(name, expand)
        for item in evidence:
            context = normalize_company_name(
                item.get("analysis_context", item["context"]), expand
            )
            if expected and re.search(
                r"(?<!\w)" + re.escape(expected) + r"(?!\w)", context
            ):
                return "name_equivalent" if expand else "name_present"
    # Marka może różnić się od nazwy firmy: brak dopasowania nie jest sprzecznością.
    return "not_established"


def summarize_seller(findings):
    """Wskazuje jednego kandydata tylko wtedy, gdy źródła sobie nie przeczą."""
    candidates = []
    conflicts = []
    for item in findings:
        if not is_valid_nip(item["nip"]):
            continue
        roles = {e["role"] for e in item["evidence"]}
        if "ambiguous" in roles or {"seller_declared", "payment_declared"} <= roles:
            conflicts.append(item["nip"])
        elif "seller_declared" in roles:
            candidates.append(item["nip"])
    if conflicts or len(candidates) > 1:
        return outcome(
            "ambiguous",
            {"candidates": candidates, "conflicts": conflicts},
            message="Różne lub sprzeczne wskazania sprzedawcy. Wymagana analiza źródeł.",
        )
    if len(candidates) == 1:
        return outcome(
            "declared",
            {"candidate": candidates[0]},
            message="Tekst sugeruje rolę sprzedawcy. To deklaracja strony, nie potwierdzenie właściciela domeny.",
        )
    return outcome(
        "unknown", message="Nie ustalono jednoznacznego wskazania sprzedawcy."
    )
