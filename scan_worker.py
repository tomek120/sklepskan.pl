"""Osobny proces skanowania używany przez serwer publiczny."""

import json
import sys

MAX_REPORT_BYTES = 512 * 1024
MAX_SCAN_MEMORY = 256 * 1024 * 1024
RESOURCE_LIMIT = 3


def encode_report(report):
    """Zapisuje raport do bufora tylko do ustalonego limitu bajtów."""
    result = bytearray()
    for chunk in json.JSONEncoder(separators=(",", ":")).iterencode(report):
        encoded = chunk.encode("ascii")
        if len(result) + len(encoded) > MAX_REPORT_BYTES:
            return None
        result.extend(encoded)
    return result


def main():
    """Czyta adres ze standardowego wejścia i zwraca raport w formacie JSON."""
    try:
        if sys.platform == "linux":
            import resource

            # Limit ustawiamy w procesie skanera przed wczytaniem parserów HTML.
            soft_limit, hard_limit = resource.getrlimit(resource.RLIMIT_AS)
            limit = min(value for value in (MAX_SCAN_MEMORY, soft_limit, hard_limit) if value >= 0)
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        from scanner import analyze_shop

        report = encode_report(analyze_shop(sys.stdin.buffer.read().decode("utf-8")))
    except ValueError:
        # Kod 2 pozwala serwerowi zwrócić czytelny błąd formularza.
        return 2
    except MemoryError:
        return RESOURCE_LIMIT
    if report is None:
        return RESOURCE_LIMIT
    sys.stdout.buffer.write(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
