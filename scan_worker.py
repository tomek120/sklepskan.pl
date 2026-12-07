"""Osobny proces skanowania używany przez serwer publiczny."""

import json
import sys

from scanner import analyze_shop


def main():
    """Czyta adres ze standardowego wejścia i zwraca raport w formacie JSON."""
    try:
        report = analyze_shop(sys.stdin.read())
    except ValueError:
        # Kod 2 pozwala serwerowi zwrócić czytelny błąd formularza.
        return 2
    json.dump(report, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
