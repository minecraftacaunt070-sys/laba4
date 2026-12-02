"""CLI: пошук запису CVE у NVD (або в локальному файлі) і JSON-звіт за варіантом."""

import argparse
import json
import re
import sys
from pathlib import Path

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
FAILED = object()  # позначка невдалого отримання даних (JSON null — це теж дані)


def _cve_id(value: str) -> str:
    """Тип аргументу --cve: повний збіг з CVE-YYYY-NNNN+ (з урахуванням регістру)."""
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError("очікується ідентифікатор виду CVE-2021-44228")
    return value


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Розбирає аргументи командного рядка (помилка -> SystemExit(2))."""
    parser = argparse.ArgumentParser(
        description="Звіт про CVE з NVD за правилом варіанта"
    )
    parser.add_argument("--cve", required=True, type=_cve_id, help="ідентифікатор CVE")
    parser.add_argument(
        "--input", type=Path, help="локальна відповідь NVD (JSON, UTF-8)"
    )
    return parser.parse_args(argv)


def load_response(path: Path) -> object:
    """Читає UTF-8 JSON-файл із відповіддю NVD."""
    with path.open(encoding="utf-8") as file:
        return json.load(file)


def _error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def _valid_variant(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 15


def _read_local(path: Path) -> object:
    """Читає локальну відповідь; у разі помилки друкує повідомлення й повертає FAILED."""
    try:
        return load_response(path)
    except FileNotFoundError:
        _error(f"файл не знайдено: {path}")
    except UnicodeDecodeError:
        _error(f"файл не в кодуванні UTF-8: {path}")
    except json.JSONDecodeError:
        _error(f"файл не містить коректного JSON: {path}")
    except OSError:
        _error(f"не вдалося прочитати файл: {path}")
    return FAILED


def _fetch_remote(cve_id: str) -> object:
    """Отримує відповідь NVD; у разі помилки друкує повідомлення й повертає FAILED.

    Ключ, заголовки, текст винятку й тіло відповіді не виводяться.
    """
    try:
        return api_client.fetch_response(cve_id)
    except requests.exceptions.Timeout:
        _error("перевищено час очікування відповіді NVD")
    except requests.exceptions.ConnectionError:
        _error("не вдалося з'єднатися з NVD")
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "невідомий"
        _error(f"NVD повернув HTTP-помилку, статус {status}")
    except api_client.UnexpectedStatusError as exc:
        _error(f"неочікуваний HTTP-статус {exc.status_code}")
    except requests.exceptions.JSONDecodeError:
        _error("відповідь NVD не є коректним JSON")
    except requests.exceptions.RequestException:
        _error("не вдалося виконати запит до NVD")
    return FAILED


def main(argv: list[str] | None = None) -> int:
    """Запускає утиліту й повертає код завершення (0 — звіт, 1 — помилка даних, 2 — аргументи)."""
    if not _valid_variant(VARIANT_NUMBER):
        _error("VARIANT_NUMBER у shared/student.py має бути цілим числом від 1 до 15")
        return 2
    args = parse_args(argv)

    if args.input is not None:
        payload = _read_local(args.input)
    else:
        payload = _fetch_remote(args.cve)
    if payload is FAILED:
        return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        _error(f"некоректні дані відповіді: {exc}")
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
