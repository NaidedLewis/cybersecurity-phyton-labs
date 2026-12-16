"""CLI ЛР №4: перегляд запису CVE у NVD і JSON-звіт за правилом варіанта.

python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
python -m labs.lab04.main --cve CVE-2021-44228
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
VARIANT_MIN, VARIANT_MAX = 1, 15

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2


def cve_id_type(value: str) -> str:
    """Тип аргументу argparse: повний збіг із CVE-YYYY-NNNN... (з урахуванням регістру)."""
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            f"неправильний ідентифікатор {value!r}; очікується формат CVE-2021-44228"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE у NVD та звіт за правилом варіанта.",
    )
    parser.add_argument(
        "--cve", required=True, type=cve_id_type, help="ідентифікатор CVE"
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="локальний JSON-файл із відповіддю NVD (без мережевих запитів)",
    )
    return parser


def load_response(path: Path) -> Any:
    """Читає UTF-8 JSON-файл із відповіддю NVD і повертає декодований об'єкт.

    Помилки читання (OSError, UnicodeDecodeError) і некоректний JSON
    (json.JSONDecodeError) передаються викликачу.
    """
    with path.open(encoding="utf-8") as file:
        return json.load(file)


def _error(message: str) -> int:
    print(f"Помилка: {message}", file=sys.stderr)
    return EXIT_DATA_ERROR


def _variant_is_valid(variant: Any) -> bool:
    return (
        isinstance(variant, int)
        and not isinstance(variant, bool)
        and VARIANT_MIN <= variant <= VARIANT_MAX
    )


def _load_local(path: Path) -> tuple[Any, int | None]:
    try:
        return load_response(path), None
    except FileNotFoundError:
        return None, _error(f"файл не знайдено: {path}")
    except UnicodeDecodeError:
        return None, _error(f"файл не є текстом у кодуванні UTF-8: {path}")
    except json.JSONDecodeError as error:
        return None, _error(f"некоректний JSON у файлі {path} (рядок {error.lineno})")
    except OSError as error:
        return None, _error(f"не вдалося прочитати файл {path}: {error.strerror}")


def _load_remote(cve_id: str) -> tuple[Any, int | None]:
    try:
        return api_client.fetch_response(cve_id), None
    except requests.exceptions.Timeout:
        return None, _error("NVD не відповів вчасно (таймаут)")
    except requests.exceptions.ConnectionError:
        return None, _error("не вдалося з'єднатися з NVD")
    except requests.exceptions.HTTPError as error:
        status = (
            error.response.status_code if error.response is not None else "невідомо"
        )
        return None, _error(f"NVD повернув HTTP-помилку, статус {status}")
    except api_client.UnexpectedStatusError as error:
        return None, _error(f"NVD повернув неочікуваний статус {error.status_code}")
    except requests.exceptions.JSONDecodeError:
        return None, _error("відповідь NVD не є коректним JSON")
    except requests.exceptions.RequestException:
        return None, _error("помилка HTTP-запиту до NVD")


def main(argv: list[str] | None = None) -> int:
    """Точка входу CLI. Повертає код завершення 0, 1 або 2."""
    variant = VARIANT_NUMBER
    if not _variant_is_valid(variant):
        print(
            f"Помилка: VARIANT_NUMBER у shared/student.py має бути цілим числом "
            f"від {VARIANT_MIN} до {VARIANT_MAX}",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR

    args = build_parser().parse_args(argv)

    if args.input is not None:
        payload, exit_code = _load_local(args.input)
    else:
        payload, exit_code = _load_remote(args.cve)
    if exit_code is not None:
        return exit_code

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as error:
        return _error(f"некоректні дані NVD: {error}")

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
