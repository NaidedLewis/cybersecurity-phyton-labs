"""CLI ЛР №5: дві HTML-сторінки -> очищені таблиці, зведення та summary.json.

python -m labs.lab05.main --input-dir labs/lab05/data/variant_10 \
    --output-dir labs/lab05/results/run_01
"""

import argparse
import json
import sys
from pathlib import Path

from labs.lab05.analysis import (
    VARIANT_SETTINGS,
    AnalysisResult,
    CalculationError,
    NoValidRowsError,
    analyze,
    top_groups,
)
from labs.lab05.parsing import PageStructureError, read_raw_table
from shared.student import VARIANT_NUMBER

OUTPUT_FILES = ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab05.main",
        description="Парсинг HTML-сторінок варіанта та аналіз даних.",
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        type=Path,
        help="каталог з page_1.html і page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="новий або порожній каталог результатів",
    )
    return parser


def _error(message: str) -> int:
    print(f"Помилка: {message}", file=sys.stderr)
    return EXIT_ERROR


def _check_output_dir(output_dir: Path) -> str | None:
    """Повідомлення про проблему з каталогом результатів або None."""
    if output_dir.exists() and not output_dir.is_dir():
        return f"{output_dir} існує і не є каталогом"
    if output_dir.is_dir() and any(output_dir.iterdir()):
        return f"каталог результатів {output_dir} непорожній; вкажіть новий або порожній каталог"
    return None


def write_results(result: AnalysisResult, output_dir: Path) -> None:
    """Записує чотири вихідні файли (UTF-8, CSV без індексу)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    clean = result.clean.assign(
        observed_at=result.clean["observed_at"].dt.strftime("%Y-%m-%d")
    )
    clean.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")
    result.rejected.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
    result.group_summary.to_csv(
        output_dir / "group_summary.csv", index=False, encoding="utf-8"
    )
    text = json.dumps(result.summary, ensure_ascii=False, indent=2, allow_nan=False)
    (output_dir / "summary.json").write_text(text + "\n", encoding="utf-8")


def print_conclusion(result: AnalysisResult, threshold: float) -> None:
    """Короткий підсумок запуску у stdout."""
    quality = result.summary["quality"]
    print(
        f"Карток: {quality['raw_count']}, відхилено: {quality['rejected_count']}, "
        f"повторів: {quality['duplicate_count']}, чистих: {quality['clean_count']}, "
        f"пропусків y: {quality['missing_y_count']}"
    )
    groups, count = top_groups(result.group_summary)
    print(f"Найбільше записів з y >= {threshold}: {', '.join(groups)} ({count})")
    overall = result.summary["correlation"]["overall"]
    r_text = "—" if overall["r"] is None else f"{overall['r']:.4f}"
    print(f"Кореляція Пірсона (усі дані): r = {r_text}, статус {overall['status']}")


def main(argv: list[str] | None = None) -> int:
    """Точка входу. Повертає 0 (успіх), 1 (помилка даних/запису) або 2 (аргументи)."""
    args = build_parser().parse_args(argv)
    settings = VARIANT_SETTINGS.get(VARIANT_NUMBER)
    if settings is None:
        print(
            f"Помилка: немає налаштувань для варіанта {VARIANT_NUMBER} (shared/student.py)",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR

    problem = _check_output_dir(args.output_dir)
    if problem is not None:
        return _error(problem)

    try:
        raw = read_raw_table(args.input_dir)
    except FileNotFoundError as error:
        return _error(f"файл не знайдено: {error.filename}")
    except UnicodeDecodeError:
        return _error(f"файл у {args.input_dir} не є текстом у кодуванні UTF-8")
    except PageStructureError as error:
        return _error(f"неправильна структура сторінки: {error}")
    except OSError as error:
        return _error(f"не вдалося прочитати {error.filename}: {error.strerror}")

    try:
        result = analyze(raw, VARIANT_NUMBER, settings.threshold)
    except (NoValidRowsError, CalculationError) as error:
        return _error(str(error))

    try:
        write_results(result, args.output_dir)
    except OSError as error:
        return _error(
            f"не вдалося записати результати в {args.output_dir} ({error.strerror}); "
            "результат неповний"
        )

    print(f"Результати збережено в {args.output_dir}: {', '.join(OUTPUT_FILES)}")
    print_conclusion(result, settings.threshold)
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
