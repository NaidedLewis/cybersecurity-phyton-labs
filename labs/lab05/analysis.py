"""Очищення первинної таблиці, групові зведення, NumPy-показники та кореляція.

Функції працюють лише з переданими таблицями й порогом: не читають і не
записують файлів і нічого не друкують.
"""

import math
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_Y_MARKERS = frozenset({"", "—"})
DATE_PATTERN = r"\d{4}-\d{2}-\d{2}"
MIN_PAIRS = 3
PAGE_ORDER = {"page_1.html": 0, "page_2.html": 1}


@dataclass(frozen=True)
class VariantSettings:
    """Налаштування варіанта: предметна сфера, зміст x та y і поріг T для y."""

    domain: str
    x_label: str
    y_label: str
    threshold: int | float


# Реалізовано лише власний варіант (номер із shared/student.py)
VARIANT_SETTINGS: dict[int, VariantSettings] = {
    10: VariantSettings(
        domain="Енергоспоживання: добове спостереження будівлі",
        x_label="Кількість активних приладів",
        y_label="Споживання, кВт·год",
        threshold=20,
    ),
}


class CalculationError(ValueError):
    """Обчислення дало NaN або нескінченність, або порушено баланс кількостей."""


class NoValidRowsError(ValueError):
    """Після очищення не залишилося жодного придатного рядка."""


@dataclass
class CleaningResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    quality: dict[str, int]


@dataclass
class AnalysisResult:
    clean: pd.DataFrame
    rejected: pd.DataFrame
    group_summary: pd.DataFrame
    summary: dict[str, Any]


def _to_number(text: pd.Series) -> pd.Series:
    """Рядки -> float: прибирає пробіли, замінює десяткову кому крапкою.

    Текст, який не є числом, стає NaN (errors="coerce").
    """
    normalized = text.str.strip().str.replace(",", ".", regex=False)
    return pd.to_numeric(normalized, errors="coerce").astype("float64")


def _valid_number(values: pd.Series) -> pd.Series:
    """Скінченне невід'ємне число (NaN і нескінченність не проходять)."""
    finite = pd.Series(np.isfinite(values.to_numpy()), index=values.index)
    return finite & (values >= 0)


def clean_table(raw: pd.DataFrame) -> CleaningResult:
    """Застосовує правила розділу 3.3 у визначеному порядку.

    1. Обов'язкові поля: record_id, дата YYYY-MM-DD, група group-1…group-4.
    2. x — скінченне невід'ємне число; y — так само або дозволений пропуск ("", "—").
    3. Непридатні рядки -> rejected (первинні поля + reason).
    4. Серед придатних — дублікати record_id: лишається перша поява
       (page_1.html, потім page_2.html, за порядком карток).
    """
    table = raw.copy()
    for column in ("record_id", "observed_at", "group", "x", "y"):
        table[column] = table[column].fillna("").astype(str).str.strip()
    table["card_index"] = table["card_index"].astype(int)
    order = table["source_file"].map(PAGE_ORDER).fillna(len(PAGE_ORDER))
    table = table.assign(_order=order).sort_values(
        ["_order", "card_index"], kind="stable"
    )
    table = table.drop(columns="_order").reset_index(drop=True)

    dates = pd.to_datetime(table["observed_at"], format="%Y-%m-%d", errors="coerce")
    date_ok = table["observed_at"].str.fullmatch(DATE_PATTERN) & dates.notna()
    x_values = _to_number(table["x"])
    y_values = _to_number(table["y"])
    y_missing = table["y"].isin(MISSING_Y_MARKERS)

    checks = [
        (table["record_id"] == "", "порожній record_id"),
        (~date_ok, "observed_at не є реальною датою у форматі YYYY-MM-DD"),
        (~table["group"].isin(GROUPS), "group не входить до group-1…group-4"),
        (~_valid_number(x_values), "x не є скінченним невід'ємним числом"),
        (~y_missing & ~_valid_number(y_values), "y не є скінченним невід'ємним числом"),
    ]
    reason = pd.Series(
        np.select([m for m, _ in checks], [r for _, r in checks], default="")
    )
    invalid = reason != ""

    rejected = table.loc[invalid, list(raw.columns)].assign(reason=reason[invalid])

    valid = table.loc[~invalid].assign(
        observed_at=dates[~invalid],
        x=x_values[~invalid],
        y=y_values[~invalid].where(~y_missing[~invalid]),
    )
    duplicated = valid.duplicated(subset="record_id", keep="first")
    clean = valid.loc[~duplicated, list(raw.columns)].reset_index(drop=True)
    clean["y"] = clean["y"].astype("float64")
    clean["x"] = clean["x"].astype("float64")

    quality = {
        "raw_count": len(table),
        "rejected_count": int(invalid.sum()),
        "duplicate_count": int(duplicated.sum()),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    balance = (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    )
    if quality["raw_count"] != balance:
        raise CalculationError("raw_count не дорівнює rejected + duplicate + clean")
    return CleaningResult(
        clean=clean, rejected=rejected.reset_index(drop=True), quality=quality
    )


def summarize_groups(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Зведення за групами: rows, known_y, missing_y, mean_y, median_y, above_count.

    Невідомі y не враховуються в середньому, медіані та above_count (y >= T).
    """
    grouped = clean.groupby("group", sort=True)["y"]
    summary = grouped.agg(
        rows="size", known_y="count", mean_y="mean", median_y="median"
    )
    summary["missing_y"] = summary["rows"] - summary["known_y"]
    summary["above_count"] = (clean["y"] >= threshold).groupby(clean["group"]).sum()
    summary = summary.reset_index()
    columns = [
        "group",
        "rows",
        "known_y",
        "missing_y",
        "mean_y",
        "median_y",
        "above_count",
    ]
    summary = summary[columns].sort_values("group").reset_index(drop=True)
    for column in ("rows", "known_y", "missing_y", "above_count"):
        summary[column] = summary[column].astype(int)
    return summary


def numpy_summary(clean: pd.DataFrame) -> dict[str, float | None]:
    """Середнє та стандартне відхилення (ddof=0) усіх відомих y через NumPy.

    Якщо відомих y немає -> обидва None. NaN/нескінченність -> CalculationError.
    """
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    if not np.all(np.isfinite(values)):
        raise CalculationError("масив y містить нескінченні значення")
    mean = float(np.mean(values))
    std = float(np.std(values, ddof=0))
    if not (math.isfinite(mean) and math.isfinite(std)):
        raise CalculationError("середнє або стандартне відхилення не є скінченним")
    return {"mean_y": mean, "std_y": std}


def correlation(x: pd.Series, y: pd.Series) -> dict[str, Any]:
    """Коефіцієнт Пірсона для повних пар (x, y) з одних і тих самих рядків.

    Порядок перевірок: кількість пар (< 3 -> insufficient_data), потім сталість
    стовпців (constant_input). Нескінченний або невизначений r -> CalculationError.
    """
    complete = x.notna() & y.notna()
    x_pairs = x[complete].to_numpy(dtype=float)
    y_pairs = y[complete].to_numpy(dtype=float)
    pairs = int(complete.sum())
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}
    if np.ptp(x_pairs) == 0 or np.ptp(y_pairs) == 0:
        return {"pairs": pairs, "r": None, "status": "constant_input"}
    r = float(stats.pearsonr(x_pairs, y_pairs).statistic)
    if not math.isfinite(r):
        raise CalculationError("коефіцієнт кореляції не є скінченним числом")
    return {"pairs": pairs, "r": r, "status": "ok"}


def correlations(clean: pd.DataFrame) -> dict[str, Any]:
    """Кореляція для всього набору та окремо для кожної групи."""
    by_group = {
        str(group): correlation(part["x"], part["y"])
        for group, part in clean.groupby("group", sort=True)
    }
    return {"overall": correlation(clean["x"], clean["y"]), "by_group": by_group}


def _plain_number(value: float) -> int | float:
    """Поріг для JSON: ціле значення без дробової частини записується як int."""
    number = float(value)
    return int(number) if number.is_integer() else number


def analyze(raw: pd.DataFrame, variant: int, threshold: float) -> AnalysisResult:
    """Повний аналіз первинної таблиці з порогом T (y >= T).

    Raises:
        NoValidRowsError: після очищення не лишилося рядків.
        CalculationError: невизначений результат обчислень.
    """
    cleaning = clean_table(raw)
    if cleaning.clean.empty:
        raise NoValidRowsError("після очищення не залишилося придатних рядків")
    summary = {
        "variant": variant,
        "threshold": _plain_number(threshold),
        "quality": cleaning.quality,
        "numpy_summary": numpy_summary(cleaning.clean),
        "correlation": correlations(cleaning.clean),
    }
    return AnalysisResult(
        clean=cleaning.clean,
        rejected=cleaning.rejected,
        group_summary=summarize_groups(cleaning.clean, threshold),
        summary=summary,
    )


def top_groups(group_summary: pd.DataFrame) -> tuple[list[str], int]:
    """Групи з найбільшою кількістю записів, що досягли порога, і ця кількість."""
    best = int(group_summary["above_count"].max())
    names = group_summary.loc[group_summary["above_count"] == best, "group"].tolist()
    return [str(name) for name in names], best
