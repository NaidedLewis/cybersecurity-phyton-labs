"""Перевірка відповіді NVD та правило відбору CVE за варіантом.

Функції модуля працюють лише з переданими аргументами: не читають файлів,
змінних середовища чи часу, не виконують HTTP-запитів, нічого не друкують
і не змінюють отриманий ``payload``. Порушення контракту даних -> ``DataContractError``
(підклас ``ValueError``).
"""

import math
from typing import Any

REJECTED_STATUS = "Rejected"
CVSS_VERSION = "3.1"
MIN_SCORE = 0.0
MAX_SCORE = 10.0

# Допустимі значення полів cvssData (CVSS v3.1)
ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

# Варіант -> (поріг T, поле, очікуване значення)
VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}


class DataContractError(ValueError):
    """Відповідь NVD або аргументи не відповідають контракту даних."""


REPORT_KEYS = (
    "cve_id",
    "variant",
    "description",
    "vuln_status",
    "cvss_version",
    "score",
    "score_source",
    "vector",
    "rule",
    "observed",
    "decision",
)


def _optional_string(container: dict[str, Any], key: str, where: str) -> str | None:
    """Відсутнє поле -> None; наявне має бути непорожнім рядком."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise DataContractError(f"{where}.{key} має бути непорожнім рядком")
    return value


def _is_valid_score(value: Any) -> bool:
    """Скінченне число 0–10, не bool."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and MIN_SCORE <= value <= MAX_SCORE


def _english_description(cve: dict[str, Any]) -> str | None:
    """Перший непорожній опис з lang == "en" або None."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise DataContractError("cve.descriptions має бути списком")
    result = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise DataContractError("елементи cve.descriptions мають бути об'єктами")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise DataContractError(
                "descriptions[].lang і descriptions[].value мають бути рядками"
            )
        if result is None and lang == "en" and value.strip():
            result = value
    return result


def _select_metric(metrics_list: list[Any]) -> dict[str, Any]:
    """Перша оцінка з type == "Primary", інакше перша оцінка списку."""
    for item in metrics_list:
        if not isinstance(item, dict):
            raise DataContractError("елементи cvssMetricV31 мають бути об'єктами")
    for item in metrics_list:
        if item.get("type") == "Primary":
            return item
    return metrics_list[0]


def _extract_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Повертає дані вибраної оцінки CVSS v3.1 або None, якщо оцінки немає."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise DataContractError("cve.metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    metrics_list = metrics["cvssMetricV31"]
    if not isinstance(metrics_list, list):
        raise DataContractError("metrics.cvssMetricV31 має бути списком")
    if not metrics_list:
        return None

    selected = _select_metric(metrics_list)
    cvss_data = selected.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise DataContractError("cvssMetricV31[].cvssData має бути об'єктом")

    score = cvss_data.get("baseScore")
    if not _is_valid_score(score):
        raise DataContractError(
            "cvssData.baseScore має бути скінченним числом від 0 до 10"
        )

    version = _optional_string(cvss_data, "version", "cvssData")
    if version is not None and version != CVSS_VERSION:
        raise DataContractError(f'cvssData.version має дорівнювати "{CVSS_VERSION}"')

    return {
        "score": score,
        "source": _optional_string(selected, "source", "cvssMetricV31[]"),
        "version": version,
        "vector": _optional_string(cvss_data, "vectorString", "cvssData"),
        # лише наявні поля метрик; відсутність ключа = брак даних
        "fields": {key: cvss_data[key] for key in ALLOWED_VALUES if key in cvss_data},
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None (запис не знайдено).

    Формат внутрішнього запису::

        {
            "cve_id": str,               # cve.id, що збігся з запитаним
            "vuln_status": str | None,   # vulnStatus або None, якщо поля немає
            "description": str | None,   # перший непорожній англійський опис
            "metric": None | {           # вибрана оцінка CVSS v3.1
                "score": int | float,    # baseScore, 0–10
                "source": str | None,    # source вибраної оцінки
                "version": str | None,   # cvssData.version ("3.1")
                "vector": str | None,    # cvssData.vectorString
                "fields": dict[str, Any] # наявні поля метрик cvssData
            },
        }

    ``metric`` дорівнює None, якщо оцінки v3.1 немає, а також для статусу
    ``Rejected`` чи відсутнього статусу (тоді оцінки не аналізуються).
    """
    if not isinstance(payload, dict):
        raise DataContractError("відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise DataContractError("поле vulnerabilities має бути списком")
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise DataContractError(
            "для точного ідентифікатора очікується не більше одного запису"
        )

    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise DataContractError("елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise DataContractError("cve.id не збігається із запитаним ідентифікатором")

    status = _optional_string(cve, "vulnStatus", "cve")
    record: dict[str, Any] = {
        "cve_id": cve_id,
        "vuln_status": status,
        "description": _english_description(cve),
        "metric": None,
    }
    if status is None or status == REJECTED_STATUS:
        return record
    record["metric"] = _extract_metric(cve)
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта до запису й повертає словник звіту.

    Стани (у порядку перевірки): not_found, rejected, insufficient_data,
    review (score >= T і поле == expected), other.
    """
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise DataContractError(
            f"номер варіанта має бути цілим числом від 1 до {len(VARIANT_RULES)}"
        )
    threshold, field, expected = VARIANT_RULES[variant]

    report: dict[str, Any] = dict.fromkeys(REPORT_KEYS)
    report["cve_id"] = cve_id
    report["variant"] = variant
    report["rule"] = {"threshold": threshold, "field": field, "expected": expected}

    if record is None:
        report["decision"] = "not_found"
        return report

    status = record["vuln_status"]
    report["vuln_status"] = status
    report["description"] = record["description"]

    if status == REJECTED_STATUS:
        report["decision"] = "rejected"
        return report
    metric = record["metric"]
    if status is None or metric is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = metric["version"]
    report["score"] = metric["score"]
    report["score_source"] = metric["source"]
    report["vector"] = metric["vector"]

    fields = metric["fields"]
    if field not in fields:
        report["decision"] = "insufficient_data"
        return report
    observed = fields[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise DataContractError(f"cvssData.{field} має недопустиме значення")
    report["observed"] = observed

    matches = metric["score"] >= threshold and observed == expected
    report["decision"] = "review" if matches else "other"
    return report
