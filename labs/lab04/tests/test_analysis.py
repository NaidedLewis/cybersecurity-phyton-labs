"""Модульні тести перевірки даних і правила варіанта 10.

Варіант 10: score >= 6.0 і privilegesRequired == "LOW".
Для тестів межі змінюється лише baseScore у копії відповіді: це перевірка
порівняння, а не перерахунок CVSS.
"""

import copy
import math

import pytest

from labs.lab04.analysis import build_report, extract_record
from labs.lab04.tests.conftest import SAMPLE_CVE, cve_of

VARIANT = 10


def analyze(payload, variant=VARIANT):
    return build_report(extract_record(payload, SAMPLE_CVE), SAMPLE_CVE, variant)


# --- Правило варіанта: межа порогу та ознака ------------------------------


@pytest.mark.parametrize(
    ("score", "privileges", "expected"),
    [
        (5.9, "LOW", "other"),  # нижче порога
        (6.0, "LOW", "review"),  # рівно на порозі (>=)
        (6.1, "LOW", "review"),  # вище порога
        (10, "LOW", "review"),  # ціле число, верхня межа
        (9.8, "NONE", "other"),  # висока оцінка, невідповідна ознака
        (9.8, "HIGH", "other"),
        (0.0, "LOW", "other"),  # нижня межа діапазону
    ],
)
def test_variant_rule_decision(make_payload, score, privileges, expected):
    report = analyze(make_payload(score=score, privilegesRequired=privileges))
    assert report["decision"] == expected
    assert report["observed"] == privileges
    assert report["score"] == score


def test_sample_file_gives_other_for_variant_10(sample_payload):
    report = analyze(sample_payload)
    assert report == {
        "cve_id": "CVE-2099-10001",
        "variant": 10,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
        "observed": "NONE",
        "decision": "other",
    }


@pytest.mark.parametrize(
    ("variant", "expected"),
    [(1, "review"), (7, "review"), (8, "other"), (15, "other")],
)
def test_sample_file_other_variants(sample_payload, variant, expected):
    assert analyze(sample_payload, variant)["decision"] == expected


# --- Стани not_found, rejected, insufficient_data -------------------------


def test_not_found_keeps_only_id_variant_and_rule():
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    report = analyze(payload)
    assert report == {
        "cve_id": SAMPLE_CVE,
        "variant": 10,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_score(make_payload):
    payload = make_payload(score=9.9, privilegesRequired="LOW")
    cve_of(payload)["vulnStatus"] = "Rejected"
    report = analyze(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


def test_rejected_does_not_validate_broken_metrics(sample_payload):
    cve_of(sample_payload)["vulnStatus"] = "Rejected"
    cve_of(sample_payload)["metrics"] = None
    assert analyze(sample_payload)["decision"] == "rejected"


def test_missing_status_gives_insufficient_data(sample_payload):
    del cve_of(sample_payload)["vulnStatus"]
    report = analyze(sample_payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None


@pytest.mark.parametrize(
    "remove",
    [
        lambda cve: cve.pop("metrics"),
        lambda cve: cve["metrics"].pop("cvssMetricV31"),
        lambda cve: cve["metrics"].update(cvssMetricV31=[]),
    ],
    ids=["no_metrics", "no_cvssMetricV31", "empty_list"],
)
def test_missing_score_gives_insufficient_data(sample_payload, remove):
    remove(cve_of(sample_payload))
    report = analyze(sample_payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None
    assert report["observed"] is None


def test_other_cvss_versions_do_not_replace_v31(sample_payload):
    metrics = cve_of(sample_payload)["metrics"]
    metrics["cvssMetricV2"] = [metrics.pop("cvssMetricV31")[0]]
    assert analyze(sample_payload)["decision"] == "insufficient_data"


def test_missing_variant_field_gives_insufficient_data(make_payload):
    payload = make_payload()
    del payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"][
        "privilegesRequired"
    ]
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


# --- Вибір оцінки --------------------------------------------------------


def _metric(source, metric_type, score, privileges):
    return {
        "source": source,
        "type": metric_type,
        "cvssData": {
            "version": "3.1",
            "vectorString": f"CVSS:3.1/AV:N/AC:L/PR:{privileges[0]}/UI:N/S:U/C:H/I:H/A:H",
            "baseScore": score,
            "privilegesRequired": privileges,
        },
    }


def test_primary_has_priority_over_earlier_secondary(sample_payload):
    cve_of(sample_payload)["metrics"]["cvssMetricV31"] = [
        _metric("secondary@example.org", "Secondary", 9.0, "LOW"),
        _metric("nvd@nist.gov", "Primary", 5.0, "LOW"),
    ]
    report = analyze(sample_payload)
    assert report["score"] == 5.0
    assert report["score_source"] == "nvd@nist.gov"
    assert report["decision"] == "other"


def test_first_metric_is_used_without_primary(sample_payload):
    cve_of(sample_payload)["metrics"]["cvssMetricV31"] = [
        _metric("first@example.org", "Secondary", 7.5, "LOW"),
        _metric("second@example.org", "Secondary", 4.0, "NONE"),
    ]
    report = analyze(sample_payload)
    assert report["score"] == 7.5
    assert report["score_source"] == "first@example.org"
    assert report["observed"] == "LOW"
    assert report["decision"] == "review"


def test_optional_report_fields_absent_become_none(sample_payload):
    metric = cve_of(sample_payload)["metrics"]["cvssMetricV31"][0]
    del metric["source"]
    del metric["cvssData"]["version"]
    del metric["cvssData"]["vectorString"]
    report = analyze(sample_payload)
    assert report["score_source"] is None
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["decision"] == "other"


def test_description_absent_or_not_english(sample_payload):
    cve_of(sample_payload)["descriptions"] = [{"lang": "es", "value": "solo español"}]
    assert analyze(sample_payload)["description"] is None
    del cve_of(sample_payload)["descriptions"]
    assert analyze(sample_payload)["description"] is None


def test_first_non_empty_english_description(sample_payload):
    cve_of(sample_payload)["descriptions"] = [
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "Second English text."},
    ]
    assert analyze(sample_payload)["description"] == "Second English text."


def test_payload_is_not_modified(sample_payload):
    original = copy.deepcopy(sample_payload)
    analyze(sample_payload)
    assert sample_payload == original


# --- Помилки даних -> ValueError -----------------------------------------


@pytest.mark.parametrize(
    "bad_value",
    [None, "low", "MEDIUM", 1, ["LOW"]],
    ids=["null", "lowercase", "unknown", "number", "list"],
)
def test_invalid_variant_field_raises(make_payload, bad_value):
    with pytest.raises(ValueError):
        analyze(make_payload(privilegesRequired=bad_value))


@pytest.mark.parametrize(
    "bad_score",
    ["9.8", True, False, None, -0.1, 10.1, math.inf, math.nan],
    ids=["string", "true", "false", "null", "negative", "above_10", "inf", "nan"],
)
def test_invalid_score_raises(make_payload, bad_score):
    with pytest.raises(ValueError):
        analyze(make_payload(score=bad_score, privilegesRequired="LOW"))


def _set(path, value):
    """Змінює вкладене поле cve за шляхом ключів."""

    def change(cve):
        target = cve
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value

    return change


@pytest.mark.parametrize(
    "change",
    [
        _set(("metrics",), None),
        _set(("metrics",), []),
        _set(("metrics", "cvssMetricV31"), None),
        _set(("metrics", "cvssMetricV31"), {"a": 1}),
        _set(("metrics", "cvssMetricV31", 0), "not a dict"),
        _set(("metrics", "cvssMetricV31", 0, "cvssData"), None),
        _set(("metrics", "cvssMetricV31", 0, "cvssData", "version"), "3.0"),
        _set(("metrics", "cvssMetricV31", 0, "cvssData", "vectorString"), ""),
        _set(("metrics", "cvssMetricV31", 0, "source"), None),
        _set(("vulnStatus",), ""),
        _set(("vulnStatus",), None),
        _set(("descriptions",), "text"),
        _set(("descriptions",), [{"lang": "en"}]),
        _set(("id",), "CVE-2099-99999"),
    ],
    ids=[
        "metrics_null",
        "metrics_list",
        "v31_null",
        "v31_dict",
        "metric_not_dict",
        "cvssData_null",
        "wrong_version",
        "empty_vector",
        "source_null",
        "empty_status",
        "status_null",
        "descriptions_str",
        "description_without_value",
        "other_cve_id",
    ],
)
def test_invalid_structure_raises(sample_payload, change):
    change(cve_of(sample_payload))
    with pytest.raises(ValueError):
        analyze(sample_payload)


@pytest.mark.parametrize(
    "payload",
    [
        [],
        "text",
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": [{}]},
        {"vulnerabilities": [{"cve": []}]},
        {"vulnerabilities": [{"cve": {"id": SAMPLE_CVE}}, {"cve": {"id": SAMPLE_CVE}}]},
    ],
    ids=["list", "string", "no_key", "null", "no_cve", "cve_list", "two_items"],
)
def test_invalid_wrapper_raises(payload):
    with pytest.raises(ValueError):
        extract_record(payload, SAMPLE_CVE)


@pytest.mark.parametrize("variant", [0, 16, True, "10", 10.0])
def test_invalid_variant_raises(sample_payload, variant):
    record = extract_record(sample_payload, SAMPLE_CVE)
    with pytest.raises(ValueError):
        build_report(record, SAMPLE_CVE, variant)
