"""Спільні фікстури тестів ЛР №4."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
SAMPLE_CVE = "CVE-2099-10001"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Забороняє справжні запити Requests і прибирає успадкований ключ NVD."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture(scope="session")
def _sample_text() -> str:
    return SAMPLE_PATH.read_text(encoding="utf-8")


@pytest.fixture
def sample_payload(_sample_text) -> dict[str, Any]:
    """Новий словник синтетичної відповіді для кожного тесту."""
    return json.loads(_sample_text)


@pytest.fixture
def make_payload(sample_payload):
    """Фабрика відповідей: копія синтетичного запису зі зміненими полями оцінки."""

    def factory(score: Any = 9.8, **cvss_fields: Any) -> dict[str, Any]:
        payload = copy.deepcopy(sample_payload)
        cvss_data = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
            "cvssData"
        ]
        cvss_data["baseScore"] = score
        cvss_data.update(cvss_fields)
        return payload

    return factory


def cve_of(payload: dict[str, Any]) -> dict[str, Any]:
    """Повертає об'єкт cve з відповіді (для зміни в тестах)."""
    return payload["vulnerabilities"][0]["cve"]
