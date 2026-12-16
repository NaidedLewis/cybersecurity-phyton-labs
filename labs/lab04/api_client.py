"""Клієнт NVD CVE API 2.0: заголовки та один GET-запит за ідентифікатором CVE.

Модуль нічого не виконує під час імпорту: ключ доступу читається з оточення
лише під час виклику ``build_headers()``.
"""

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# (таймаут з'єднання, таймаут читання) у секундах
REQUEST_TIMEOUT = (3.05, 10)
API_KEY_ENV = "NVD_API_KEY"
EXPECTED_STATUS = 200


class UnexpectedStatusError(Exception):
    """Сервер повернув статус, відмінний від 200, без HTTP-помилки (наприклад, 3xx)."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"Неочікуваний HTTP-статус: {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Повертає заголовки запиту до NVD.

    Завжди містить ``Accept: application/json``. Якщо змінна середовища
    ``NVD_API_KEY`` має непорожнє значення (після обрізання пробілів),
    додається заголовок ``apiKey``. Ключ не передається в URL.
    """
    headers = {"Accept": "application/json"}
    api_key = (os.getenv(API_KEY_ENV) or "").strip()
    if api_key:
        headers["apiKey"] = api_key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконує один GET-запит до NVD CVE API 2.0 і повертає декодований JSON.

    Ідентифікатор передається через ``params`` (``cveId``), таймаут —
    ``(3.05, 10)``, перенаправлення вимкнені, перевірка TLS увімкнена.

    Винятки:
        requests.exceptions.Timeout, requests.exceptions.ConnectionError —
            мережеві помилки;
        requests.exceptions.HTTPError — статус 4xx/5xx;
        UnexpectedStatusError — інший статус, ніж 200 (наприклад, перенаправлення);
        requests.exceptions.JSONDecodeError — тіло не є коректним JSON.

    Семантична перевірка даних виконується в ``analysis.extract_record``.
    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != EXPECTED_STATUS:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
