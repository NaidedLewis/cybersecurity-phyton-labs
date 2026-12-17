"""Розбір HTML-сторінок варіанта: HTML -> первинні записи -> первинна таблиця.

Модуль не аналізує числа: поля x і y залишаються рядками з десятковими
комами та позначеннями пропусків. Імпорт модуля нічого не читає і не записує.
"""

from pathlib import Path

import pandas as pd
from bs4 import BeautifulSoup, Tag

CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "article.measurement"
PAGE_FILES = ("page_1.html", "page_2.html")
RAW_COLUMNS = (
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
)


class PageStructureError(ValueError):
    """На сторінці немає контейнера main#measurements або карток у ньому."""


def _field_text(card: Tag, selector: str) -> str:
    """Текст першого елемента всередині картки або порожній рядок, якщо його немає."""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def _attribute(element: Tag | None, name: str) -> str:
    """Значення атрибута без пробілів на краях або порожній рядок."""
    if element is None:
        return ""
    value = element.get(name)
    if not isinstance(value, str):
        return ""
    return value.strip()


def parse_page(html: str, source_file: str) -> list[dict[str, str | int]]:
    """Повертає первинні записи всіх карток сторінки.

    Шукає лише картки ``article.measurement`` у контейнері ``main#measurements``;
    елементи поза контейнером (службовий текст, ``aside``) не стають записами.
    Поля кожного запису збираються в межах однієї картки. Відсутнє поле -> "".

    Raises:
        PageStructureError: немає контейнера або в ньому немає жодної картки.
    """
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(
            f"{source_file}: не знайдено контейнер {CONTAINER_SELECTOR}"
        )
    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток {CARD_SELECTOR}"
        )

    records: list[dict[str, str | int]] = []
    for index, card in enumerate(cards, start=1):
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": _attribute(card, "data-id"),
                "observed_at": _attribute(card.select_one("time"), "datetime"),
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records


def read_raw_table(input_dir: Path) -> pd.DataFrame:
    """Читає page_1.html і page_2.html (UTF-8) у цьому порядку й повертає первинну таблицю.

    Помилки читання (FileNotFoundError, UnicodeDecodeError, OSError) і
    PageStructureError передаються викликачу.
    """
    records: list[dict[str, str | int]] = []
    for name in PAGE_FILES:
        html = (input_dir / name).read_text(encoding="utf-8")
        records.extend(parse_page(html, name))
    return pd.DataFrame(records, columns=list(RAW_COLUMNS))
