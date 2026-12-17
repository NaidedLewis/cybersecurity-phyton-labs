"""Тести ЛР №5: розбір HTML, очищення, зведення, NumPy, кореляція та CLI.

Тести не звертаються до мережі; повний запуск використовує HTML свого варіанта (10).
"""

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from labs.lab05 import main as cli
from labs.lab05.analysis import (
    NoValidRowsError,
    analyze,
    clean_table,
    correlation,
    numpy_summary,
    summarize_groups,
)
from labs.lab05.parsing import PageStructureError, parse_page, read_raw_table

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_10"


def card(record_id="V-001", date="2026-10-19", group="group-1", x="1", y="10"):
    """HTML однієї картки; None для поля -> елемент відсутній."""
    parts = [f'<article class="measurement" data-id="{record_id}">']
    parts.append("<h2>Спостереження <span>1</span></h2>")
    if date is not None:
        parts.append(f'<time datetime="{date}">Дата: {date}</time>')
    for name, value in (("group", group), ("x", x), ("y", y)):
        if value is not None:
            parts.append(f'<span class="{name}"> {value} </span>')
    parts.append("</article>")
    return "\n".join(parts)


def page(*cards, outside=""):
    return f"<html><body>{outside}<main id='measurements'>{''.join(cards)}</main></body></html>"


def raw_rows(rows):
    """Первинна таблиця з коротких описів (record_id, group, x, y) на page_1.html."""
    records = [
        {
            "source_file": "page_1.html",
            "card_index": index,
            "record_id": record_id,
            "observed_at": "2026-10-19",
            "group": group,
            "x": x,
            "y": y,
        }
        for index, (record_id, group, x, y) in enumerate(rows, start=1)
    ]
    return pd.DataFrame(records)


# --- Розбір HTML ------------------------------------------------------------


def test_card_in_container_is_parsed_and_outside_element_skipped():
    html = page(
        card("V-001", x="12,5", y="3"),
        outside='<aside><span class="y">999999</span>Не запис</aside>',
    )
    records = parse_page(html, "page_1.html")
    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "V-001",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "12,5",
            "y": "3",
        }
    ]


def test_missing_fields_become_empty_strings():
    records = parse_page(page(card("V-002", date=None, y=None)), "page_2.html")
    assert records[0]["observed_at"] == ""
    assert records[0]["y"] == ""
    assert records[0]["card_index"] == 1


@pytest.mark.parametrize(
    "html",
    [
        "<html><body><article class='measurement' data-id='A'></article></body></html>",
        "<html><body><main id='measurements'><p>порожньо</p></main></body></html>",
        "<html><body><main id='other'>" + card() + "</main></body></html>",
    ],
    ids=["no_container", "no_cards", "wrong_container_id"],
)
def test_bad_page_structure_raises(html):
    with pytest.raises(PageStructureError):
        parse_page(html, "page_1.html")


def test_real_pages_give_40_cards():
    raw = read_raw_table(DATA_DIR)
    assert len(raw) == 40
    assert raw["source_file"].value_counts().to_dict() == {
        "page_1.html": 20,
        "page_2.html": 20,
    }
    assert "999999" not in raw["y"].tolist()


# --- Очищення --------------------------------------------------------------


def test_decimal_comma_is_converted():
    result = clean_table(raw_rows([("A", "group-1", "1,5", "12,25")]))
    assert result.clean.loc[0, "x"] == pytest.approx(1.5)
    assert result.clean.loc[0, "y"] == pytest.approx(12.25)
    assert result.clean["y"].dtype == np.float64
    assert pd.api.types.is_datetime64_any_dtype(result.clean["observed_at"])


@pytest.mark.parametrize("missing", ["", "—"])
def test_missing_y_is_kept(missing):
    result = clean_table(raw_rows([("A", "group-1", "1", missing)]))
    assert len(result.clean) == 1
    assert pd.isna(result.clean.loc[0, "y"])
    assert result.quality["missing_y_count"] == 1
    assert result.rejected.empty


@pytest.mark.parametrize(
    ("row", "reason_part"),
    [
        (("A", "group-1", "1", "abc"), "y"),
        (("A", "group-1", "1", "-2"), "y"),
        (("A", "group-1", "1", "nan"), "y"),
        (("A", "group-1", "inf", "1"), "x"),
        (("A", "group-1", "", "1"), "x"),
        (("A", "group-5", "1", "1"), "group"),
        (("", "group-1", "1", "1"), "record_id"),
    ],
    ids=[
        "y_text",
        "y_negative",
        "y_nan",
        "x_inf",
        "x_missing",
        "bad_group",
        "empty_id",
    ],
)
def test_invalid_rows_are_rejected_with_reason(row, reason_part):
    result = clean_table(raw_rows([row]))
    assert result.clean.empty
    assert len(result.rejected) == 1
    assert reason_part in result.rejected.loc[0, "reason"]


@pytest.mark.parametrize("date", ["2026-02-30", "2026-10-1", "19.10.2026", ""])
def test_invalid_date_is_rejected(date):
    raw = raw_rows([("A", "group-1", "1", "1")])
    raw.loc[0, "observed_at"] = date
    result = clean_table(raw)
    assert result.clean.empty
    assert "observed_at" in result.rejected.loc[0, "reason"]


def test_zero_is_known_value():
    result = clean_table(raw_rows([("A", "group-1", "0", "0")]))
    assert result.clean.loc[0, "y"] == 0
    assert result.quality["missing_y_count"] == 0


def test_duplicate_id_keeps_first_valid_record():
    raw = raw_rows(
        [
            ("A", "group-1", "1", "abc"),  # непридатний — не вважається першою появою
            ("A", "group-1", "2", "20"),
            ("B", "group-2", "3", "30"),
            ("A", "group-3", "4", "40"),
        ]
    )
    raw.loc[3, "source_file"] = "page_2.html"
    result = clean_table(raw)
    assert result.clean["record_id"].tolist() == ["A", "B"]
    first = result.clean.iloc[0]
    assert (first["source_file"], first["card_index"], first["x"]) == (
        "page_1.html",
        2,
        2.0,
    )
    assert result.quality == {
        "raw_count": 4,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 2,
        "missing_y_count": 0,
    }


def test_rejected_has_headers_when_empty():
    result = clean_table(raw_rows([("A", "group-1", "1", "1")]))
    assert result.rejected.empty
    assert "reason" in result.rejected.columns


# --- Контрольний приклад розділу 6.2 -----------------------------------------


@pytest.fixture
def control_raw():
    return raw_rows(
        [
            ("C-1", "group-1", "1", "10"),
            ("C-2", "group-1", "2", ""),
            ("C-3", "group-1", "3", "30"),
        ]
    )


def test_control_example_group_summary(control_raw):
    clean = clean_table(control_raw).clean
    summary = summarize_groups(clean, threshold=30)
    assert summary.to_dict("records") == [
        {
            "group": "group-1",
            "rows": 3,
            "known_y": 2,
            "missing_y": 1,
            "mean_y": pytest.approx(20.0),
            "median_y": pytest.approx(20.0),
            "above_count": 1,
        }
    ]


def test_control_example_summary_json(control_raw):
    result = analyze(control_raw, variant=1, threshold=30)
    assert result.summary == {
        "variant": 1,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {"mean_y": pytest.approx(20.0), "std_y": pytest.approx(10.0)},
        "correlation": {
            "overall": {"pairs": 2, "r": None, "status": "insufficient_data"},
            "by_group": {
                "group-1": {"pairs": 2, "r": None, "status": "insufficient_data"}
            },
        },
    }
    json.dumps(result.summary, allow_nan=False)


@pytest.mark.parametrize(("threshold", "above"), [(29.99, 1), (30, 1), (30.01, 0)])
def test_threshold_boundary(control_raw, threshold, above):
    clean = clean_table(control_raw).clean
    assert summarize_groups(clean, threshold).loc[0, "above_count"] == above


# --- NumPy та кореляція ----------------------------------------------------


def test_numpy_summary_example():
    clean = pd.DataFrame({"y": [2.0, 4.0, 6.0, 8.0]})
    assert numpy_summary(clean) == {"mean_y": 5.0, "std_y": pytest.approx(2.2360679775)}


def test_numpy_summary_without_known_y():
    assert numpy_summary(pd.DataFrame({"y": [np.nan, np.nan]})) == {
        "mean_y": None,
        "std_y": None,
    }


def test_group_without_known_y_has_empty_mean():
    clean = clean_table(
        raw_rows([("A", "group-2", "1", ""), ("B", "group-2", "2", "—")])
    ).clean
    row = summarize_groups(clean, threshold=1).iloc[0]
    assert pd.isna(row["mean_y"]) and pd.isna(row["median_y"])
    assert row["above_count"] == 0


def test_perfect_negative_correlation():
    result = correlation(pd.Series([1.0, 2.0, 3.0]), pd.Series([3.0, 2.0, 1.0]))
    assert result["status"] == "ok"
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1.0)


def test_constant_input():
    result = correlation(pd.Series([100.0] * 4), pd.Series([1.0, 2.0, 3.0, 4.0]))
    assert result == {"pairs": 4, "r": None, "status": "constant_input"}


def test_pairs_are_taken_from_same_rows():
    x = pd.Series([1.0, np.nan, 3.0, 4.0])
    y = pd.Series([1.0, 2.0, np.nan, 4.0])
    assert correlation(x, y) == {"pairs": 2, "r": None, "status": "insufficient_data"}


def test_no_valid_rows_raises():
    with pytest.raises(NoValidRowsError):
        analyze(raw_rows([("A", "group-1", "-1", "1")]), variant=10, threshold=20)


# --- Повний запуск на даних варіанта 10 (розділ 6.1) -------------------------


def test_full_run_control_counts(tmp_path, capsys):
    out = tmp_path / "run_01"
    code = cli.main(["--input-dir", str(DATA_DIR), "--output-dir", str(out)])
    assert code == 0
    assert sorted(p.name for p in out.iterdir()) == sorted(cli.OUTPUT_FILES)
    assert "Результати збережено" in capsys.readouterr().out

    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["variant"] == 10
    assert summary["threshold"] == 20
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["by_group"]["group-4"]["status"] == "constant_input"

    groups = pd.read_csv(out / "group_summary.csv")
    assert groups["rows"].tolist() == [9, 9, 8, 8]
    assert groups["known_y"].tolist() == [8, 8, 8, 8]

    clean = pd.read_csv(out / "clean.csv", keep_default_na=False)
    assert (clean["y"] == "").sum() == 2
    assert clean["observed_at"].str.fullmatch(r"\d{4}-\d{2}-\d{2}").all()


def test_non_empty_output_dir_is_refused(tmp_path, capsys):
    (tmp_path / "old.txt").write_text("старий результат", encoding="utf-8")
    code = cli.main(["--input-dir", str(DATA_DIR), "--output-dir", str(tmp_path)])
    assert code == 1
    assert "непорожній" in capsys.readouterr().err
    assert [p.name for p in tmp_path.iterdir()] == ["old.txt"]


def test_missing_input_file(tmp_path, capsys):
    (tmp_path / "page_1.html").write_text(page(card()), encoding="utf-8")
    code = cli.main(
        ["--input-dir", str(tmp_path), "--output-dir", str(tmp_path / "out")]
    )
    err = capsys.readouterr().err
    assert code == 1
    assert "page_2.html" in err
    assert "Traceback" not in err
    assert not (tmp_path / "out").exists()


def test_invalid_utf8(tmp_path, capsys):
    (tmp_path / "page_1.html").write_bytes(b"\xff\xfe\xfa")
    (tmp_path / "page_2.html").write_text(page(card()), encoding="utf-8")
    code = cli.main(
        ["--input-dir", str(tmp_path), "--output-dir", str(tmp_path / "out")]
    )
    assert code == 1
    assert "UTF-8" in capsys.readouterr().err


def test_bad_structure_in_cli(tmp_path, capsys):
    for name in ("page_1.html", "page_2.html"):
        (tmp_path / name).write_text(
            "<html><body>немає даних</body></html>", encoding="utf-8"
        )
    code = cli.main(
        ["--input-dir", str(tmp_path), "--output-dir", str(tmp_path / "out")]
    )
    assert code == 1
    assert "структура сторінки" in capsys.readouterr().err
