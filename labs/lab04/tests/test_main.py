"""Тести CLI: локальний режим, коди завершення, stdout/stderr."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import main as cli
from labs.lab04.tests.conftest import SAMPLE_CVE, SAMPLE_PATH


@pytest.fixture
def no_network(monkeypatch):
    """Падає, якщо CLI спробує звернутися до клієнта NVD."""
    fake = Mock(side_effect=AssertionError("мережевий запит у локальному режимі"))
    monkeypatch.setattr(cli.api_client, "fetch_response", fake)
    return fake


def run(argv, capsys):
    code = cli.main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_local_run_prints_report(capsys, no_network):
    code, out, err = run(["--cve", SAMPLE_CVE, "--input", str(SAMPLE_PATH)], capsys)
    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["decision"] == "other"
    assert report["variant"] == 10
    assert report["observed"] == "NONE"
    assert report["rule"] == {
        "threshold": 6.0,
        "field": "privilegesRequired",
        "expected": "LOW",
    }
    no_network.assert_not_called()


def test_local_run_keeps_non_ascii(tmp_path, capsys, no_network):
    data = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    data["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "en", "value": "Тест — опис"}
    ]
    path = tmp_path / "nvd.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    code, out, _ = run(["--cve", SAMPLE_CVE, "--input", str(path)], capsys)
    assert code == 0
    assert "Тест — опис" in out


def test_local_not_found_returns_zero(tmp_path, capsys, no_network):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    code, out, err = run(["--cve", SAMPLE_CVE, "--input", str(path)], capsys)
    assert code == 0
    assert json.loads(out)["decision"] == "not_found"
    assert err == ""


def test_missing_file(tmp_path, capsys, no_network):
    code, out, err = run(
        ["--cve", SAMPLE_CVE, "--input", str(tmp_path / "nope.json")], capsys
    )
    assert code == 1
    assert out == ""
    assert "не знайдено" in err
    assert "Traceback" not in err


def test_invalid_json_file(tmp_path, capsys, no_network):
    path = tmp_path / "broken.json"
    path.write_text("{broken", encoding="utf-8")
    code, out, err = run(["--cve", SAMPLE_CVE, "--input", str(path)], capsys)
    assert code == 1
    assert out == ""
    assert "некоректний JSON" in err


def test_invalid_structure_in_file(tmp_path, capsys, no_network):
    path = tmp_path / "bad.json"
    path.write_text('{"vulnerabilities": "oops"}', encoding="utf-8")
    code, out, err = run(["--cve", SAMPLE_CVE, "--input", str(path)], capsys)
    assert code == 1
    assert out == ""
    assert "некоректні дані" in err


def test_cve_mismatch_in_file(capsys, no_network):
    code, out, err = run(
        ["--cve", "CVE-2021-44228", "--input", str(SAMPLE_PATH)], capsys
    )
    assert code == 1
    assert out == ""
    assert "cve.id" in err


@pytest.mark.parametrize(
    "cve",
    [
        "cve-2099-10001",
        "CVE-99-10001",
        "CVE-2099-123",
        "CVE-2099-10001 ",
        "XCVE-2099-10001",
    ],
)
def test_invalid_cve_argument_exits_with_2(cve, capsys):
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--cve", cve, "--input", str(SAMPLE_PATH)])
    assert exc_info.value.code == 2
    assert "CVE" in capsys.readouterr().err


def test_missing_cve_argument_exits_with_2(capsys):
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--input", str(SAMPLE_PATH)])
    assert exc_info.value.code == 2


@pytest.mark.parametrize("variant", [0, 16, True, "10", 10.5, None])
def test_invalid_variant_number_returns_2(monkeypatch, capsys, variant):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", variant)
    code, out, err = run(["--cve", SAMPLE_CVE, "--input", str(SAMPLE_PATH)], capsys)
    assert code == 2
    assert out == ""
    assert "VARIANT_NUMBER" in err


def test_other_variant_via_monkeypatch(monkeypatch, capsys):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", 1)
    code, out, _ = run(["--cve", SAMPLE_CVE, "--input", str(SAMPLE_PATH)], capsys)
    assert code == 0
    assert json.loads(out)["decision"] == "review"


# --- Мережевий режим: підміна функції клієнта (перевірка взаємодії модулів) ---


def test_remote_mode_uses_client(monkeypatch, capsys):
    payload = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    fake = Mock(return_value=payload)
    monkeypatch.setattr(cli.api_client, "fetch_response", fake)
    code, out, _ = run(["--cve", SAMPLE_CVE], capsys)
    assert code == 0
    assert json.loads(out)["decision"] == "other"
    fake.assert_called_once_with(SAMPLE_CVE)


def _http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError("secret body", response=response)


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (requests.exceptions.ConnectTimeout("t"), "таймаут"),
        (requests.exceptions.ReadTimeout("t"), "таймаут"),
        (requests.exceptions.ConnectionError("c"), "з'єднатися"),
        (_http_error(404), "статус 404"),
        (_http_error(503), "статус 503"),
        (requests.exceptions.JSONDecodeError("Invalid JSON", "{", 1), "JSON"),
    ],
    ids=[
        "connect_timeout",
        "read_timeout",
        "connection",
        "http_404",
        "http_503",
        "bad_json",
    ],
)
def test_remote_errors_return_1(monkeypatch, capsys, error, message):
    monkeypatch.setattr(cli.api_client, "fetch_response", Mock(side_effect=error))
    code, out, err = run(["--cve", SAMPLE_CVE], capsys)
    assert code == 1
    assert out == ""
    assert message in err
    assert "secret body" not in err
    assert "Traceback" not in err


def test_remote_redirect_status_returns_1(monkeypatch, capsys):
    error = cli.api_client.UnexpectedStatusError(302)
    monkeypatch.setattr(cli.api_client, "fetch_response", Mock(side_effect=error))
    code, out, err = run(["--cve", SAMPLE_CVE], capsys)
    assert code == 1
    assert out == ""
    assert "302" in err


def test_remote_http_error_through_real_client(monkeypatch, capsys):
    """Інтеграція CLI + справжній клієнт: підміняється лише requests.get."""
    monkeypatch.setenv("NVD_API_KEY", "fake-secret-key")
    response = Mock(spec=requests.Response)
    response.status_code = 403
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "403", response=response
    )
    monkeypatch.setattr(cli.api_client.requests, "get", Mock(return_value=response))
    code, out, err = run(["--cve", SAMPLE_CVE], capsys)
    assert code == 1
    assert "403" in err
    assert "fake-secret-key" not in out + err
