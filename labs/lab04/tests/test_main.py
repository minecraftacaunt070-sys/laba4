"""Тести командного інтерфейсу (інтеграційні, без мережі)."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

CVE_ID = "CVE-2099-10001"


@pytest.fixture
def no_network(monkeypatch):
    """Будь-яке звернення до клієнта NVD провалює тест."""
    fake = Mock(side_effect=AssertionError("мережевий запит у локальному режимі"))
    monkeypatch.setattr(main.api_client, "fetch_response", fake)
    return fake


@pytest.mark.parametrize("variant, decision", [(1, "review"), (8, "other")])
def test_local_run_builds_report(
    monkeypatch, capsys, sample_path, no_network, variant, decision
):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    code = main.main(["--cve", CVE_ID, "--input", str(sample_path)])
    out, err = capsys.readouterr()
    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["cve_id"] == CVE_ID
    assert report["variant"] == variant
    assert report["decision"] == decision
    no_network.assert_not_called()


def test_output_keeps_non_ascii(monkeypatch, capsys, tmp_path, payload, no_network):
    payload["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "en", "value": "Тест"}
    ]
    path = tmp_path / "nvd.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(main, "VARIANT_NUMBER", 1)
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert '"Тест"' in capsys.readouterr().out


def test_missing_file(capsys, tmp_path, no_network):
    code = main.main(["--cve", CVE_ID, "--input", str(tmp_path / "missing.json")])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "файл не знайдено" in err
    assert "Traceback" not in err


@pytest.mark.parametrize(
    "content", [b"{not json", b"\xff\xfe\x00bad"], ids=["bad_json", "not_utf8"]
)
def test_broken_file(capsys, tmp_path, no_network, content):
    path = tmp_path / "broken.json"
    path.write_bytes(content)
    code = main.main(["--cve", CVE_ID, "--input", str(path)])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert err.startswith("Помилка:")


def test_data_error_exit_1(capsys, tmp_path, no_network):
    path = tmp_path / "wrong.json"
    path.write_text('{"vulnerabilities": "oops"}', encoding="utf-8")
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "некоректні дані" in err


def test_id_mismatch_exit_1(capsys, sample_path, no_network):
    assert main.main(["--cve", "CVE-2021-44228", "--input", str(sample_path)]) == 1
    assert "cve.id" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--cve", "cve-2021-44228"],
        ["--cve", "CVE-21-44228"],
        ["--cve", "CVE-2021-123"],
        ["--cve", "CVE-2021-44228x"],
        ["--cve", " CVE-2021-44228"],
    ],
)
def test_bad_arguments_exit_2(capsys, argv):
    with pytest.raises(SystemExit) as info:
        main.main(argv)
    assert info.value.code == 2
    assert capsys.readouterr().err


@pytest.mark.parametrize("variant", [0, 16, True, "1", 1.5, None])
def test_bad_variant_exit_2(monkeypatch, capsys, sample_path, no_network, variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    assert main.main(["--cve", CVE_ID, "--input", str(sample_path)]) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert "VARIANT_NUMBER" in err


def test_network_mode_calls_client(monkeypatch, capsys, payload):
    fake = Mock(return_value=payload)
    monkeypatch.setattr(main.api_client, "fetch_response", fake)
    monkeypatch.setattr(main, "VARIANT_NUMBER", 1)
    assert main.main(["--cve", CVE_ID]) == 0
    fake.assert_called_once_with(CVE_ID)
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


def test_network_not_found_is_success(monkeypatch, capsys):
    monkeypatch.setattr(
        main.api_client, "fetch_response", Mock(return_value={"vulnerabilities": []})
    )
    assert main.main(["--cve", "CVE-2021-0000"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


@pytest.mark.parametrize(
    "error, text",
    [
        (requests.exceptions.ConnectTimeout(), "час очікування"),
        (requests.exceptions.ReadTimeout(), "час очікування"),
        (requests.exceptions.ConnectionError(), "з'єднатися"),
        (api_client.UnexpectedStatusError(301), "301"),
        (requests.exceptions.JSONDecodeError("Invalid JSON", "{", 1), "JSON"),
    ],
)
def test_network_errors_exit_1(monkeypatch, capsys, error, text):
    monkeypatch.setattr(main.api_client, "fetch_response", Mock(side_effect=error))
    assert main.main(["--cve", CVE_ID]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert text in err
    assert "Traceback" not in err


def test_http_404_through_real_client_hides_secrets(monkeypatch, capsys):
    """404 — це помилка HTTP, а не порожній результат; ключ і тіло не виводяться."""
    monkeypatch.setenv("NVD_API_KEY", "fake-secret-key")
    response = Mock(spec=requests.Response)
    response.status_code = 404
    response.text = "server body with details"
    response.raise_for_status.side_effect = requests.HTTPError(
        "404 Client Error for url with fake-secret-key", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    assert main.main(["--cve", CVE_ID]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "404" in err
    assert "fake-secret-key" not in out + err
    assert "server body" not in err
    assert "not_found" not in out + err
