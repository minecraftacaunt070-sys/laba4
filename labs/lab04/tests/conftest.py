"""Спільні фікстури: ізоляція від мережі та синтетична відповідь NVD."""

import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_path() -> Path:
    return SAMPLE_PATH


@pytest.fixture
def payload() -> dict:
    """Нова копія синтетичної відповіді для кожного тесту."""
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


def cvss(payload: dict) -> dict:
    """cvssData першої оцінки v3.1 у синтетичній відповіді."""
    return payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]


def cve(payload: dict) -> dict:
    return payload["vulnerabilities"][0]["cve"]
