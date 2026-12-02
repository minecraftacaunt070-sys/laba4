import math
from typing import Any

# варіант -> (поріг, поле cvssData, очікуване значення)
RULES: dict[int, tuple[float, str, str]] = {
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

REJECTED = "Rejected"


def _require(condition: bool, message: str) -> None:
    """Порушення контракту відповіді NVD -> ValueError (помилка даних, а не коду)."""
    if not condition:
        raise ValueError(message)


def _optional_string(container: dict[str, Any], key: str, where: str) -> str | None:
    """Відсутнє поле -> None; наявне має бути непорожнім рядком."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}.{key} має бути непорожнім рядком")
    return value


def _is_valid_score(value: object) -> bool:
    """Скінченне число 0–10, не bool і не рядок."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and 0 <= value <= 10


def _pick_description(cve: dict[str, Any]) -> str | None:
    """Перший непорожній англійський опис або None."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    _require(isinstance(descriptions, list), "cve.descriptions має бути списком")
    chosen = None
    for item in descriptions:
        _require(
            isinstance(item, dict)
            and isinstance(item.get("lang"), str)
            and isinstance(item.get("value"), str),
            "елементи cve.descriptions мають містити рядки lang і value",
        )
        if chosen is None and item["lang"] == "en" and item["value"].strip():
            chosen = item["value"]
    return chosen


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Вибирає першу оцінку Primary або першу оцінку v3.1; None, якщо оцінок немає."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    _require(isinstance(metrics, dict), "cve.metrics має бути словником")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    _require(isinstance(items, list), "metrics.cvssMetricV31 має бути списком")
    if not items:
        return None
    _require(
        all(isinstance(item, dict) for item in items),
        "елементи cvssMetricV31 мають бути словниками",
    )
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def extract_record(payload: object, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None (не знайдено).

    Формат запису (усі ключі присутні завжди):
        vuln_status:  str | None   — vulnStatus
        description:  str | None   — перший непорожній англійський опис
        score:        int | float | None — baseScore вибраної оцінки v3.1
        score_source: str | None   — source вибраної оцінки
        cvss_version: str | None   — cvssData.version ("3.1")
        vector:       str | None   — cvssData.vectorString
        cvss_data:    dict | None  — копія cvssData вибраної оцінки;
                                     None, якщо оцінку не аналізували або її немає

    Для статусу Rejected і відсутнього статусу оцінки не аналізуються.
    Порушення контракту -> ValueError. payload не змінюється.
    """
    _require(isinstance(payload, dict), "відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities")
    _require(isinstance(vulnerabilities, list), "поле vulnerabilities має бути списком")
    if len(vulnerabilities) == 0:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError("для точного cveId очікується не більше одного запису")

    item = vulnerabilities[0]
    _require(
        isinstance(item, dict) and isinstance(item.get("cve"), dict),
        "елемент vulnerabilities має містити словник cve",
    )
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("cve.id не збігається із запитаним ідентифікатором")

    record: dict[str, Any] = {
        "vuln_status": _optional_string(cve, "vulnStatus", "cve"),
        "description": _pick_description(cve),
        "score": None,
        "score_source": None,
        "cvss_version": None,
        "vector": None,
        "cvss_data": None,
    }
    if record["vuln_status"] is None or record["vuln_status"] == REJECTED:
        return record

    metric = _select_metric(cve)
    if metric is None:
        return record

    cvss_data = metric.get("cvssData")
    _require(isinstance(cvss_data, dict), "cvssData має бути словником")
    _require(
        _is_valid_score(cvss_data.get("baseScore")),
        "baseScore має бути скінченним числом від 0 до 10",
    )
    version = _optional_string(cvss_data, "version", "cvssData")
    if version is not None and version != "3.1":
        raise ValueError('cvssData.version має дорівнювати "3.1"')

    record["score"] = cvss_data["baseScore"]
    record["score_source"] = _optional_string(metric, "source", "cvssMetricV31")
    record["cvss_version"] = version
    record["vector"] = _optional_string(cvss_data, "vectorString", "cvssData")
    record["cvss_data"] = dict(cvss_data)
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта до запису та повертає словник звіту."""
    if type(variant) is not int or variant not in RULES:
        raise ValueError("номер варіанта має бути цілим числом від 1 до 15")
    threshold, field, expected = RULES[variant]

    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]
    if record["vuln_status"] == REJECTED:
        report["decision"] = "rejected"
        return report
    if record["vuln_status"] is None or record["cvss_data"] is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = record["cvss_version"]
    report["score"] = record["score"]
    report["score_source"] = record["score_source"]
    report["vector"] = record["vector"]

    cvss_data = record["cvss_data"]
    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss_data[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"cvssData.{field} має недопустиме значення")

    report["observed"] = observed
    if record["score"] >= threshold and observed == expected:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
