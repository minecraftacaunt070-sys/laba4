"""Модульні тести перевірки даних і правила варіанта."""

import copy
import math

import pytest

from labs.lab04 import analysis
from labs.lab04.tests.conftest import cve, cvss

CVE_ID = "CVE-2099-10001"

# Правила з методички, записані явно (не беруться з analysis.RULES):
# варіант: (поріг, поле, значення для review, інше допустиме значення)
VARIANTS = {
    1: (7.0, "attackVector", "NETWORK", "LOCAL"),
    2: (8.0, "attackComplexity", "LOW", "HIGH"),
    3: (7.0, "privilegesRequired", "NONE", "HIGH"),
    4: (8.0, "userInteraction", "NONE", "REQUIRED"),
    5: (7.0, "confidentialityImpact", "HIGH", "LOW"),
    6: (7.0, "integrityImpact", "HIGH", "NONE"),
    7: (7.0, "availabilityImpact", "HIGH", "LOW"),
    8: (9.0, "scope", "CHANGED", "UNCHANGED"),
    9: (5.0, "attackVector", "LOCAL", "NETWORK"),
    10: (6.0, "privilegesRequired", "LOW", "NONE"),
    11: (6.0, "userInteraction", "REQUIRED", "NONE"),
    12: (6.0, "confidentialityImpact", "LOW", "HIGH"),
    13: (6.0, "integrityImpact", "LOW", "HIGH"),
    14: (6.0, "availabilityImpact", "LOW", "NONE"),
    15: (8.0, "attackComplexity", "HIGH", "LOW"),
}


def report_for(payload: dict, variant: int = 1) -> dict:
    return analysis.build_report(
        analysis.extract_record(payload, CVE_ID), CVE_ID, variant
    )


# --- синтетичний файл: 1–7 review, 8–15 other ---------------------------------


@pytest.mark.parametrize(
    "variant, expected",
    [(v, "review") for v in range(1, 8)] + [(v, "other") for v in range(8, 16)],
)
def test_sample_decision_by_variant(payload, variant, expected):
    assert report_for(payload, variant)["decision"] == expected


def test_sample_full_report_variant_1(payload):
    assert report_for(payload, 1) == {
        "cve_id": "CVE-2099-10001",
        "variant": 1,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
        "observed": "NETWORK",
        "decision": "review",
    }


# --- межа порога (змінюється лише baseScore) ------------------------------------


@pytest.mark.parametrize("variant", sorted(VARIANTS))
@pytest.mark.parametrize(
    "delta, expected",
    [(-0.1, "other"), (0.0, "review"), (0.1, "review")],
    ids=["below", "equal", "above"],
)
def test_threshold_boundary(payload, variant, delta, expected):
    threshold, field, match, _ = VARIANTS[variant]
    cvss(payload)[field] = match
    cvss(payload)["baseScore"] = round(threshold + delta, 1)
    report = report_for(payload, variant)
    assert report["rule"] == {"threshold": threshold, "field": field, "expected": match}
    assert report["observed"] == match
    assert report["decision"] == expected


@pytest.mark.parametrize("variant", sorted(VARIANTS))
def test_mismatched_field_with_max_score_is_other(payload, variant):
    _, field, _, mismatch = VARIANTS[variant]
    cvss(payload)[field] = mismatch
    cvss(payload)["baseScore"] = 10.0
    report = report_for(payload, variant)
    assert report["observed"] == mismatch
    assert report["decision"] == "other"


# --- стани not_found / rejected / insufficient_data --------------------------


def test_not_found_has_null_data():
    report = report_for({"vulnerabilities": []}, 3)
    assert report == {
        "cve_id": CVE_ID,
        "variant": 3,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_score(payload):
    cve(payload)["vulnStatus"] = "Rejected"
    report = report_for(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


def test_rejected_does_not_validate_scores(payload):
    cvss(payload)["baseScore"] = "broken"
    cve(payload)["vulnStatus"] = "Rejected"
    assert report_for(payload)["decision"] == "rejected"


def test_missing_status_is_insufficient(payload):
    del cve(payload)["vulnStatus"]
    report = report_for(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None
    assert report["observed"] is None


@pytest.mark.parametrize("case", ["no_metrics", "no_v31", "empty_v31"])
def test_missing_score_is_insufficient(payload, case):
    metrics = cve(payload)["metrics"]
    if case == "no_metrics":
        del cve(payload)["metrics"]
    elif case == "no_v31":
        del metrics["cvssMetricV31"]
        metrics["cvssMetricV2"] = [{"cvssData": {"baseScore": 10.0}}]
    else:
        metrics["cvssMetricV31"] = []
    report = report_for(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_variant_field_is_insufficient(payload):
    del cvss(payload)["attackVector"]
    report = report_for(payload, 1)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


# --- помилки даних -> ValueError -------------------------------------------------


@pytest.mark.parametrize("value", [None, "network", "SOMETIMES", 1, True])
def test_invalid_variant_field_raises(payload, value):
    cvss(payload)["attackVector"] = value
    with pytest.raises(ValueError):
        report_for(payload, 1)


@pytest.mark.parametrize("score", ["9.8", True, None, math.nan, math.inf, -0.1, 10.1])
def test_invalid_base_score_raises(payload, score):
    cvss(payload)["baseScore"] = score
    with pytest.raises(ValueError):
        report_for(payload)


@pytest.mark.parametrize("score, expected", [(0, "other"), (10, "review")])
def test_integer_scores_on_range_edges_are_valid(payload, score, expected):
    cvss(payload)["baseScore"] = score
    assert report_for(payload)["decision"] == expected


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: cve(p)["metrics"].update(cvssMetricV31=None),
        lambda p: cve(p)["metrics"].update(cvssMetricV31={}),
        lambda p: cve(p).update(metrics=None),
        lambda p: cve(p)["metrics"].update(cvssMetricV31=["text"]),
        lambda p: cve(p)["metrics"]["cvssMetricV31"][0].update(cvssData=None),
        lambda p: cvss(p).update(version="3.0"),
        lambda p: cvss(p).update(vectorString=""),
        lambda p: cve(p)["metrics"]["cvssMetricV31"][0].update(source=5),
        lambda p: cve(p).update(vulnStatus=""),
        lambda p: cve(p).update(descriptions="text"),
        lambda p: cve(p).update(descriptions=[{"lang": "en"}]),
        lambda p: cve(p).update(id="CVE-2099-99999"),
    ],
    ids=[
        "v31_null",
        "v31_dict",
        "metrics_null",
        "metric_not_dict",
        "cvssData_null",
        "version_3_0",
        "empty_vector",
        "source_not_str",
        "empty_status",
        "descriptions_str",
        "description_no_value",
        "id_mismatch",
    ],
)
def test_structure_errors_raise(payload, mutate):
    mutate(payload)
    with pytest.raises(ValueError):
        report_for(payload)


@pytest.mark.parametrize(
    "bad_payload",
    [
        [],
        None,
        {},
        {"vulnerabilities": {}},
        {"vulnerabilities": [1]},
        {"vulnerabilities": [{}]},
    ],
)
def test_bad_wrapper_raises(bad_payload):
    with pytest.raises(ValueError):
        analysis.extract_record(bad_payload, CVE_ID)


def test_two_records_raise(payload):
    payload["vulnerabilities"].append(copy.deepcopy(payload["vulnerabilities"][0]))
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE_ID)


@pytest.mark.parametrize("variant", [0, 16, True, "1", 1.0])
def test_invalid_variant_number_raises(payload, variant):
    record = analysis.extract_record(payload, CVE_ID)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, variant)


# --- вибір оцінки й опису ---------------------------------------------------------


def _metric(source: str, kind: str, score: float, vector: str) -> dict:
    return {
        "source": source,
        "type": kind,
        "cvssData": {"version": "3.1", "baseScore": score, "attackVector": vector},
    }


def test_primary_has_priority_over_earlier_secondary(payload):
    cve(payload)["metrics"]["cvssMetricV31"] = [
        _metric("secondary@example.org", "Secondary", 5.0, "LOCAL"),
        _metric("nvd@nist.gov", "Primary", 9.1, "NETWORK"),
    ]
    report = report_for(payload, 1)
    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 9.1
    assert report["observed"] == "NETWORK"
    assert report["decision"] == "review"


def test_first_metric_when_no_primary(payload):
    cve(payload)["metrics"]["cvssMetricV31"] = [
        _metric("first@example.org", "Secondary", 5.0, "LOCAL"),
        _metric("second@example.org", "Secondary", 9.1, "NETWORK"),
    ]
    report = report_for(payload, 1)
    assert report["score_source"] == "first@example.org"
    assert report["score"] == 5.0
    assert report["vector"] is None
    assert report["decision"] == "other"


def test_description_first_nonempty_english(payload):
    cve(payload)["descriptions"] = [
        {"lang": "es", "value": "Hola"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "Second English"},
    ]
    assert report_for(payload)["description"] == "Second English"


def test_no_english_description_is_null(payload):
    cve(payload)["descriptions"] = [{"lang": "es", "value": "Hola"}]
    assert report_for(payload)["description"] is None


def test_payload_is_not_modified(payload):
    original = copy.deepcopy(payload)
    report_for(payload)
    assert payload == original
