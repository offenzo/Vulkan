import pytest

from core.models import Confidence, Evidence, Finding, Severity, Status
from core.scorer import (RiskFactors, calculate_score, most_vulnerable_target, overall_score,
                         severity_for, summarize)


def f(score, cause="a", target="/", confidence=Confidence.HIGH, status=Status.CONFIRMED):
    return Finding("X", "t", "d", "https://e.com/", target, severity_for(score), score, confidence,
                   status, Evidence("e"), "r", cause)


@pytest.mark.parametrize("score,severity", [
    (0, Severity.INFORMATIONAL), (0.9, Severity.INFORMATIONAL), (1.0, Severity.LOW), (3.9, Severity.LOW),
    (4.0, Severity.MEDIUM), (6.9, Severity.MEDIUM), (7.0, Severity.HIGH), (8.9, Severity.HIGH),
    (9.0, Severity.CRITICAL), (10, Severity.CRITICAL)])
def test_severity(score, severity):
    assert severity_for(score) is severity


def test_confidence_and_status_affect_score():
    factors = RiskFactors(8, 1, 1)
    high = calculate_score(factors, Confidence.HIGH, Status.CONFIRMED)
    assert calculate_score(factors, Confidence.MEDIUM, Status.POTENTIAL) < high
    assert calculate_score(factors, Confidence.LOW, Status.POTENTIAL) <= 3.9
    assert calculate_score(factors, Confidence.HIGH, Status.INFORMATIONAL) <= 0.9
    assert calculate_score(factors, Confidence.HIGH, Status.NOT_VULNERABLE) == 0


def test_low_confidence_cannot_be_confirmed():
    with pytest.raises(ValueError):
        f(2, confidence=Confidence.LOW)


def test_quantity_does_not_raise_band():
    assert overall_score([f(3.5, str(i)) for i in range(30)]) == 3.9


def test_duplicates_same_cause():
    assert overall_score([f(5, "a"), f(5, "a")]) == overall_score([f(5, "a")]) == 5
    assert overall_score([f(5, "a"), f(5, "b")]) > 5


def test_most_vulnerable_target():
    found, _ = most_vulnerable_target([f(5, "a", "/x"), f(4, "b", "/y"), f(4, "c", "/y")])
    assert found["target"] == "/x"


@pytest.mark.parametrize("findings", [
    [], [f(3.0)], [f(3.9, confidence=Confidence.LOW, status=Status.POTENTIAL)],
    [f(5, "a", "/x"), f(5, "b", "/y")]])
def test_no_target_without_basis(findings):
    target, reason = most_vulnerable_target(findings)
    assert target is None and reason


def test_empty():
    assert overall_score([]) == 0
    assert summarize([])["total_findings"] == 0


@pytest.mark.parametrize("risk", ["script", "html_body", "event_attr", "attr_double", "comment"])
def test_reflection_scores(risk):
    from core.scorer import reflection_factors

    def score(status, confidence, csp=False):
        return calculate_score(reflection_factors(risk, status, 1.0, csp), confidence, status)

    potential = score(Status.POTENTIAL, Confidence.MEDIUM)
    assert 4.0 <= potential < 9.0
    assert score(Status.POTENTIAL, Confidence.MEDIUM, True) < potential
    assert score(Status.POTENTIAL, Confidence.LOW) <= 3.9
    assert score(Status.INFORMATIONAL, Confidence.MEDIUM) <= 0.9
    assert score(Status.NOT_VULNERABLE, Confidence.MEDIUM) == 0
