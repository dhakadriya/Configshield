import pytest

from configshield.collectors.base import Collection
from configshield.engine import FAIL, PASS, UNABLE, check, evaluate
from configshield.policies import Rule, load_rules
from configshield import risk


def rule(op, expected=None, fact="x"):
    return Rule(id="T-1", title="t", asset_type="linux", fact=fact, operator=op, severity="high", expected=expected)


@pytest.mark.parametrize("op,expected,value,ok", [
    ("equals", "no", "No", True),
    ("equals", "no", "yes", False),
    ("equals", True, True, True),
    ("not_equals", "yes", "no", True),
    ("in", ["redirect", "no_http"], "redirect", True),
    ("in", ["redirect", "no_http"], "plaintext_served", False),
    ("present", None, "max-age=1", True),
    ("present", None, None, False),
    ("absent", None, None, True),
    ("absent", None, "PHP/8", False),
    ("empty", None, [], True),
    ("empty", None, ["/tmp/x"], False),
    ("gte", 30, 45, True),
    ("gte", 30, 10, False),
    ("lte", 4, 6, False),
    ("regex", r"^TLSv1\.[23]$", "TLSv1.3", True),
    ("mode_at_most", "644", "644", True),
    ("mode_at_most", "644", "600", True),
    ("mode_at_most", "644", "666", False),
    ("mode_at_most", "640", "644", False),
])
def test_operators(op, expected, value, ok):
    assert check(rule(op, expected), value) is ok


def test_missing_fact_is_unable_not_fail():
    c = Collection()
    c.missing("x", "permission denied")
    r = evaluate(rule("equals", "no"), c)
    assert r.status == UNABLE and "permission denied" in r.message


def test_pass_and_fail_record_observed_and_expected():
    c = Collection()
    c.set("x", "yes", "cmd:sshd_config")
    r = evaluate(rule("equals", "no"), c)
    assert (r.status, r.observed, r.expected, r.source) == (FAIL, "yes", "no", "cmd:sshd_config")
    c.set("x", "no", "cmd:sshd_config")
    assert evaluate(rule("equals", "no"), c).status == PASS


def test_builtin_rules_are_valid_and_unique():
    rules = load_rules()
    assert len(rules) >= 40
    assert len({r.id for r in rules}) == len(rules)
    for r in rules:
        assert r.remediation and r.impact and r.references, r.id


def test_risk_formula_is_transparent():
    out = risk.score("critical", "internet", "network", "critical", 1.0)
    assert out["score"] == 100.0 and out["level"] == "critical"
    out = risk.score("low", "internal", "local", "low", 0.5)
    # 0.4*25 + 0.25*(55*0.6) + 0.2*25 + 0.15*50
    assert out["score"] == round(10 + 0.25 * 33 + 5 + 7.5, 1)
    assert set(out["factors"]) == {"severity", "exposure", "importance", "confidence"}
