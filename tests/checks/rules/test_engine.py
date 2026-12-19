from app.checks.definitions import HeaderRule
from app.checks.rules.engine import RULE_TYPES, build_rule_check
from app.checks.rules.header import HeaderRuleCheck


def test_build_rule_check_uses_the_class_registered_for_the_type() -> None:
    rule = HeaderRule(type="header", name="X-Frame-Options", expect="present")

    check = build_rule_check("missing-x-frame-options", rule)

    assert isinstance(check, HeaderRuleCheck)
    assert check.key == "missing-x-frame-options"


def test_every_rule_type_has_a_class() -> None:
    assert set(RULE_TYPES) == {"header", "cookie", "body", "dns"}
