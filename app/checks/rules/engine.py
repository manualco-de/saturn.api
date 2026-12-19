from collections.abc import Callable
from typing import Any

from app.checks.base import Check
from app.checks.definitions import RuleDefinition
from app.checks.rules.body import BodyRuleCheck
from app.checks.rules.cookie import CookieRuleCheck
from app.checks.rules.dns import DnsRuleCheck
from app.checks.rules.header import HeaderRuleCheck

RULE_TYPES: dict[str, Callable[[str, Any], Check]] = {
    "body": BodyRuleCheck,
    "cookie": CookieRuleCheck,
    "dns": DnsRuleCheck,
    "header": HeaderRuleCheck,
}


def build_rule_check(key: str, definition: RuleDefinition) -> Check:
    return RULE_TYPES[definition.type](key, definition)
