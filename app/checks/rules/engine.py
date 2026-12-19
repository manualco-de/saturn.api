from app.checks.base import Check
from app.checks.definitions import RuleDefinition
from app.checks.rules.header import HeaderRuleCheck

RULE_TYPES = {
    "header": HeaderRuleCheck,
}


def build_rule_check(key: str, definition: RuleDefinition) -> Check:
    return RULE_TYPES[definition.type](key, definition)  # type: ignore[arg-type]
