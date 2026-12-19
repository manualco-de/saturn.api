from app.checks.definitions import DnsRule
from app.checks.rules.dns import DnsRuleCheck, registrable_domain
from tests.fakes.scan import make_context

DMARC = DnsRule(
    type="dns", name="_dmarc.{domain}", record_type="TXT", expect="matches", pattern=r"^v=DMARC1"
)
CAA = DnsRule(type="dns", name="{domain}", record_type="CAA", expect="present")


def test_registrable_domain_handles_multi_part_suffixes() -> None:
    assert registrable_domain("www.example.co.uk") == "example.co.uk"
    assert registrable_domain("app.example.com") == "example.com"


def test_registrable_domain_of_an_unknown_suffix_is_the_hostname() -> None:
    assert registrable_domain("localhost") == "localhost"


async def test_missing_record_gives_evidence_found_none() -> None:
    evidence = await DnsRuleCheck("missing-dmarc", DMARC).run(make_context())

    assert evidence == [{"record": "_dmarc.example.com TXT", "found": "none"}]


async def test_matching_record_gives_no_evidence() -> None:
    context = make_context(dns_answers={("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"]})

    assert await DnsRuleCheck("missing-dmarc", DMARC).run(context) == []


async def test_non_matching_record_shows_the_found_value() -> None:
    context = make_context(dns_answers={("_dmarc.example.com", "TXT"): ["oops", "other"]})

    evidence = await DnsRuleCheck("missing-dmarc", DMARC).run(context)

    assert evidence == [{"record": "_dmarc.example.com TXT", "found": "oops | other"}]


async def test_found_value_is_cut_to_200_characters() -> None:
    context = make_context(dns_answers={("_dmarc.example.com", "TXT"): ["x" * 500]})

    evidence = await DnsRuleCheck("missing-dmarc", DMARC).run(context)

    assert len(evidence[0]["found"]) == 200


async def test_present_gives_evidence_only_when_no_record_exists() -> None:
    check = DnsRuleCheck("missing-caa", CAA)

    assert await check.run(make_context()) == [{"record": "example.com CAA", "found": "none"}]
    with_caa = make_context(dns_answers={("example.com", "CAA"): ['0 issue "ca"']})
    assert await check.run(with_caa) == []


async def test_name_uses_the_registrable_domain_and_the_hostname() -> None:
    rule = DnsRule(type="dns", name="{hostname}", record_type="MX", expect="present")
    context = make_context(hostname="www.example.co.uk")

    evidence = await DnsRuleCheck("mx", rule).run(context)

    assert evidence[0]["record"] == "www.example.co.uk MX"
