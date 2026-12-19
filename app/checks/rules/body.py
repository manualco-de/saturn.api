from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from app.checks.base import Evidence, ScanContext
from app.checks.definitions import BodyRule
from app.checks.evidence import mask_secret
from app.checks.rules import patterns
from app.core.config import get_settings

MAX_EVIDENCE_ITEMS = 5
NOT_FOUND = "(not found)"


class BodyRuleCheck:
    """Searches the homepage and same-host scripts for a pattern."""

    def __init__(self, key: str, definition: BodyRule) -> None:
        self.key = key
        self._rule = definition

    async def run(self, context: ScanContext) -> list[Evidence]:
        homepage = await context.fetch("/")
        pattern = self._rule.pattern.replace("{hostname}", _escape(context.hostname))
        matches = [
            (url, match)
            for url, text in await self._texts(context, homepage.url, homepage.text())
            for match in _matches(pattern, text)
        ]
        if self._rule.expect == "present":
            return [] if matches else [{"url": homepage.url, "match": NOT_FOUND}]
        return [
            {"url": url, "match": mask_secret(match) if self._rule.mask else match}
            for url, match in matches[:MAX_EVIDENCE_ITEMS]
        ]

    async def _texts(
        self, context: ScanContext, homepage_url: str, homepage_text: str
    ) -> list[tuple[str, str]]:
        texts: list[tuple[str, str]] = []
        if self._rule.scope in ("page", "all"):
            texts.append((homepage_url, homepage_text))
        if self._rule.scope in ("scripts", "all"):
            for url in _same_host_scripts(context.hostname, homepage_url, homepage_text):
                response = await context.fetch(url)
                if response.status == 200:
                    texts.append((url, response.text()))
        return texts


def _escape(hostname: str) -> str:
    return hostname.replace(".", r"\.")


def _matches(pattern: str, text: str) -> list[str]:
    found = []
    for match in patterns.finditer(pattern, text):
        found.append(match.group(0))
        if len(found) == MAX_EVIDENCE_ITEMS:
            break
    return found


class _ScriptSources(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.sources: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            source = dict(attrs).get("src")
            if source:
                self.sources.append(source)


def _same_host_scripts(hostname: str, page_url: str, html: str) -> list[str]:
    """Absolute, de-duplicated script URLs on the target's own host, capped by setting."""
    parser = _ScriptSources()
    parser.feed(html)
    urls = dict.fromkeys(urljoin(page_url, source) for source in parser.sources)
    same_host = [url for url in urls if (urlparse(url).hostname or "").lower() == hostname.lower()]
    return same_host[: get_settings().body_max_scripts]
