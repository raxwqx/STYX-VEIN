"""Bounded, same-origin crawling and form discovery.

The crawler is deliberately small and conservative:

- it only follows links on the exact same host and port as the start URL;
- it fetches at most ``max_pages`` HTML pages;
- it never follows redirects;
- it skips links whose path looks destructive (logout, delete, ...);
- every request goes through the shared rate limiter and budget.

Discovered forms and links with query parameters become normal
:class:`styx_vein.engine.Target` objects and are scanned by the engine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .engine import BudgetExceeded, RateLimiter, RequestBudget, Target
from .http import HttpSession

SKIP_WORDS = (
    "logout",
    "log-out",
    "signout",
    "sign-out",
    "delete",
    "remove",
    "destroy",
    "unsubscribe",
    "revoke",
    "reset",
)
SKIP_INPUT_TYPES = {
    "submit",
    "button",
    "reset",
    "image",
    "file",
}
HTML_TYPES = ("text/html", "application/xhtml+xml")


@dataclass
class CrawlOutcome:
    targets: list[Target] = field(default_factory=list)
    pages: int = 0
    requests: int = 0
    errors: list[str] = field(default_factory=list)


@dataclass
class _Form:
    action: str
    method: str
    fields: list[tuple[str, str]]


class _PageParser(HTMLParser):
    """Collect links and form fields from a single HTML document."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[_Form] = []
        self._form: dict | None = None
        self._select: dict | None = None
        self._option: dict | None = None
        self._textarea: dict | None = None

    def handle_starttag(self, tag: str, attrs) -> None:
        values = {name.lower(): (value or "") for name, value in attrs}

        if tag == "a" and values.get("href"):
            self.links.append(values["href"])
            return

        if tag == "form":
            self._form = {
                "action": values.get("action", ""),
                "method": (values.get("method") or "get").lower(),
                "fields": [],
            }
            return

        if self._form is None:
            return

        if tag == "input":
            name = values.get("name")
            if not name:
                return
            kind = (values.get("type") or "text").lower()
            if kind in SKIP_INPUT_TYPES:
                return
            if kind in {"checkbox", "radio"} and "checked" not in values:
                return
            value = values.get("value")
            if value is None:
                value = "1" if kind in {"number", "range"} else ""
            self._form["fields"].append((name, value))
        elif tag == "select":
            name = values.get("name")
            if name:
                self._select = {"name": name, "options": []}
        elif tag == "option" and self._select is not None:
            self._option = {
                "value": values.get("value"),
                "selected": "selected" in values,
                "text": "",
            }
        elif tag == "textarea":
            name = values.get("name")
            if name:
                self._textarea = {"name": name, "value": ""}

    def handle_data(self, data: str) -> None:
        if self._textarea is not None:
            self._textarea["value"] += data
        elif self._option is not None:
            self._option["text"] += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "option" and self._select is not None and self._option is not None:
            value = self._option["value"]
            if value is None:
                value = " ".join(self._option["text"].split())
            self._select["options"].append((value, self._option["selected"]))
            self._option = None
        elif tag == "select" and self._select is not None and self._form is not None:
            options = self._select["options"]
            selected = next(
                (value for value, is_selected in options if is_selected),
                options[0][0] if options else "",
            )
            self._form["fields"].append((self._select["name"], str(selected)))
            self._select = None
        elif tag == "textarea" and self._textarea is not None and self._form is not None:
            self._form["fields"].append(
                (self._textarea["name"], " ".join(self._textarea["value"].split()))
            )
            self._textarea = None
        elif tag == "form" and self._form is not None:
            if self._form["fields"]:
                self.forms.append(
                    _Form(
                        action=self._form["action"],
                        method=self._form["method"] or "get",
                        fields=self._form["fields"],
                    )
                )
            self._form = None


def _skip_url(url: str) -> bool:
    low = url.lower()
    return any(word in low for word in SKIP_WORDS)


def _normalise(base: str, href: str) -> str | None:
    href = (href or "").strip()
    if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
        return None
    absolute = urljoin(base, href)
    parts = urlsplit(absolute)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path or "/", parts.query, "")
    )


def _same_origin(left: str, right: str) -> bool:
    return urlsplit(left).netloc.lower() == urlsplit(right).netloc.lower()


def _has_query(url: str) -> bool:
    return bool(parse_qsl(urlsplit(url).query, keep_blank_values=True))


def _form_target(page_url: str, form: _Form) -> Target | None:
    action = _normalise(page_url, form.action or page_url)
    if action is None:
        return None
    fields = [(name, value) for name, value in form.fields if name]
    if not fields:
        return None
    if form.method == "post":
        try:
            return Target(action, data=urlencode(fields), method="POST")
        except ValueError:
            return None
    parts = urlsplit(action)
    pairs = parse_qsl(parts.query, keep_blank_values=True) + fields
    query = urlencode(pairs, doseq=True)
    url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
    try:
        return Target(url)
    except ValueError:
        return None


class Crawler:
    """Fetch a bounded set of same-origin pages and collect scan targets."""

    def __init__(
        self,
        start_url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
        verify: bool = True,
        user_agent: str = "STYX-VEIN/0.3",
        proxy: str | None = None,
        limiter: RateLimiter | None = None,
        budget: RequestBudget | None = None,
        max_pages: int = 12,
        depth: int = 2,
        max_targets: int = 40,
        on_page=None,
    ) -> None:
        self.start_url = start_url = start_url.replace("*", "")
        self.headers = dict(headers or {})
        self.timeout = timeout
        self.verify = verify
        self.user_agent = user_agent
        self.proxy = proxy
        self.limiter = limiter or RateLimiter(10)
        self.budget = budget or RequestBudget(max_pages * 4)
        self.max_pages = max(1, int(max_pages))
        self.depth = max(0, int(depth))
        self.max_targets = max(1, int(max_targets))
        self.on_page = on_page

        parts = urlsplit(start_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("crawl start URL must be absolute http(s)")
        self.base_url = f"{parts.scheme}://{parts.netloc}"
        self.start_clean = urlunsplit(
            (parts.scheme, parts.netloc, parts.path or "/", parts.query, "")
        )

    def _fetch(self, session: HttpSession, url: str):
        parts = urlsplit(url)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        self.limiter.wait()
        self.budget.take()
        return session.request("GET", target, self.headers, None)

    def run(self) -> CrawlOutcome:
        outcome = CrawlOutcome()
        seen_pages: set[str] = {self.start_clean}
        seen_targets: set[tuple[str, str, str | None]] = set()
        queue: list[tuple[str, int]] = [(self.start_clean, 0)]
        start_before = self.budget.count

        session = HttpSession(
            self.base_url,
            timeout=self.timeout,
            verify=self.verify,
            user_agent=self.user_agent,
            proxy=self.proxy,
        )
        try:
            while queue and outcome.pages < self.max_pages:
                url, depth = queue.pop(0)
                if _skip_url(url):
                    continue
                try:
                    response = self._fetch(session, url)
                except BudgetExceeded:
                    outcome.errors.append("request budget exhausted during crawl")
                    break
                if response.error:
                    outcome.errors.append(f"crawl {url}: {response.error}")
                    continue
                outcome.pages += 1
                if self.on_page:
                    self.on_page(url, response.status, outcome.pages, self.max_pages)

                content_type = response.headers.get("content-type", "").lower()
                if not any(kind in content_type for kind in HTML_TYPES):
                    continue
                if response.status >= 400:
                    continue

                parser = _PageParser()
                try:
                    parser.feed(response.text)
                except Exception:
                    continue

                for raw in parser.links:
                    link = _normalise(url, raw)
                    if link is None or not _same_origin(link, self.start_url):
                        continue
                    if _skip_url(link):
                        continue
                    if _has_query(link) and len(outcome.targets) < self.max_targets:
                        try:
                            target = Target(link, headers=self.headers)
                        except ValueError:
                            target = None
                        if target is not None:
                            key = (target.method, target.raw_url, target.data)
                            if key not in seen_targets:
                                seen_targets.add(key)
                                outcome.targets.append(target)
                    if depth < self.depth and link not in seen_pages:
                        seen_pages.add(link)
                        queue.append((link, depth + 1))

                for form in parser.forms:
                    if len(outcome.targets) >= self.max_targets:
                        break
                    target = _form_target(url, form)
                    if target is None or not _same_origin(target.raw_url, self.start_url):
                        continue
                    key = (target.method, target.raw_url, target.data)
                    if key not in seen_targets:
                        seen_targets.add(key)
                        outcome.targets.append(target)

                if outcome.pages >= self.max_pages:
                    break
        finally:
            session.close()

        outcome.requests = self.budget.count - start_before
        return outcome
