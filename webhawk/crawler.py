"""Exploration bornée au périmètre.

Découvre d'autres pages à partir de la cible, en suivant les liens HTML et les
chemins visibles dans le JavaScript et le JSON. Tout passe par le client, donc
chaque requête est contrôlée (périmètre, budget, débit). L'exploration s'arrête
à max_pages, au budget, ou quand il n'y a plus rien de nouveau.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit

from bs4 import BeautifulSoup

from webhawk.client import Client, Response
from webhawk.surface import CREDENTIAL_NAME, InjectionPoint, injection_points, parse_links

# Chemins cités dans le JS/JSON d'une application moderne : "/api/users", "/rest/x".
PATH_IN_CODE = re.compile(r"""["'`](/[A-Za-z0-9_./-]{2,120})(?:["'`?]|$)""")
# Fichiers souvent chargés par les SPA et qui révèlent des routes.
HINT_FILES = ("main.js", "app.js", "runtime.js", "scripts.js", "bundle.js")
STATIC_SUFFIX = re.compile(
    r"\.(png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|map|mp[34]|pdf)$",
    re.I,
)


@dataclass
class CrawlResult:
    pages: list[Response] = field(default_factory=list)
    points: list[InjectionPoint] = field(default_factory=list)
    # Scripts lus pendant l'exploration : routes, secrets, versions de bibliothèques.
    scripts: list[Response] = field(default_factory=list)
    reached_limit: bool = False


def crawl(client: Client, start: str, *, max_pages: int = 40) -> CrawlResult:
    result = CrawlResult()
    seen_pages: set[str] = set()
    seen_points: set[tuple[str, str, str]] = set()
    queue: deque[str] = deque([urldefrag(start)[0]])
    base = urljoin(start, "/")

    def enqueue(url: str) -> None:
        url = urldefrag(url)[0]
        if url in seen_pages or url in queue or STATIC_SUFFIX.search(urlsplit(url).path):
            return
        # Un lien qui transporte un mot de passe peut le changer : jamais suivi.
        if any(CREDENTIAL_NAME.search(name) for name, _ in parse_qsl(urlsplit(url).query)):
            return
        if client.scope.allows_url(url):
            queue.append(url)

    for hint in HINT_FILES:
        enqueue(urljoin(base, hint))

    while queue:
        if len(result.pages) >= max_pages:
            result.reached_limit = True
            break
        url = queue.popleft()
        if url in seen_pages:
            continue
        seen_pages.add(url)
        page = _fetch(client, url)
        if page is None:
            continue
        if _is_page(page):
            result.pages.append(page)
            for point in injection_points(page, client):
                key = (point.method, point.url, point.parameter)
                if key not in seen_points:
                    seen_points.add(key)
                    result.points.append(point)
            for link in parse_links(page):
                enqueue(link)
        if page.is_html:
            for source in _script_sources(page):
                enqueue(source)
        else:
            if "javascript" in page.content_type:
                result.scripts.append(page)
            for found in _paths_in_code(page):
                enqueue(urljoin(base, found))
    return result


def _fetch(client: Client, url: str) -> Response | None:
    try:
        response = client.request("GET", url, follow=True)
    except Exception:  # noqa: BLE001 - l'exploration ne doit jamais interrompre le scan
        return None
    if response.blocked_redirect or response.simulated or response.status >= 400:
        return None
    return response


def _is_page(page: Response) -> bool:
    return page.is_html or "json" in page.content_type


def _script_sources(page: Response) -> Iterator[str]:
    for tag in BeautifulSoup(page.text, "html.parser").find_all("script", src=True):
        yield urljoin(page.url, tag["src"].strip())


def _paths_in_code(page: Response) -> Iterator[str]:
    """Chemins cités dans du JavaScript ou du JSON (jamais dans du HTML)."""
    kind = page.content_type
    if "javascript" not in kind and "json" not in kind:
        return
    for match in PATH_IN_CODE.finditer(page.text):
        path = match.group(1)
        if not STATIC_SUFFIX.search(path) and not path.startswith("//"):
            yield path
