"""Interface d'un module de test.

Pour ajouter un module : créer un fichier dans webhawk/modules/, hériter de Module,
puis l'ajouter à la liste MODULES de webhawk/modules/__init__.py.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import ClassVar

from webhawk.ai import AiTarget
from webhawk.client import Client, RequestFailed, Response
from webhawk.crawler import CrawlResult, crawl
from webhawk.finding import Confidence, Finding, Severity
from webhawk.scope import OutOfScope
from webhawk.surface import InjectionPoint, injection_points


class NotApplicable(Exception):
    """Rien à tester ici. Le rapport dira « non testé », jamais « sain »."""


@dataclass
class Context:
    client: Client
    target: str
    # Explorer le site envoie des lectures supplémentaires : seulement en mode actif.
    explore: bool = False
    max_pages: int = 40
    # Cible IA décrite par le fichier --ai : modules llm et mcp.
    ai: AiTarget | None = None
    failures: list[str] = field(default_factory=list)
    _page: Response | None = None
    _points: list[InjectionPoint] | None = None
    _site: CrawlResult | None = None
    _discovered: list[InjectionPoint] = field(default_factory=list)

    def page(self) -> Response:
        """Page de départ, demandée une seule fois pour tous les modules."""
        if self._page is None:
            page = self.client.get(self.target)
            if page.blocked_redirect:
                raise RequestFailed("la cible redirige hors du périmètre")
            if page.status >= 400:
                raise RequestFailed(f"la cible répond {page.status}")
            self._page = page
        return self._page

    def points(self) -> list[InjectionPoint]:
        """Points d'entrée découverts sur tout le site (exploré une seule fois)."""
        if self._points is None:
            start_points = injection_points(self.page(), self.client)
            merged = {(p.method, p.url, p.parameter): p for p in start_points}
            for point in self.site().points:
                merged.setdefault((point.method, point.url, point.parameter), point)
            for point in self._discovered:
                merged.setdefault((point.method, point.url, point.parameter), point)
            self._points = list(merged.values())
        if not self._points:
            where = "sur le site exploré" if self.explore else "sur la page de départ"
            raise NotApplicable(f"aucun paramètre testable {where}")
        return self._points

    def site(self) -> CrawlResult:
        """Résultat de l'exploration, faite une seule fois. Vide en mode passif."""
        if self._site is None:
            if self.explore:
                self._site = crawl(self.client, self.target, max_pages=self.max_pages)
            else:
                self._site = CrawlResult()
        return self._site

    def pages(self) -> list[Response]:
        """Page de départ puis pages explorées, sans doublon."""
        start = self.page()
        return [start, *(p for p in self.site().pages if p.url != start.url)]

    def scripts(self) -> list[Response]:
        return self.site().scripts

    def add_points(self, points: list[InjectionPoint]) -> None:
        """Points trouvés autrement (spécification OpenAPI) : testés par les modules suivants."""
        current = self._points if self._points is not None else self._discovered
        known = {(p.method, p.url, p.parameter) for p in current}
        current.extend(p for p in points if (p.method, p.url, p.parameter) not in known)

    def attempt(self, action, *args, **kwargs) -> Response | None:
        """Requête dont l'échec est compté au rapport sans arrêter le module."""
        try:
            response = action(*args, **kwargs)
        except (RequestFailed, OutOfScope) as exc:
            self.failures.append(str(exc))
            return None
        if response.status in (429, 503):  # cible qui limite : ne pas conclure « sain »
            self.failures.append(f"la cible répond {response.status}")
            return None
        return response


class Module(ABC):
    name: ClassVar[str]
    summary: ClassVar[str]
    # Un module actif envoie des valeurs de test. Il exige --active.
    active: ClassVar[bool] = False

    @abstractmethod
    def run(self, ctx: Context) -> Iterator[Finding]:
        """Produit les constats au fur et à mesure."""

    def finding(self, rule: str, title: str, **kwargs) -> Finding:
        return Finding(module=self.name, rule=rule, title=title, **kwargs)


__all__ = ["Confidence", "Context", "Module", "NotApplicable", "Severity"]
