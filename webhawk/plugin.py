"""Interface d'un module de test.

Pour ajouter un module : créer un fichier dans webhawk/modules/, hériter de Module,
puis l'ajouter à la liste MODULES de webhawk/modules/__init__.py.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import ClassVar

from webhawk.client import Client, RequestFailed, Response
from webhawk.finding import Confidence, Finding, Severity
from webhawk.scope import OutOfScope
from webhawk.surface import InjectionPoint, injection_points


class NotApplicable(Exception):
    """Rien à tester ici. Le rapport dira « non testé », jamais « sain »."""


@dataclass
class Context:
    client: Client
    target: str
    failures: list[str] = field(default_factory=list)
    _page: Response | None = None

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
        points = injection_points(self.page(), self.client)
        if not points:
            raise NotApplicable("aucun paramètre testable sur la page de départ")
        return points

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
