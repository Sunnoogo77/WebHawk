"""Points d'entrée testables trouvés dans une page : paramètres de liens et formulaires."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urldefrag, urlencode, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from webhawk.client import Client, Response

_NOT_FILLED = {"submit", "button", "image", "reset", "file"}
# Un paramètre de ce nom touche aux identifiants : changer un mot de passe, se connecter.
# Le moindre envoi peut verrouiller ou modifier un compte, donc on n'y touche jamais.
CREDENTIAL_NAME = re.compile(r"pass(word|wd)?|pwd|passphrase|\bpin\b|otp|totp", re.IGNORECASE)


@dataclass(frozen=True)
class Form:
    action: str
    method: str
    fields: tuple[tuple[str, str], ...]
    hidden: frozenset[str] = frozenset()
    # Contient un champ mot de passe : connexion ou changement d'identifiants.
    credentials: bool = False


@dataclass(frozen=True)
class InjectionPoint:
    """Une requête complète dont une seule valeur sera remplacée."""

    method: str
    url: str
    params: tuple[tuple[str, str], ...]
    parameter: str

    def send(self, client: Client, value: str | None = None) -> Response:
        """Envoie la requête d'origine, ou avec `value` à la place de la valeur testée."""
        params = [
            (name, value if value is not None and name == self.parameter else original)
            for name, original in self.params
        ]
        if self.method == "POST":
            return client.request("POST", self.url, data=params)
        return client.get(f"{self.url}?{urlencode(params)}")


def parse_forms(page: Response) -> list[Form]:
    soup = BeautifulSoup(page.text, "html.parser")
    forms = []
    for tag in soup.find_all("form"):
        fields, hidden = [], set()
        clicked = False
        credentials = bool(tag.find("input", attrs={"type": re.compile("^password$", re.I)}))
        for item in tag.find_all(["input", "textarea", "select", "button"]):
            name = item.get("name")
            kind = (item.get("type") or "text").lower() if item.name == "input" else item.name
            if item.name == "button":
                kind = (item.get("type") or "submit").lower()
            if name and kind in ("submit", "image") and not clicked:
                # Un navigateur envoie le bouton cliqué ; certains serveurs l'exigent.
                # Il reste fixe, comme un champ caché.
                clicked = True
                hidden.add(name)
                fields.append((name, item.get("value") or ""))
                continue
            if not name or kind in _NOT_FILLED:
                continue
            if kind in ("checkbox", "radio") and not item.has_attr("checked"):
                continue
            if item.name == "select":
                option = item.find("option", selected=True) or item.find("option")
                value = (option.get("value") or option.get_text(strip=True)) if option else ""
            elif item.name == "textarea":
                value = item.get_text()
            else:
                value = item.get("value") or ("on" if kind in ("checkbox", "radio") else "")
            if kind == "hidden":
                hidden.add(name)
            fields.append((name, value))
        action = urldefrag(urljoin(page.url, (tag.get("action") or "").strip()))[0]
        method = (tag.get("method") or "get").strip().upper()
        credentials = credentials or any(CREDENTIAL_NAME.search(name) for name, _ in fields)
        forms.append(Form(action, method, tuple(fields), frozenset(hidden), credentials))
    return forms


def parse_links(page: Response) -> list[str]:
    soup = BeautifulSoup(page.text, "html.parser")
    links: dict[str, None] = {}
    for tag in soup.find_all("a", href=True):
        try:
            url = urldefrag(urljoin(page.url, tag["href"].strip()))[0]
        except ValueError:
            continue
        if urlsplit(url).scheme in ("http", "https"):
            links[url] = None
    return list(links)


def injection_points(page: Response, client: Client) -> list[InjectionPoint]:
    """Points d'entrée dans le périmètre. Les formulaires POST exigent --allow-forms."""
    points: dict[tuple[str, str, str], InjectionPoint] = {}

    def add(method: str, url: str, params: tuple[tuple[str, str], ...], names: list[str]) -> None:
        full = f"{url}?{urlencode(params)}" if method == "GET" else url
        if not client.scope.allows_url(full):
            return
        if any(CREDENTIAL_NAME.search(name) for name, _ in params):
            return
        for name in names:
            points.setdefault((method, url, name), InjectionPoint(method, url, params, name))

    for url in [page.url, *parse_links(page)]:
        parts = urlsplit(url)
        params = tuple(parse_qsl(parts.query, keep_blank_values=True))
        base = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        add("GET", base, params, [name for name, _ in params])

    for form in parse_forms(page):
        if form.credentials:
            continue
        # Un jeton caché doit rester intact, sinon le serveur rejette la requête.
        names = [name for name, _ in form.fields if name not in form.hidden]
        if form.method == "GET":
            add("GET", form.action.split("?")[0], form.fields, names)
        elif form.method == "POST" and client.allow_forms:
            add("POST", form.action, form.fields, names)
    return list(points.values())
