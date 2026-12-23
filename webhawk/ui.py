"""Affichage en terminal : bannière, progression des modules, tableau des constats.

Tout passe par rich. Sans terminal (redirection, CI) ou avec NO_COLOR, rich écrit du
texte brut, lisible et sans codes de couleur.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Iterable

from rich import box
from rich.console import Console, Group
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from webhawk import __version__

ACCENT = "#E8784A"
GRADIENT = ("#F2A65A", "#EE8F52", "#E8784A", "#DB6343", "#C9503F", "#B23F3C")
LOGO = (
    "██╗    ██╗███████╗██████╗ ██╗  ██╗ █████╗ ██╗    ██╗██╗  ██╗",
    "██║    ██║██╔════╝██╔══██╗██║  ██║██╔══██╗██║    ██║██║ ██╔╝",
    "██║ █╗ ██║█████╗  ██████╔╝███████║███████║██║ █╗ ██║█████╔╝ ",
    "██║███╗██║██╔══╝  ██╔══██╗██╔══██║██╔══██║██║███╗██║██╔═██╗ ",
    "╚███╔███╔╝███████╗██████╔╝██║  ██║██║  ██║╚███╔███╔╝██║  ██╗",
    " ╚══╝╚══╝ ╚══════╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝",
)
SEVERITY_STYLE = {
    "critical": ("CRITIQUE", "bold white on #7A1020"),
    "high": ("ÉLEVÉE", "bold white on #C0392B"),
    "medium": ("MOYENNE", "bold black on #F0A030"),
    "low": ("FAIBLE", "bold white on #2E86C1"),
    "info": ("INFO", "bold white on #707B7C"),
}
STATUS_STYLE = {
    "completed": ("✓", "green", "testé"),
    "partial": ("◐", "yellow", "partiel"),
    "not_tested": ("○", "grey50", "non testé"),
    "failed": ("✗", "red", "échec"),
    "stopped": ("■", "red", "arrêté"),
}


class ScanView:
    def __init__(
        self, quiet: bool = False, console: Console | None = None, spinner: bool | None = None
    ) -> None:
        self.console = console or Console(highlight=False, soft_wrap=False)
        self.quiet = quiet
        # Le spinner n'a de sens que dans un vrai terminal interactif.
        self.spinner = self.console.is_interactive if spinner is None else spinner
        self._status = None
        self._started = time.monotonic()
        self._index = 0
        self._total = 0

    # --- en-tête ----------------------------------------------------------------

    def banner(self, rows: list[tuple[str, str]], total: int) -> None:
        self._total = total
        if self.quiet:
            return
        c = self.console
        if c.width >= len(LOGO[0]) + 4:
            logo = Text()
            for line, color in zip(LOGO, GRADIENT, strict=True):
                logo.append(line + "\n", style=f"bold {color}")
            c.print(Padding(logo, (1, 2, 0, 2)))
        title = Text.assemble(
            ("◆ WebHawk ", f"bold {ACCENT}"),
            (__version__, "grey50"),
            ("  ·  scanner de sécurité web, API et IA, non destructif", "grey62"),
        )
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="grey62", no_wrap=True)
        grid.add_column(overflow="fold")
        for key, value in rows:
            grid.add_row(key, value)
        c.print(
            Panel(
                Group(title, Text(""), grid),
                border_style=ACCENT,
                box=box.ROUNDED,
                padding=(0, 2),
                expand=False,
            )
        )
        c.print(
            f"  [grey50]{total} module(s) à lancer · Ctrl+C arrête proprement et garde "
            "les résultats[/]\n"
        )

    # --- progression ------------------------------------------------------------

    def module_started(self, name: str) -> None:
        self._index += 1
        if self.quiet or not self.spinner:
            return
        label = f"[{ACCENT}]{name}[/] [grey50]({self._index}/{self._total})[/]"
        if self._status is None:
            self._status = self.console.status(label, spinner="dots", spinner_style=ACCENT)
            self._status.start()
        else:
            self._status.update(label)

    def module_done(
        self, name: str, status: str, detail: str, findings: int, requests: int
    ) -> None:
        if self._status is not None:
            self._status.stop()
            self._status = None
        if self.quiet:
            return
        icon, color, label = STATUS_STYLE.get(status, ("·", "white", status))
        line = Text("  ")
        line.append(f"{icon} ", style=f"bold {color}")
        line.append(f"{name:<11}", style="bold")
        line.append(f"{label:<10}", style=color)
        if findings:
            line.append(f"{findings} constat(s)  ", style=f"bold {ACCENT}")
        if requests:
            line.append(f"{requests} req.  ", style="grey50")
        if detail:
            line.append(f"· {detail}", style="grey50")
        self.console.print(line, overflow="ellipsis", no_wrap=True)

    # --- bilan ------------------------------------------------------------------

    def summary(
        self, findings: list[dict], modules: list[dict], requests: int, files: list[str]
    ) -> None:
        c = self.console
        c.print()
        if findings:
            table = Table(
                box=box.SIMPLE_HEAD, header_style="bold grey62", expand=True, pad_edge=False
            )
            table.add_column("Gravité", no_wrap=True, width=10)
            table.add_column("Constat", ratio=3)
            table.add_column("Où", ratio=2, overflow="fold", style="grey62")
            for f in findings:
                label, style = SEVERITY_STYLE[f["severity"]]
                where = f["url"] + (f"  ({f['parameter']})" if f["parameter"] else "")
                title = Text(f["title"])
                if f["confidence"] == "tentative":
                    title.append("\n◐ à vérifier", style="italic grey50")
                table.add_row(Text(f" {label} ", style=style), title, where)
            c.print(
                Panel(
                    table,
                    title="[bold]Constats[/]",
                    title_align="left",
                    border_style="grey35",
                    box=box.ROUNDED,
                )
            )
        else:
            c.print(
                Panel(
                    "Aucun constat. Cela ne veut pas dire que l'application est sécurisée.",
                    border_style="grey35",
                    box=box.ROUNDED,
                )
            )
        counts = Counter(f["severity"] for f in findings)
        chips = Text("  ")
        for key in ("critical", "high", "medium", "low", "info"):
            label, style = SEVERITY_STYLE[key]
            chips.append(f" {label} {counts.get(key, 0)} ", style=style)
            chips.append(" ")
        tested = sum(m["status"] == "completed" for m in modules)
        others = [m["name"] for m in modules if m["status"] != "completed"]
        elapsed = time.monotonic() - self._started
        c.print(chips)
        c.print(
            f"\n  [bold]{tested}/{len(modules)}[/] modules testés · [bold]{requests}[/] "
            f"requêtes · {elapsed:.0f} s"
        )
        if others:
            c.print(
                Padding(
                    Text(f"Non testé ou incomplet (≠ sain) : {', '.join(others)}", style="grey50"),
                    (0, 0, 0, 2),
                )
            )
        c.print()
        for path in files:
            c.print(f"  [{ACCENT}]→[/] {path}")
        c.print()

    def module_list(self, modules: Iterable) -> None:
        """Tableau des modules : passifs (lecture seule) puis actifs."""
        table = Table(box=box.SIMPLE_HEAD, header_style="bold", pad_edge=False)
        table.add_column("Module", style="bold", no_wrap=True)
        table.add_column("Mode", no_wrap=True)
        table.add_column("Ce qu'il vérifie", style="grey70")
        for module in modules:
            mode = Text("● actif", style=ACCENT) if module.active else Text("○ passif", "grey62")
            table.add_row(module.name, mode, module.summary)
        self.console.print(table)
        self.console.print(
            "[grey50]Les modules actifs envoient des valeurs de test inoffensives "
            "et demandent --active.[/]"
        )
