"""Exécute les modules un par un. Un module en échec n'arrête jamais les autres."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from webhawk.ai import AiTarget
from webhawk.client import BudgetExhausted, Client, RequestFailed
from webhawk.finding import Finding
from webhawk.plugin import Context, Module, NotApplicable
from webhawk.redact import redact_text


class Status(StrEnum):
    COMPLETED = "completed"
    PARTIAL = "partial"  # terminé, mais certaines requêtes ont échoué
    NOT_TESTED = "not_tested"
    FAILED = "failed"
    STOPPED = "stopped"  # budget atteint ou arrêt demandé


INCOMPLETE = {Status.PARTIAL, Status.FAILED, Status.STOPPED}


@dataclass
class ModuleResult:
    name: str
    status: Status
    detail: str = ""
    requests: int = 0


@dataclass
class ScanResult:
    target: str
    started: dt.datetime
    active: bool
    dry_run: bool
    modules: list[ModuleResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    finished: dt.datetime | None = None
    interrupted: bool = False

    @property
    def incomplete(self) -> bool:
        return self.interrupted or any(m.status in INCOMPLETE for m in self.modules)


def run_scan(
    client: Client,
    target: str,
    modules: Iterable[type[Module]],
    *,
    active: bool = False,
    on_update: Callable[[ScanResult], None] = lambda result: None,
    on_start: Callable[[str], None] = lambda name: None,
    done: dict[str, ModuleResult] | None = None,
    previous: Iterable[Finding] = (),
    ai: AiTarget | None = None,
) -> ScanResult:
    """`done` et `previous` viennent d'un rapport interrompu : ces modules ne sont pas relancés."""
    result = ScanResult(target, _now(), active, client.dry_run)
    ctx = Context(client, target, explore=active, ai=ai)
    stop_reason = ""
    seen: set[str] = set()
    done = done or {}
    for finding in previous:
        if finding.id not in seen:
            seen.add(finding.id)
            result.findings.append(finding)

    for cls in modules:
        if cls.name in done:
            result.modules.append(done[cls.name])
            continue
        outcome = ModuleResult(cls.name, Status.COMPLETED)
        result.modules.append(outcome)
        if stop_reason:
            outcome.status, outcome.detail = Status.STOPPED, stop_reason
            continue
        if cls.active and not active:
            outcome.status, outcome.detail = Status.NOT_TESTED, "module actif : ajouter --active"
            continue
        client.module = cls.name
        on_start(cls.name)
        before, ctx.failures = client.used, []
        try:
            for finding in cls().run(ctx):
                if finding.id not in seen:
                    seen.add(finding.id)
                    result.findings.append(finding)
            if ctx.failures:
                outcome.status = Status.PARTIAL
                outcome.detail = (
                    f"{len(ctx.failures)} requête(s) sans réponse exploitable, dont : "
                    + redact_text(ctx.failures[0])[:150]
                )
            elif client.dry_run:
                outcome.status, outcome.detail = Status.NOT_TESTED, "simulation"
        except NotApplicable as exc:
            outcome.status, outcome.detail = Status.NOT_TESTED, str(exc)
        except BudgetExhausted as exc:
            outcome.status = Status.STOPPED
            outcome.detail = stop_reason = str(exc)
        except KeyboardInterrupt:
            result.interrupted = True
            outcome.status = Status.STOPPED
            outcome.detail = stop_reason = "arrêt demandé"
        except RequestFailed as exc:
            outcome.status, outcome.detail = Status.FAILED, str(exc)
        except Exception as exc:  # noqa: BLE001 - un module défaillant est isolé et consigné
            outcome.status = Status.FAILED
            outcome.detail = redact_text(f"{type(exc).__name__}: {exc}")[:300]
        outcome.requests = client.used - before
        on_update(result)

    result.finished = _now()
    on_update(result)
    return result


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC).replace(microsecond=0)
