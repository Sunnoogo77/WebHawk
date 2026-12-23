"""Ligne de commande."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import signal
import sys
from pathlib import Path
from urllib.parse import urlsplit

from webhawk import __version__
from webhawk.ai import load_ai
from webhawk.auth import load_accounts
from webhawk.client import Client, RequestLog
from webhawk.finding import SEVERITY_ORDER, Finding
from webhawk.formats import FORMATS, pdf_available, write_extra
from webhawk.modules import MODULES
from webhawk.redact import redact_text, redact_url
from webhawk.report import build_report, write_report
from webhawk.runner import ModuleResult, ScanResult, Status, run_scan
from webhawk.scope import TEMPLATE, HostRule, OutOfScope, ScopeError, load_scope

EXIT_OK, EXIT_INCOMPLETE, EXIT_USAGE, EXIT_INTERRUPTED = 0, 1, 2, 130

NOTICE = (
    "WebHawk est réservé aux audits autorisés par écrit. Vous assumez l'entière "
    "responsabilité de son utilisation (voir DISCLAIMER.md)."
)
LABELS = {
    Status.COMPLETED: "testé",
    Status.PARTIAL: "partiel",
    Status.NOT_TESTED: "non testé",
    Status.FAILED: "échec",
    Status.STOPPED: "arrêté",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webhawk", description="Évaluation non destructive de la sécurité web.", epilog=NOTICE
    )
    parser.add_argument("--version", action="version", version=f"WebHawk {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="créer un fichier de périmètre à remplir")
    init.add_argument("domain", help="domaine à auditer, ex. app.exemple.fr")
    init.add_argument("--scope", type=Path, default=Path("scope.toml"), metavar="FICHIER")

    commands.add_parser("modules", help="lister les modules")

    scan = commands.add_parser("scan", help="lancer un audit", allow_abbrev=False)
    scan.add_argument("target", help="URL de départ, avec http:// ou https://")
    scan.add_argument("--scope", type=Path, default=Path("scope.toml"), metavar="FICHIER")
    which = scan.add_mutually_exclusive_group(required=True)
    which.add_argument("--all", action="store_true", help="tous les modules, jusqu'au bout")
    which.add_argument(
        "--module",
        action="append",
        metavar="NOM",
        dest="modules",
        choices=[m.name for m in MODULES],
        help="un module (option répétable)",
    )
    scan.add_argument(
        "--active",
        action="store_true",
        help="autoriser les modules qui envoient des valeurs de test",
    )
    scan.add_argument(
        "--allow-forms",
        action="store_true",
        help="autoriser l'envoi de formulaires POST : peut créer des données",
    )
    scan.add_argument(
        "--dry-run", action="store_true", help="montrer ce qui serait envoyé, sans rien envoyer"
    )
    scan.add_argument(
        "--ignore-ssl", action="store_true", help="accepter un certificat TLS invalide"
    )
    scan.add_argument(
        "--auth",
        type=Path,
        metavar="FICHIER",
        help="comptes de test (cookies, en-têtes) pour un scan connecté ; voir docs/AUTH.md",
    )
    scan.add_argument(
        "--ai",
        type=Path,
        metavar="FICHIER",
        help="cible IA et serveurs MCP à tester ; voir docs/IA.md",
    )
    scan.add_argument("--output", type=Path, default=Path("reports"), metavar="DOSSIER")
    scan.add_argument(
        "--report",
        default="json,sarif,html,pdf",
        metavar="FORMATS",
        help="formats séparés par des virgules : json, sarif, html, pdf (défaut : tous)",
    )
    scan.add_argument(
        "--resume",
        type=Path,
        metavar="RAPPORT",
        help="reprendre un scan interrompu à partir de son rapport JSON",
    )
    scan.add_argument("--quiet", action="store_true", help="n'afficher que le bilan")
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        if args.command == "init":
            return _init(args)
        if args.command == "modules":
            for module in MODULES:
                print(
                    f"{module.name:8} {'actif' if module.active else 'passif':7} {module.summary}"
                )
            return EXIT_OK
        return _scan(args)
    except (ScopeError, OutOfScope, OSError) as exc:
        print(f"Erreur : {redact_text(str(exc))}", file=sys.stderr)
        return EXIT_USAGE


def _init(args: argparse.Namespace) -> int:
    rule = HostRule.parse(args.domain)
    domain = args.domain.strip().lower() if rule.port else rule.host
    until = dt.date.today() + dt.timedelta(days=30)
    with args.scope.open("x", encoding="utf-8") as file:
        file.write(TEMPLATE.format(domain=domain, valid_until=until.isoformat()))
    print(f"{args.scope} créé. Remplissez-le avant de lancer « webhawk scan ».")
    return EXIT_OK


def _scan(args: argparse.Namespace) -> int:
    if args.allow_forms and not args.active:
        raise ScopeError("--allow-forms exige aussi --active")
    formats = tuple(f.strip().lower() for f in args.report.split(",") if f.strip())
    unknown = set(formats) - set(FORMATS)
    if unknown:
        raise ScopeError(f"Format de rapport inconnu : {', '.join(sorted(unknown))}")
    scope = load_scope(args.scope)
    scope.check_url(args.target)
    selected = [m for m in MODULES if args.all or m.name in args.modules]
    accounts = load_accounts(args.auth) if args.auth else []
    ai = load_ai(args.ai) if args.ai else None
    if ai:
        for url in (ai.url, *ai.mcp):
            scope.check_url(url)

    print(NOTICE, file=sys.stderr)
    done: dict[str, ModuleResult] = {}
    earlier: list[Finding] = []
    if args.resume:
        report_path = args.resume
        done, earlier = _load_resume(report_path, args.target, scope.reference)
        log_path = report_path.with_name(report_path.stem + ".requests.jsonl")
    else:
        args.output.mkdir(parents=True, exist_ok=True)
        stem = _output_stem(args.output, args.target)
        report_path = stem.with_name(stem.name + ".json")
        log_path = stem.with_name(stem.name + ".requests.jsonl")
    client = Client(
        scope,
        log=RequestLog(log_path, append=bool(args.resume)),
        allow_forms=args.allow_forms,
        verify_tls=not args.ignore_ssl,
        dry_run=args.dry_run,
        accounts=accounts,
        json_endpoints=(ai.url, *ai.mcp) if ai else (),
    )
    if not args.quiet:
        mode = "actif" if args.active else "passif"
        print(
            f"Cible : {redact_url(args.target)} | mode {mode}"
            f"{' | simulation' if args.dry_run else ''}"
            f"{' | comptes : ' + ', '.join(a.name for a in accounts) if accounts else ''}"
        )
        print(
            f"Autorisation : {scope.reference} | budget : {scope.limits.max_requests} requêtes, "
            f"{scope.limits.requests_per_second:g}/s"
        )

    shown = 0

    def update(result: ScanResult) -> None:
        nonlocal shown
        write_report(report_path, build_report(result, client))
        for module in result.modules[shown:]:
            if not args.quiet:
                detail = f" : {module.detail}" if module.detail else ""
                print(f"  [{LABELS[module.status]}] {module.name}{detail}")
        shown = len(result.modules)

    previous = signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        result = run_scan(
            client,
            args.target,
            selected,
            active=args.active,
            on_update=update,
            done=done,
            previous=earlier,
            ai=ai,
        )
    finally:
        signal.signal(signal.SIGTERM, previous)
        client.close()

    _summary(result, client, report_path, log_path)
    extra = tuple(f for f in formats if f != "json")
    if "pdf" in extra and not pdf_available():
        extra = tuple(f for f in extra if f != "pdf")
        print("PDF non produit : installer « pip install webhawk[pdf] ».", file=sys.stderr)
    for path in write_extra(build_report(result, client), report_path, extra):
        print(f"Rapport : {path}")
    if result.interrupted:
        return EXIT_INTERRUPTED
    return EXIT_INCOMPLETE if result.incomplete else EXIT_OK


def _summary(result: ScanResult, client: Client, report_path: Path, log_path: Path) -> None:
    print("\nConstats :")
    for severity in reversed(SEVERITY_ORDER):
        for finding in (f for f in result.findings if f.severity == severity):
            data = finding.to_dict()
            where = data["url"] + (f" (paramètre {finding.parameter})" if finding.parameter else "")
            print(f"  [{severity}/{finding.confidence}] {finding.title}\n      {where}")
    if not result.findings:
        print("  Aucun constat. Cela ne veut pas dire que l'application est sécurisée.")
    skipped = [m.name for m in result.modules if m.status != Status.COMPLETED]
    if skipped:
        print("Non testé ou incomplet : " + ", ".join(skipped))
    print(f"Requêtes envoyées : {client.log.counts['sent'] + client.log.counts['failed']}")
    print(f"Rapport : {report_path}\nJournal : {log_path}")


def _load_resume(
    path: Path, target: str, reference: str
) -> tuple[dict[str, ModuleResult], list[Finding]]:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ScopeError(f"Rapport illisible : {exc}") from exc
    if report.get("target") != redact_url(target):
        raise ScopeError("Ce rapport concerne une autre cible : reprise refusée")
    if report.get("authorization", {}).get("reference") != reference:
        raise ScopeError("Ce rapport a été fait avec une autre autorisation : reprise refusée")
    done = {
        m["name"]: ModuleResult(m["name"], Status(m["status"]), m["detail"], m["requests"])
        for m in report.get("modules", [])
        # Seul un module terminé est sauté. Un module non testé est relancé : c'est peu
        # coûteux, et les options ou le périmètre ont pu changer depuis.
        if m["status"] == Status.COMPLETED
    }
    return done, [Finding.from_dict(f) for f in report.get("findings", [])]


def _output_stem(folder: Path, target: str) -> Path:
    host = re.sub(r"[^a-z0-9.-]", "_", urlsplit(target).netloc.lower())
    base = f"{host}_{dt.datetime.now():%Y%m%d_%H%M%S}"
    name, number = base, 1
    while (folder / f"{name}.json").exists():
        number += 1
        name = f"{base}_{number}"
    return folder / name
