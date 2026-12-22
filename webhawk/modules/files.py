import re
import secrets
from difflib import SequenceMatcher
from urllib.parse import urljoin

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

ENV = re.compile(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]+\s*=", re.MULTILINE)
SQL = re.compile(r"^\s*(?:CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL)", re.M | re.I)
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
CONFIG = re.compile(r"pass(?:word|wd)?|secret|api[_-]?key|db_(?:user|host|name)", re.IGNORECASE)
HTPASSWD = re.compile(r"^[^:\s<]+:(?:\$|\{SHA\})", re.MULTILINE)
LOG = re.compile(r"^\S*\[?\d{4}-\d\d-\d\d|\[(?:error|warn|notice)\]|\" \d{3} \d+", re.M | re.I)

# Le contenu doit ressembler au fichier attendu : un simple code 200 ne prouve rien.
SENSITIVE = {
    ".env": (ENV, Severity.HIGH),
    ".env.local": (ENV, Severity.HIGH),
    ".env.production": (ENV, Severity.HIGH),
    ".env.bak": (ENV, Severity.HIGH),
    ".git/HEAD": (re.compile(r"^ref: refs/|^[0-9a-f]{40}\s*$"), Severity.HIGH),
    ".git/config": (re.compile(r"^\[core\]", re.MULTILINE), Severity.HIGH),
    ".svn/entries": (re.compile(r"^\d+\s*$", re.MULTILINE), Severity.MEDIUM),
    "id_rsa": (PRIVATE_KEY, Severity.CRITICAL),
    ".htpasswd": (HTPASSWD, Severity.HIGH),
    "backup.sql": (SQL, Severity.HIGH),
    "database.sql": (SQL, Severity.HIGH),
    "db.sql": (SQL, Severity.HIGH),
    "dump.sql": (SQL, Severity.HIGH),
    "config.php.bak": (CONFIG, Severity.HIGH),
    "wp-config.php.bak": (CONFIG, Severity.HIGH),
    "config.json": (CONFIG, Severity.MEDIUM),
    "config.yml": (CONFIG, Severity.MEDIUM),
    "debug.log": (LOG, Severity.MEDIUM),
    "error.log": (LOG, Severity.MEDIUM),
    "phpinfo.php": (re.compile(r"<title>phpinfo\(\)|PHP Version"), Severity.MEDIUM),
    "server-status": (re.compile(r"Apache Server Status"), Severity.MEDIUM),
}


def same_page(a: str, b: str) -> bool:
    if a == b:
        return True
    return SequenceMatcher(None, a[:4000], b[:4000], autojunk=False).quick_ratio() > 0.95


class Files(Module):
    name = "files"
    summary = "Fichiers sensibles exposés"
    active = True

    def run(self, ctx):
        base = urljoin(ctx.target, "/")
        reference = ctx.client.get(urljoin(base, "wh-" + secrets.token_hex(8)), follow=False)
        if reference.simulated:
            for path in SENSITIVE:
                ctx.client.get(urljoin(base, path), follow=False)
            raise NotApplicable("simulation : aucune réponse à analyser")
        for path, (pattern, severity) in SENSITIVE.items():
            url = urljoin(base, path)
            response = ctx.attempt(ctx.client.get, url, follow=False)
            if response is None or response.status != 200 or not pattern.search(response.text):
                continue
            if reference.status == 200 and same_page(reference.text, response.text):
                continue
            yield self.finding(
                "exposed",
                f"Fichier sensible accessible : /{path}",
                severity=severity,
                confidence=Confidence.FIRM,
                url=url,
                evidence=f"Code 200, {len(response.text)} caractères, format attendu reconnu. "
                "Contenu non copié.",
                remediation="Retirer le fichier du serveur web, bloquer son accès, puis "
                "renouveler tout secret qu'il contenait.",
                cwe="CWE-538",
                owasp="A02:2025 Security Misconfiguration",
            )
