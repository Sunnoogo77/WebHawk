from urllib.parse import urlsplit

from webhawk.plugin import Confidence, Module, NotApplicable, Severity

PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    445: "SMB",
    1433: "SQL Server",
    1521: "Oracle",
    2375: "Docker",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP",
    8443: "HTTPS",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}
SHOULD_BE_PRIVATE = {23, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}


class Ports(Module):
    name = "ports"
    summary = "Ports TCP courants ouverts"
    active = True

    def run(self, ctx):
        if not ctx.client.scope.port_scan:
            raise NotApplicable("scan de ports non autorisé (port_scan = false)")
        host = urlsplit(ctx.target).hostname
        for port, service in PORTS.items():
            if not ctx.client.tcp_open(host, port):
                continue
            private = port in SHOULD_BE_PRIVATE
            yield self.finding(
                f"open-{port}",
                f"Port {port} ouvert ({service} probable)",
                severity=Severity.MEDIUM if private else Severity.INFO,
                confidence=Confidence.CONFIRMED,
                url=f"tcp://{host}:{port}",
                evidence="Connexion TCP acceptée. Le service réel n'a pas été identifié.",
                remediation="Fermer ce port sur Internet ou le réserver à un réseau privé."
                if private
                else "Vérifier que ce service doit être public.",
                cwe="CWE-668",
                owasp="A02:2025 Security Misconfiguration",
            )
