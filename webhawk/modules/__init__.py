"""Registre des modules, dans l'ordre d'exécution : passifs d'abord."""

from webhawk.modules.csrf import Csrf
from webhawk.modules.files import Files
from webhawk.modules.headers import Headers
from webhawk.modules.idor import Idor
from webhawk.modules.lfi import Lfi
from webhawk.modules.ports import Ports
from webhawk.modules.rce import Rce
from webhawk.modules.sqli import Sqli
from webhawk.modules.ssrf import Ssrf
from webhawk.modules.xss import Xss
from webhawk.plugin import Module

MODULES: tuple[type[Module], ...] = (
    Headers,
    Csrf,
    Idor,
    Ssrf,
    Ports,
    Files,
    Xss,
    Sqli,
    Lfi,
    Rce,
)
