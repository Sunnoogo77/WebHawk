"""Registre des modules, dans l'ordre d'exécution : passifs d'abord."""

from webhawk.modules.api import Api
from webhawk.modules.cloud import Cloud
from webhawk.modules.components import Components
from webhawk.modules.cookies import Cookies
from webhawk.modules.cors import Cors
from webhawk.modules.csp import Csp
from webhawk.modules.csrf import Csrf
from webhawk.modules.files import Files
from webhawk.modules.headers import Headers
from webhawk.modules.idor import Idor
from webhawk.modules.jwt import Jwt
from webhawk.modules.lfi import Lfi
from webhawk.modules.llm import Llm
from webhawk.modules.mcp import Mcp
from webhawk.modules.oauth import Oauth
from webhawk.modules.ports import Ports
from webhawk.modules.rce import Rce
from webhawk.modules.secrets import Secrets
from webhawk.modules.sqli import Sqli
from webhawk.modules.ssrf import Ssrf
from webhawk.modules.tenant import Tenant
from webhawk.modules.xss import Xss
from webhawk.plugin import Module

MODULES: tuple[type[Module], ...] = (
    Headers,
    Csp,
    Cookies,
    Csrf,
    Idor,
    Ssrf,
    Jwt,
    Secrets,
    Components,
    Cloud,
    Ports,
    Files,
    Cors,
    Oauth,
    Tenant,
    # Api ajoute les opérations GET de la spécification : avant les modules d'injection.
    Api,
    Xss,
    Sqli,
    Lfi,
    Rce,
    # Applis IA : seulement avec le fichier --ai.
    Llm,
    Mcp,
)
