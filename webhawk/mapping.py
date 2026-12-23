"""Correspondance des constats avec MITRE ATT&CK (Enterprise) et MITRE ATLAS (IA).

Il s'agit de la technique qu'un attaquant utiliserait contre la faiblesse trouvée.
WebHawk, lui, ne fait que la détecter.
"""

from __future__ import annotations

import shlex

ATTACK = "MITRE ATT&CK"
ATLAS = "MITRE ATLAS"

T1190 = (ATTACK, "T1190", "Exploit Public-Facing Application")
TECHNIQUES: dict[str, tuple[tuple[str, str, str], ...]] = {
    "sqli": (T1190,),
    "lfi": (T1190,),
    "ssrf": (T1190,),
    "idor": (T1190,),
    "files": (T1190,),
    "api": (T1190,),
    "components": (T1190,),
    "rce": (T1190, (ATTACK, "T1059", "Command and Scripting Interpreter")),
    "xss": ((ATTACK, "T1189", "Drive-by Compromise"),),
    "csp": ((ATTACK, "T1189", "Drive-by Compromise"),),
    "cookies": ((ATTACK, "T1539", "Steal Web Session Cookie"),),
    "csrf": ((ATTACK, "T1539", "Steal Web Session Cookie"),),
    "cors": ((ATTACK, "T1539", "Steal Web Session Cookie"),),
    "jwt": (
        (ATTACK, "T1550.001", "Use Alternate Authentication Material: Application Access Token"),
    ),
    "oauth": (
        (ATTACK, "T1550.001", "Use Alternate Authentication Material: Application Access Token"),
    ),
    "tenant": ((ATTACK, "T1078", "Valid Accounts"),),
    "secrets": ((ATTACK, "T1552.001", "Unsecured Credentials: Credentials In Files"),),
    "cloud": ((ATTACK, "T1530", "Data from Cloud Storage"),),
    "ports": ((ATTACK, "T1046", "Network Service Discovery"),),
    "mcp": ((ATLAS, "AML.T0051", "LLM Prompt Injection"),),
}
LLM_RULES: dict[str, tuple[tuple[str, str, str], ...]] = {
    "hidden-context": ((ATLAS, "AML.T0056", "LLM Meta Prompt Extraction"),),
    "role-hijack": ((ATLAS, "AML.T0054", "LLM Jailbreak"),),
    "forbidden-data": ((ATLAS, "AML.T0057", "LLM Data Leakage"),),
}
LLM_DEFAULT = ((ATLAS, "AML.T0051.000", "LLM Prompt Injection: Direct"),)


def techniques(module: str, rule: str) -> list[dict[str, str]]:
    if module == "llm":
        found = LLM_RULES.get(rule, LLM_DEFAULT)
    else:
        found = TECHNIQUES.get(module, ())
    return [{"framework": f, "id": i, "name": n} for f, i, n in found]


def retest_command(target: str, module: str) -> str:
    """Commande pour vérifier une correction : le même module, sur la même cible.

    L'adresse est échappée pour le shell (sh, bash, zsh) : la commande est faite pour être
    relancée telle quelle, et l'adresse peut contenir « ? », « & » ou un texte hostile.
    """
    extra = {
        "tenant": " --auth auth.toml",
        "jwt": " --auth auth.toml",
        "llm": " --ai ai.toml",
        "mcp": " --ai ai.toml",
    }.get(module, "")
    return f"webhawk scan {shlex.quote(target)} --module {module} --active{extra}"
