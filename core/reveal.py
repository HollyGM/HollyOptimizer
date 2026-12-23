"""
"Mostrar no Finder" para itens que o próprio app listou.

A interface só pode pedir caminhos que uma varredura desta execução registrou;
um caminho qualquer vindo da página é recusado.
"""

import os
import threading

from .utils import run_command, validate_path_sanity

_LOCK = threading.RLock()
_KNOWN: set[str] = set()


def register(paths) -> None:
    with _LOCK:
        _KNOWN.update(str(path) for path in paths if path)


def reveal(path: str) -> tuple[bool, str]:
    try:
        validate_path_sanity(path)
    except ValueError as exc:
        return False, str(exc)
    with _LOCK:
        known = path in _KNOWN
    if not known:
        return False, "Item desconhecido: faça a varredura novamente."
    if not os.path.lexists(path):
        return False, "O item não existe mais."
    code, _, stderr = run_command(["/usr/bin/open", "-R", path], timeout=20)
    if code != 0:
        return False, stderr or "O Finder não conseguiu mostrar o item."
    return True, "Item mostrado no Finder."
