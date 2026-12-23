"""
O que depende do Homebrew fora do Homebrew.

``brew cleanup`` apaga versões antigas e ``brew autoremove`` desinstala
fórmulas que nenhuma outra fórmula usa. O Homebrew não sabe dos ambientes
Python (``pyvenv.cfg``) espalhados pela pasta do usuário, que apontam para uma
versão exata e param de funcionar quando ela some. Este módulo os encontra.
Somente leitura.
"""

import os
import re
import time

from .measure import is_local_folder

_SKIPPED_NAMES = {"node_modules", ".git", ".Trash", "__pycache__"}
_SKIPPED_PATHS = ("Library/CloudStorage", "Library/Mobile Documents")
_KEG = re.compile(r"/Cellar/([^/]+)/([^/\s]+)")
_REMOVED_KEG = re.compile(r"^Would remove:?\s+\S*/Cellar/([^/]+)/([^/\s]+)\s+\(")
_FORMULA = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@+._/-]*$")


def _keg_of(folder: str) -> tuple[str, str] | None:
    """(fórmula, versão) do Python que um ambiente usa, se vier do Homebrew."""
    candidates = [
        os.path.realpath(os.path.join(folder, "bin", name)) for name in ("python3", "python")
    ]
    try:
        with open(os.path.join(folder, "pyvenv.cfg"), encoding="utf-8", errors="replace") as handle:
            for line in handle:
                key, _, value = line.partition("=")
                # An interpreter that no longer exists still names its version.
                if key.strip() in ("home", "executable"):
                    candidates += [os.path.realpath(value.strip()), value.strip()]
    except OSError:
        pass
    for candidate in candidates:
        match = _KEG.search(candidate)
        if match:
            return match.group(1), match.group(2)
    return None


def find_python_envs(home: str, *, timeout: float = 60) -> tuple[list[dict], bool]:
    """
    Ambientes Python que usam o Homebrew e se a busca viu tudo.

    Uma pasta que o macOS não deixa ler pode esconder um ambiente; nesse caso
    a busca conta como incompleta e quem chama preserva todo Python.
    """
    deadline = time.monotonic() + timeout
    skipped = {os.path.join(home, path) for path in _SKIPPED_PATHS}
    found = []
    complete = True
    pending = [home]
    device = os.lstat(home).st_dev
    while pending:
        if time.monotonic() >= deadline:
            return found, False
        current = pending.pop()
        try:
            with os.scandir(current) as iterator:
                entries = list(iterator)
        except FileNotFoundError:
            continue
        except OSError:
            complete = False
            continue
        if any(entry.name == "pyvenv.cfg" for entry in entries):
            keg = _keg_of(current)
            if keg:
                found.append({"path": current, "keg": keg})
            continue
        for entry in entries:
            if entry.name in _SKIPPED_NAMES or entry.path in skipped:
                continue
            try:
                if entry.is_dir(follow_symlinks=False) and is_local_folder(
                    entry.stat(follow_symlinks=False), device
                ):
                    pending.append(entry.path)
            except FileNotFoundError:
                continue
            except OSError:
                complete = False
    return found, complete


def parse_kegs(output: str) -> list[tuple[str, str]]:
    """Versões instaladas que ``brew cleanup --dry-run`` diz que removeria."""
    matches = (_REMOVED_KEG.match(line.strip()) for line in output.splitlines())
    return [(match.group(1), match.group(2)) for match in matches if match]


def parse_orphans(output: str) -> list[str]:
    """Fórmulas listadas depois do título de ``brew autoremove --dry-run``."""
    names, listing = [], False
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("==>"):
            listing = "autoremove" in line
        elif listing and _FORMULA.match(line):
            names.append(line)
    return names


def protected_formulae(targets, envs: list[dict], complete: bool) -> dict[str, list[str]]:
    """
    Fórmulas de ``targets`` que não podem sair, com os ambientes que as usam.

    ``targets`` traz (fórmula, versão); versão ``None`` significa a fórmula
    inteira. Se a busca não viu tudo, todo Python é preservado por precaução.
    Uma fórmula de repositório próprio vem como ``dono/tap/nome``; a pasta dela
    e a lista de proteção do Homebrew usam só o nome.
    """
    protected = {}
    for full_name, version in targets:
        formula = full_name.rsplit("/", 1)[-1]
        users = [
            env["path"] for env in envs
            if env["keg"][0] == formula and version in (None, env["keg"][1])
        ]
        if users or (not complete and formula.split("@")[0] == "python"):
            protected[formula] = sorted(users)
    return protected
