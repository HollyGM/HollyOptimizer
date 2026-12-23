"""
Agendamento do vigia: um LaunchAgent do próprio usuário, sem senha.

Aparece em Ajustes do Sistema > Geral > Itens de Início com o nome do app.
"""

import os
import plistlib
import sys
import time

from .diagnostics import record_issue
from .utils import read_plist, run_command
from .version import BUNDLE_IDENTIFIER

LABEL = f"{BUNDLE_IDENTIFIER}.vigia"
INTERVAL_SECONDS = 3600
RETRY_SECONDS = 1
MOVE_MESSAGE = (
    "Para o vigia funcionar, o HollyOptimizer precisa estar na pasta Aplicativos. "
    "Mova o app para lá, abra de novo e ligue o vigia."
)


def _plist_path() -> str:
    return os.path.expanduser(f"~/Library/LaunchAgents/{LABEL}.plist")


def _executable() -> str:
    """Caminho do app compilado, ou vazio quando roda pelo código-fonte."""
    return os.path.realpath(sys.executable) if getattr(sys, "frozen", False) else ""


def _is_installed(path: str) -> bool:
    """O agendamento guarda este caminho; Downloads e cópias temporárias somem."""
    folders = ("/Applications/", os.path.expanduser("~/Applications/"))
    return path.startswith(folders) and ".app/Contents/MacOS/" in path


def _content(executable: str) -> dict:
    return {
        "Label": LABEL,
        "ProgramArguments": [executable, "--vigia"],
        "AssociatedBundleIdentifiers": BUNDLE_IDENTIFIER,
        "RunAtLoad": True,
        "StartInterval": INTERVAL_SECONDS,
        "ProcessType": "Background",
        "LowPriorityIO": True,
        "Nice": 10,
    }


def _domain() -> str:
    return f"gui/{os.getuid()}"


def _unload() -> None:
    # Falha quando não está carregado, que é o resultado desejado.
    run_command(["/bin/launchctl", "bootout", f"{_domain()}/{LABEL}"], timeout=30)


def _remove_file() -> None:
    try:
        os.remove(_plist_path())
    except FileNotFoundError:
        pass


def _blocked_by_user() -> bool:
    """Se o item foi desligado em Itens de Início; o macOS mantém o arquivo no lugar."""
    try:
        import objc
        from Foundation import NSURL

        objc.loadBundle(
            "ServiceManagement", {}, bundle_path="/System/Library/Frameworks/ServiceManagement.framework"
        )
        service = objc.lookUpClass("SMAppService")
        # 2 = SMAppServiceStatusRequiresApproval
        return int(service.statusForLegacyURL_(NSURL.fileURLWithPath_(_plist_path()))) == 2
    except Exception as exc:
        # macOS 12 não tem esta consulta.
        record_issue("watch", exc)
        return False


def _load(path: str) -> str:
    """Carrega o agendamento; devolve o erro, ou vazio se deu certo."""
    error = ""
    for attempt in range(2):
        if attempt:
            # Logo depois de descarregar, o launchd pode recusar por um instante.
            time.sleep(RETRY_SECONDS)
        _unload()
        code, stdout, stderr = run_command(
            ["/bin/launchctl", "bootstrap", _domain(), path], timeout=30
        )
        if code == 0:
            return ""
        error = (stderr or stdout).strip() or f"código {code}"
    return error


def enable(*, keep_on_failure: bool = False) -> tuple[bool, str]:
    executable = _executable()
    if not _is_installed(executable):
        return False, MOVE_MESSAGE
    path = _plist_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            plistlib.dump(_content(executable), handle)
        error = _load(path)
        if error:
            if not keep_on_failure:
                _remove_file()
            return False, f"O macOS não aceitou o agendamento: {error}"
    except OSError as exc:
        record_issue("watch", exc, path)
        return False, f"Não foi possível agendar o vigia: {exc.strerror}."
    return True, "Vigia ligado. A primeira medição começa agora, em segundo plano."


def disable() -> tuple[bool, str]:
    try:
        _remove_file()
    except OSError as exc:
        record_issue("watch", exc, _plist_path())
        return False, f"Não foi possível desligar o vigia: {exc.strerror}."
    _unload()
    return True, "Vigia desligado. Nada mais roda com o app fechado."


def status() -> dict:
    enabled = os.path.exists(_plist_path())
    return {
        "enabled": enabled,
        "blocked": enabled and _blocked_by_user(),
        "supported": _is_installed(_executable()),
        "message": "" if _is_installed(_executable()) else MOVE_MESSAGE,
    }


def refresh() -> None:
    """Ao abrir o app: corrige o agendamento se o app mudou de pasta ou de versão."""
    executable = _executable()
    if (
        os.path.exists(_plist_path())
        and _is_installed(executable)
        and read_plist(_plist_path()) != _content(executable)
    ):
        # O arquivo fica: o macOS o carrega na próxima sessão.
        success, message = enable(keep_on_failure=True)
        if not success:
            record_issue("watch", RuntimeError(message))
