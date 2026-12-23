"""
Limpeza dos dados dos simuladores do Xcode pelo comando oficial da Apple.

``simctl erase all`` devolve cada simulador ao estado de fábrica. É definitivo
e não passa pela Lixeira; por isso tem ação própria na interface, com
confirmação que diz isso, e nunca participa de limpeza em lote.
"""

import json
import os

from . import history, usage
from .diagnostics import record_issue
from .measure import measure_tree
from .utils import format_size, run_command

DEVICES_ROOT = "~/Library/Developer/CoreSimulator/Devices"
_TOOLS = {
    "app_names": ("Xcode", "Simulator"),
    "bundle_ids": ("com.apple.dt.Xcode", "com.apple.iphonesimulator"),
    "process_names": ("xcodebuild",),
}


def _refusal(message: str) -> dict:
    return {"success": False, "message": message, "freed_bytes": 0, "freed_human": "0 B"}


def _blocker() -> str:
    """Motivo para não limpar agora, ou texto vazio."""
    running = usage.running_match(**_TOOLS, snapshot=usage.get_snapshot(refresh=True))
    if running:
        return f"{running} está aberto agora. Feche-o e tente de novo."
    code, stdout, _ = run_command(["/usr/bin/xcrun", "simctl", "list", "devices", "--json"], timeout=60)
    if code != 0:
        return "O Xcode não respondeu. Confira se ele está instalado e já foi aberto uma vez."
    try:
        devices = [device for group in json.loads(stdout)["devices"].values() for device in group]
        booted = [device.get("name", "simulador") for device in devices
                  if device.get("state") != "Shutdown"]
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        record_issue("simulators", exc)
        return "Não foi possível ler a lista de simuladores. Nada foi alterado."
    if booted:
        return f"Há simulador ligado ({booted[0]}). Desligue-o e tente de novo."
    return ""


def erase_all() -> dict:
    """Apaga os dados de todos os simuladores e registra o espaço antes e depois."""
    blocker = _blocker()
    if blocker:
        return _refusal(blocker)

    root = os.path.expanduser(DEVICES_ROOT)
    before = measure_tree(root).bytes
    code, stdout, stderr = run_command(["/usr/bin/xcrun", "simctl", "erase", "all"], timeout=480)
    after = measure_tree(root).bytes
    freed = max(0, before - after)
    if freed or code == 0:
        history.record_permanent(
            feature="simulators", label="Dados dos simuladores do Xcode",
            before_bytes=before, after_bytes=after,
        )
    if code != 0:
        return dict(
            _refusal(f"O Xcode não concluiu a limpeza: {stderr or stdout or 'erro desconhecido'}"),
            freed_bytes=freed, freed_human=format_size(freed),
        )
    return {
        "success": True,
        "message": (
            f"Dados dos simuladores apagados. Eles ocupavam {format_size(before)} "
            f"e agora ocupam {format_size(after)}."
        ),
        "freed_bytes": freed,
        "freed_human": format_size(freed),
    }
