"""
Mapa do espaço: para onde foi o disco, item por item.

Somente leitura e somente metadados. Cada byte pertence a um único item, nesta
ordem: categorias conhecidas, aplicativos, pastas pessoais, Lixeira e outras
pastas. O que sobra entre o espaço usado e o que foi medido é mostrado como
"não identificado", em vez de sumir da conta.

O mapa é consulta: nada aqui torna um item elegível para limpeza.
"""

import glob
import os
import plistlib
import re
import time
from typing import NamedTuple

from . import progress, reveal
from .diagnostics import record_issue
from .measure import Measurement, measure_tree, settle
from .settings import data_dir, read_json, write_json_atomic
from .utils import format_size, get_disk_usage, read_plist, run_command

OPERATION = "space_map"
TOP_ITEMS = 15
MIN_ITEM_BYTES = 1024 ** 3

# Categorias que o app limpa ou explica. As pastas são as mesmas de
# junk.JUNK_TARGETS (um teste garante isso); ficam repetidas aqui para que este
# módulo, usado também em segundo plano, não carregue nada que limpe arquivos.
CATEGORIES = {
    "ios_install_cache": (
        "Instalações no iPhone/iPad",
        ("~/Library/Containers/com.apple.CoreDevice.CoreDeviceService"
         "/Data/Library/Caches/AppInstallationBinaryDeltas",),
    ),
    "xcode_device_support": (
        "Xcode: suporte a iPhone/iPad", ("~/Library/Developer/Xcode/iOS DeviceSupport",),
    ),
    "coresimulator": ("Xcode: simuladores", ("~/Library/Developer/CoreSimulator/Devices",)),
    "google_drive_uploads": (
        "Google Drive: envios em andamento",
        ("~/Library/Containers/com.google.drivefs.fpext/Data/tmp/*/push_temp",),
    ),
    "xcode_derived_data": ("Xcode: compilações", ("~/Library/Developer/Xcode/DerivedData",)),
    "xcode_archives": ("Xcode: versões arquivadas", ("~/Library/Developer/Xcode/Archives",)),
    "docker_containers": ("Docker", ("~/Library/Containers/com.docker.docker",)),
    "ios_backups": (
        "Backups de iPhone/iPad", ("~/Library/Application Support/MobileSync/Backup",),
    ),
    "ai_models": (
        "Modelos de IA baixados",
        ("~/.cache/huggingface", "~/.ollama/models", "~/.lmstudio/models",
         "~/.cache/lm-studio/models"),
    ),
    "homebrew_cache": ("Homebrew: downloads", ("~/Library/Caches/Homebrew",)),
    "gradle_cache": ("Gradle: cache", ("~/.gradle/caches",)),
}

PERSONAL_FOLDERS = {
    "Documents": "Documentos", "Downloads": "Downloads", "Desktop": "Mesa",
    "Movies": "Filmes", "Music": "Músicas", "Pictures": "Imagens",
}
# Pastas da Biblioteca em que cada subpasta pertence a um aplicativo.
APP_PARENTS = ("Containers", "Group Containers", "Application Support", "Caches")
# Simuladores, vozes, traduções e modelos que o macOS baixa sozinho. Ficam no
# volume de dados, fora do que ``system_volumes_bytes`` soma.
DOWNLOADED_BY_MACOS = "/System/Volumes/Data/System"
SYSTEM_ROOTS = (
    "/Applications", "/Library", "/private/var", "/private/tmp", "/opt", "/usr/local",
    "/Users/Shared", DOWNLOADED_BY_MACOS,
)
SYSTEM_NAMES = {
    "/Applications": "Aplicativos instalados",
    "/Library": "Biblioteca do sistema",
    "/private/var": "Dados temporários e registros do macOS",
    "/private/tmp": "Arquivos temporários",
    "/opt": "Homebrew e ferramentas do Terminal",
    "/usr/local": "Ferramentas em /usr/local",
    "/Users/Shared": "Pasta compartilhada entre usuários",
    DOWNLOADED_BY_MACOS: "Recursos baixados pelo macOS",
}
GROUP_NAMES = {
    "category": "Categoria conhecida", "app": "Aplicativo", "personal": "Pasta pessoal",
    "trash": "Lixeira", "other": "Outras pastas",
}
_APP_FOLDERS = ("/Applications", "/Applications/Utilities", "~/Applications", "/System/Applications")
_TEAM_PREFIX = re.compile(r"^[A-Z0-9]{10}\.")


class Item(NamedTuple):
    id: str
    name: str
    group: str
    roots: tuple
    recursive: bool = True


def installed_apps() -> list[dict]:
    """Nome e identificador dos aplicativos, para reconhecer as pastas deles."""
    apps = []
    for folder in _APP_FOLDERS:
        for path in glob.glob(os.path.join(os.path.expanduser(folder), "*.app")):
            info = read_plist(os.path.join(path, "Contents", "Info.plist"))
            bundle_id = info.get("CFBundleIdentifier")
            if isinstance(bundle_id, str) and bundle_id:
                apps.append({"name": os.path.basename(path)[:-4], "bundle_id": bundle_id})
    return apps


def _subfolders(path: str) -> list[str]:
    try:
        with os.scandir(path) as entries:
            return sorted(entry.path for entry in entries if entry.is_dir(follow_symlinks=False))
    except OSError:
        return []


def _app_identity(folder: str, apps: list[dict]) -> tuple[str, str]:
    """(identificador fixo, nome) do aplicativo dono de uma pasta da Biblioteca."""
    base = _TEAM_PREFIX.sub("", folder)
    base = base[len("group."):] if base.startswith("group.") else base
    lowered = base.casefold()
    match = None
    for app in apps:
        bundle_id = app["bundle_id"].casefold()
        if (
            lowered == bundle_id
            or lowered.startswith(bundle_id + ".")
            or lowered == app["name"].casefold()
        ) and (match is None or len(bundle_id) > len(match["bundle_id"])):
            match = app
    if match:
        return f"app:{match['bundle_id'].casefold()}", match["name"]
    return f"app:{lowered}", base


def build_items(
    home: str, system_roots, apps: list[dict], known_owners: dict | None = None
) -> list[Item]:
    """
    Lista os itens do mapa. As pastas podem se conter; a medição as separa.

    ``known_owners`` guarda, entre medições, o dono de cada pasta de aplicativo:
    sem isso, um app reinstalado mudaria de identidade no meio do caminho.
    """
    known_owners = {} if known_owners is None else known_owners
    items = []
    for key, (name, patterns) in CATEGORIES.items():
        roots = []
        for pattern in patterns:
            expanded = home + pattern[1:]
            found = glob.glob(expanded) if "*" in expanded else [expanded]
            roots.extend(path for path in sorted(found) if os.path.isdir(path))
        if roots:
            items.append(Item(key, name, "category", tuple(roots)))

    taken = {root for item in items for root in item.roots}
    library = os.path.join(home, "Library")
    owners: dict[str, tuple[str, list]] = {}
    loose = [home, library]
    for parent in APP_PARENTS:
        loose.append(os.path.join(library, parent))
        for path in _subfolders(os.path.join(library, parent)):
            if path in taken:
                continue
            key, name = known_owners.setdefault(
                path, _app_identity(os.path.basename(path), apps)
            )
            owners.setdefault(key, (name, []))[1].append(path)
    items.extend(Item(key, name, "app", tuple(roots)) for key, (name, roots) in owners.items())

    for path in _subfolders(home):
        name = os.path.basename(path)
        if name == "Library":
            continue
        if name in PERSONAL_FOLDERS:
            items.append(
                Item(f"personal:{name.casefold()}", PERSONAL_FOLDERS[name], "personal", (path,))
            )
        elif name == ".Trash":
            items.append(Item("trash", "Lixeira", "trash", (path,)))
        else:
            items.append(Item(f"home:{name.casefold()}", f"Pasta {name}", "other", (path,)))

    for path in _subfolders(library):
        name = os.path.basename(path)
        if name == "CloudStorage":
            items.append(
                Item("library:cloudstorage", "Arquivos da nuvem guardados no Mac", "other", (path,))
            )
        elif name not in APP_PARENTS:
            items.append(Item(f"library:{name.casefold()}", f"Biblioteca: {name}", "other", (path,)))

    for path in system_roots:
        if os.path.isdir(path):
            items.append(
                Item(f"system:{path}", SYSTEM_NAMES.get(path, path), "other", (path,))
            )
    items.append(
        Item("loose", "Arquivos soltos na pasta do usuário", "other",
             tuple(path for path in loose if os.path.isdir(path)), recursive=False)
    )
    return items


def measure_items(
    items: list[Item], *, should_stop=None, on_item=None, results: dict | None = None
) -> dict[str, Measurement]:
    """
    Mede cada item, pulando as pastas que pertencem a outro.

    ``results`` pode trazer itens já medidos em uma execução anterior: eles são
    mantidos, e o dicionário recebe cada item novo assim que ele termina.

    Um item interrompido no meio fica fora do resultado: um número parcial
    pareceria encolhimento agora e crescimento na próxima medição.
    """
    claimed = frozenset(root for item in items if item.recursive for root in item.roots)
    seen: set = set()
    results = {} if results is None else results
    for index, item in enumerate(items, start=1):
        if item.id in results:
            continue
        total = Measurement()
        groups: dict = {}
        for root in item.roots:
            part = measure_tree(
                root, skip=claimed, seen=seen, groups=groups, should_stop=should_stop,
                recursive=item.recursive,
            )
            total = Measurement(
                total.bytes + part.bytes, total.files + part.files,
                total.denied + part.denied, part.complete, total.freeable + part.freeable,
            )
            if not part.complete:
                return results
        results[item.id] = total._replace(freeable=total.freeable + settle(groups))
        if on_item is not None:
            on_item(index, item)
    return results


def system_volumes_bytes() -> int | None:
    """Espaço dos volumes do próprio macOS, ou None se não foi possível saber."""
    try:
        code, stdout, _ = run_command(
            ["/usr/sbin/diskutil", "info", "-plist", "/System/Volumes/Data"], timeout=30
        )
        container = plistlib.loads(stdout.encode())["APFSContainerReference"] if code == 0 else ""
        code, stdout, _ = run_command(["/usr/sbin/diskutil", "apfs", "list", "-plist"], timeout=30)
        if code != 0 or not container:
            return None
        for entry in plistlib.loads(stdout.encode())["Containers"]:
            if entry["ContainerReference"] == container:
                return sum(
                    int(volume.get("CapacityInUse", 0))
                    for volume in entry["Volumes"]
                    if {"System", "Preboot", "Recovery", "VM", "Update"} & set(volume["Roles"])
                )
    except (KeyError, TypeError, ValueError, plistlib.InvalidFileException) as exc:
        record_issue(OPERATION, exc)
    return None


def unidentified_bytes(used: int, system: int, measured: int) -> int:
    """
    O que sobra da conta; nunca negativo.

    Cópias alteradas depois de criadas dividem só parte dos blocos, e o macOS não
    diz com quem: elas ainda podem somar um pouco mais que o usado.
    """
    return max(0, used - system - measured)


def _map_path() -> str:
    return os.path.join(data_dir(), "space.json")


def load_space_map() -> dict:
    """Última medição completa guardada, ou vazio."""
    stored = read_json(_map_path(), {})
    latest = stored.get("latest") if isinstance(stored, dict) else None
    if not isinstance(latest, dict):
        return {}
    reveal.register(item.get("path") for item in latest.get("items", []))
    return latest


def summarize(items: list[Item], measured: dict[str, Measurement]) -> dict:
    """Monta o mapa a partir das medições e do espaço em uso agora."""
    usage = get_disk_usage()
    used = max(0, int(usage.get("total_bytes", 0)) - int(usage.get("free_bytes", 0)))
    system = system_volumes_bytes()
    if system is None:
        # Muda pouco de um dia para o outro: o último valor serve.
        system = load_space_map().get("system_bytes")
    system_known = system is not None
    system = system or 0
    total = sum(measured[item.id].bytes for item in items if item.id in measured)
    missing = unidentified_bytes(used, system, total)
    rows = [
        {
            "id": item.id, "name": item.name, "group": item.group,
            "group_name": GROUP_NAMES[item.group], "path": item.roots[0],
            "folders": len(item.roots), "size_bytes": measured[item.id].bytes,
            "size_human": format_size(measured[item.id].bytes),
            "freeable_bytes": measured[item.id].freeable,
            "freeable_human": format_size(measured[item.id].freeable),
            "denied": measured[item.id].denied,
        }
        for item in items
        if item.id in measured and measured[item.id].bytes >= MIN_ITEM_BYTES
    ]
    rows.sort(key=lambda row: row["size_bytes"], reverse=True)
    return {
        "ts": time.time(),
        "used_bytes": used, "used_human": format_size(used),
        "system_bytes": system if system_known else None,
        "system_human": format_size(system) if system_known else "um valor que não foi possível ler",
        "measured_bytes": total, "measured_human": format_size(total),
        "unidentified_bytes": missing, "unidentified_human": format_size(missing),
        "denied": sum(part.denied for part in measured.values()),
        "items": rows[:TOP_ITEMS],
    }


def store(result: dict) -> None:
    write_json_atomic(_map_path(), {"version": 1, "latest": result})


def scan_space() -> dict:
    """Mede tudo, guarda o resultado e devolve o mapa para o Dashboard."""
    progress.start(OPERATION, "Medindo o espaço de cada pasta e aplicativo…")
    try:
        items = build_items(os.path.expanduser("~"), SYSTEM_ROOTS, installed_apps())
        measured = measure_items(
            items,
            should_stop=lambda: progress.is_cancelled(OPERATION),
            on_item=lambda index, item: progress.update(OPERATION, index, f"Medindo: {item.name}"),
        )
        if progress.is_cancelled(OPERATION):
            return {"cancelled": True}
        result = summarize(items, measured)
        store(result)
        reveal.register(row["path"] for row in result["items"])
        return result
    finally:
        progress.finish(OPERATION)
