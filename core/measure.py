"""
Medição de pastas somente por metadados.

Usada para dizer o tamanho do que o app decidiu não limpar e para montar o
mapa do espaço. Nunca abre arquivos, nunca segue atalhos e nunca altera nada:
o resultado daqui não torna nenhum item elegível para limpeza.
"""

import os
import stat
from typing import NamedTuple

# Marca do macOS para itens cujo conteúdo está só na nuvem. Entrar em uma pasta
# assim faria o provedor (iCloud, Google Drive) baixar a listagem.
SF_DATALESS = 0x40000000


class Measurement(NamedTuple):
    bytes: int = 0
    files: int = 0
    denied: int = 0
    complete: bool = True


def _is_dataless(info) -> bool:
    return bool(getattr(info, "st_flags", 0) & SF_DATALESS)


def is_local_folder(info, device: int) -> bool:
    """
    Se vale entrar na pasta: está no mesmo volume e guardada no próprio Mac.

    Um iPhone conectado aparece montado dentro da Biblioteca do usuário; sair
    do volume faria o app ler o aparelho inteiro pelo cabo.
    """
    return info.st_dev == device and not _is_dataless(info)


def measure_tree(
    path: str,
    *,
    skip=frozenset(),
    seen: set | None = None,
    should_stop=None,
    recursive: bool = True,
) -> Measurement:
    """
    Soma o espaço ocupado de fato (blocos), sem sair do volume de ``path``.

    ``skip`` traz pastas medidas por outro item. ``seen`` guarda arquivos com
    vários nomes (hard links) e pode ser compartilhado entre medições, para que
    o mesmo conteúdo não seja somado duas vezes. ``denied`` conta as pastas e
    os arquivos que o macOS não deixou ler.
    """
    seen = set() if seen is None else seen
    total = files = denied = 0

    def add(info) -> None:
        nonlocal total, files
        if info.st_nlink > 1:
            key = (info.st_dev, info.st_ino)
            if key in seen:
                return
            seen.add(key)
        total += info.st_blocks * 512
        files += 1

    try:
        root = os.lstat(path)
    except FileNotFoundError:
        return Measurement()
    except OSError:
        return Measurement(denied=1)
    if not stat.S_ISDIR(root.st_mode):
        add(root)
        return Measurement(total, files)
    if _is_dataless(root):
        return Measurement()

    pending = [path]
    while pending:
        if should_stop is not None and should_stop():
            return Measurement(total, files, denied, False)
        current = pending.pop()
        try:
            with os.scandir(current) as iterator:
                entries = list(iterator)
        except FileNotFoundError:
            continue
        except OSError:
            denied += 1
            continue
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError:
                denied += 1
                continue
            if stat.S_ISDIR(info.st_mode):
                if (
                    recursive
                    and entry.path not in skip
                    and is_local_folder(info, root.st_dev)
                ):
                    pending.append(entry.path)
            else:
                add(info)
    return Measurement(total, files, denied, True)
