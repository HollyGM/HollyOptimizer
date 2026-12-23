"""
Medição de pastas somente por metadados.

Usada para dizer o tamanho do que o app decidiu não limpar e para montar o
mapa do espaço. Nunca abre arquivos, nunca segue atalhos e nunca altera nada:
o resultado daqui não torna nenhum item elegível para limpeza.
"""

import ctypes
import os
import stat
import struct
from typing import NamedTuple

# Marca do macOS para itens cujo conteúdo está só na nuvem. Entrar em uma pasta
# assim faria o provedor (iCloud, Google Drive) baixar a listagem.
SF_DATALESS = 0x40000000


# Consulta getattrlist (sys/attr.h): metadados do APFS sobre arquivos clonados.
_ATTR_PRIVATE_SIZE = 0x8
_ATTR_CLONE_ID = 0x100
_ATTR_EXT_FLAGS = 0x200
_ATTR_CLONE_COUNT = 0x1000
_OPTIONS = 0x1 | 0x20  # não seguir atalhos; atributos estendidos
_MAY_SHARE_BLOCKS = 0x1
_REPLY = struct.Struct("=IqQQI")


class _AttrList(ctypes.Structure):
    _fields_ = [
        ("count", ctypes.c_ushort), ("reserved", ctypes.c_ushort),
        ("common", ctypes.c_uint32), ("volume", ctypes.c_uint32),
        ("folder", ctypes.c_uint32), ("file", ctypes.c_uint32),
        ("extended", ctypes.c_uint32),
    ]


_REQUEST = _AttrList(5, 0, 0, 0, 0, 0, (
    _ATTR_PRIVATE_SIZE | _ATTR_CLONE_ID | _ATTR_EXT_FLAGS | _ATTR_CLONE_COUNT
))
try:
    _getattrlist = ctypes.CDLL(None).getattrlist
    _getattrlist.argtypes = (
        ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong,
    )
except (AttributeError, OSError):
    _getattrlist = None


class Measurement(NamedTuple):
    """
    ``bytes`` é o espaço ocupado, com cada conjunto de cópias contado uma vez.
    ``freeable`` é o que volta ao disco, no mínimo, se tudo ali for apagado:
    cópias com um par em outro lugar não liberam nada.
    """

    bytes: int = 0
    files: int = 0
    denied: int = 0
    complete: bool = True
    freeable: int = 0


class Clone(NamedTuple):
    id: int
    copies: int
    private: int


def clone_info(path: str) -> Clone | None:
    """
    Dados de um arquivo que divide blocos com outro, ou None se ele é só dele.

    O Finder e muitos programas copiam arquivos sem gravar o conteúdo de novo:
    as cópias apontam para os mesmos blocos, embora cada uma informe o tamanho
    inteiro.
    """
    if _getattrlist is None:
        return None
    reply = ctypes.create_string_buffer(64)
    if _getattrlist(os.fsencode(path), ctypes.byref(_REQUEST), reply, 64, _OPTIONS) != 0:
        return None
    length, private, clone_id, flags, copies = _REPLY.unpack_from(reply)
    if length < _REPLY.size or not flags & _MAY_SHARE_BLOCKS:
        return None
    return Clone(clone_id, copies, max(0, private))


def settle(groups: dict) -> int:
    """Espaço dos conjuntos de cópias que estão inteiros dentro do que foi medido."""
    return sum(size for found, copies, size in groups.values() if found >= copies)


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
    groups: dict | None = None,
    should_stop=None,
    recursive: bool = True,
) -> Measurement:
    """
    Soma o espaço ocupado de fato (blocos), sem sair do volume de ``path``.

    ``skip`` traz pastas medidas por outro item. ``seen`` guarda arquivos com
    vários nomes (hard links) e pode ser compartilhado entre medições, para que
    o mesmo conteúdo não seja somado duas vezes; as cópias que dividem blocos no
    disco entram nele do mesmo jeito. ``denied`` conta as pastas e os arquivos
    que o macOS não deixou ler.

    ``groups`` junta os conjuntos de cópias de várias pastas do mesmo item. Quem
    o passa soma ``settle(groups)`` a ``freeable`` no fim.
    """
    seen = set() if seen is None else seen
    own_groups = groups is None
    groups = {} if groups is None else groups
    total = files = denied = freeable = 0

    def grouped(key, copies: int, size: int) -> None:
        entry = groups.setdefault(key, [0, copies, size])
        entry[0] += 1

    def add(entry_path: str, info) -> None:
        nonlocal total, files, freeable
        size = info.st_blocks * 512
        clone = clone_info(entry_path) if size else None
        private = size if clone is None else min(size, clone.private)
        if info.st_nlink > 1:
            key = (info.st_dev, info.st_ino)
            grouped(key, info.st_nlink, private)
            if key in seen:
                return
            seen.add(key)
        elif clone is not None and clone.copies > 1:
            key = ("clone", info.st_dev, clone.id)
            grouped(key, clone.copies, size - private)
            freeable += private
            if key in seen:
                size = private
            seen.add(key)
        else:
            freeable += private
        total += size
        files += 1

    def result(complete: bool) -> Measurement:
        whole = settle(groups) if own_groups else 0
        return Measurement(total, files, denied, complete, freeable + whole)

    try:
        root = os.lstat(path)
    except FileNotFoundError:
        return Measurement()
    except OSError:
        return Measurement(denied=1)
    if not stat.S_ISDIR(root.st_mode):
        add(path, root)
        return result(True)
    if _is_dataless(root):
        return Measurement()

    pending = [path]
    while pending:
        if should_stop is not None and should_stop():
            return result(False)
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
                add(entry.path, info)
    return result(True)
