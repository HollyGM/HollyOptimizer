"""
Combina o app aberto e o vigia, que são processos diferentes.

São travas de arquivo do próprio macOS: somem sozinhas quando o processo
termina, mesmo que ele seja encerrado à força.
"""

import contextlib
import fcntl
import os

from .settings import data_dir


@contextlib.contextmanager
def _locked(name: str, mode: int):
    """Entrega True se conseguiu a trava."""
    try:
        descriptor = os.open(os.path.join(data_dir(), name), os.O_CREAT | os.O_RDWR, 0o600)
    except OSError:
        yield False
        return
    try:
        try:
            fcntl.flock(descriptor, mode)
            acquired = True
        except OSError:
            acquired = False
        yield acquired
    finally:
        os.close(descriptor)


def app_scan():
    """Marca que o app está trabalhando. Várias operações podem marcar ao mesmo tempo."""
    return _locked("app.lock", fcntl.LOCK_SH)


def app_is_scanning() -> bool:
    with _locked("app.lock", fcntl.LOCK_EX | fcntl.LOCK_NB) as free:
        return not free


def watch_run():
    """Entrega True para um único vigia por vez."""
    return _locked("watch.lock", fcntl.LOCK_EX | fcntl.LOCK_NB)
