"""
Vigia do espaço: mede com o app fechado e avisa quando algo cresce.

O macOS executa ``HollyOptimizer --vigia`` a cada hora. O processo confere o
espaço livre, mede o disco quando está na hora, avisa e termina. Só lê
metadados: nenhuma função que apague arquivos é carregada aqui.

Este módulo é o único que grava ``watch.json``. O app aberto apenas lê.
"""

import copy
import os
import signal
import time

from . import activity, notify, space_map, watch_rules
from .diagnostics import configure_logging, record_issue
from .measure import Measurement
from .permissions import check_full_disk_access
from .settings import data_dir, load_settings, read_json, write_json_atomic
from .utils import get_disk_usage, run_command
from .version import APP_DISPLAY_NAME

RUN_SECONDS = 600
# Rede de segurança: se uma leitura travar, o macOS encerra o processo.
KILL_SECONDS = 900
SAVE_SECONDS = 5
# Se o app estiver ocupado, espera até 4 minutos em vez de perder a hora inteira.
BUSY_RETRIES = 24
BUSY_SECONDS = 10
# Medição dividida em várias execuções: depois disso, o começo já está velho.
CYCLE_SECONDS = 6 * watch_rules.HOUR
FAILURES_BEFORE_RESET = 3


def _state_path() -> str:
    return os.path.join(data_dir(), "watch.json")


def load_state(now: float | None = None) -> dict:
    """Estado guardado; o que estiver danificado recomeça do zero."""
    fresh = watch_rules.new_state(time.time() if now is None else now)
    stored = read_json(_state_path(), None)
    if not isinstance(stored, dict) or stored.get("version") != fresh["version"]:
        return fresh
    for key, default in fresh.items():
        value = stored.get(key, default)
        expected = (dict, type(None)) if key == "cycle" else (
            (int, float) if isinstance(default, (int, float)) else type(default)
        )
        if not isinstance(value, expected):
            return fresh
        fresh[key] = value
    return fresh


def _on_battery() -> bool:
    _, stdout, _ = run_command(["/usr/bin/pmset", "-g", "batt"], timeout=10)
    return "'Battery Power'" in stdout


class _Stop:
    """Para no limite de tempo ou assim que o app começar uma operação."""

    def __init__(self):
        self.deadline = time.monotonic() + RUN_SECONDS
        self.next_check = 0.0
        self.for_app = False

    def __call__(self) -> bool:
        current = time.monotonic()
        if current >= self.next_check:
            self.next_check = current + 1
            self.for_app = self.for_app or activity.app_is_scanning()
        return self.for_app or current >= self.deadline


def _save(state: dict) -> None:
    write_json_atomic(_state_path(), state)


def _items(state: dict) -> list:
    return space_map.build_items(
        os.path.expanduser("~"), space_map.SYSTEM_ROOTS, space_map.installed_apps(),
        state["owners"],
    )


def _describe(items, measured: dict) -> dict:
    return {
        item.id: {
            "name": item.name, "group": item.group,
            "bytes": measured[item.id].bytes, "freeable": measured[item.id].freeable,
            "denied": measured[item.id].denied,
        }
        for item in items if item.id in measured
    }


def _has_access() -> bool:
    # Só um "não" conclusivo conta como falta de permissão.
    return check_full_disk_access() is not False


def _open_cycle(state: dict, items: list, *, now: float, access: bool) -> dict:
    """Continua a medição interrompida ou começa outra."""
    cycle = state["cycle"]
    if (
        not cycle
        or cycle["access"] != access
        or not 0 <= now - cycle["started"] < CYCLE_SECONDS
    ):
        cycle = {"started": now, "access": access, "done": {}, "skipped": [], "next": ""}
    waiting = [
        item.id for item in items
        if item.id not in cycle["done"] and item.id not in cycle["skipped"]
    ]
    if waiting and waiting[0] == cycle["next"]:
        # Já teve uma execução inteira só para ele e não terminou.
        cycle["skipped"].append(waiting.pop(0))
    cycle["next"] = waiting[0] if waiting else ""
    state["cycle"] = cycle
    return cycle


def _measure(state: dict, *, now: float, free: int, muted) -> bool:
    """Mede o que falta da medição em andamento. True quando ela se completou."""
    access = _has_access()
    items = _items(state)
    cycle = _open_cycle(state, items, now=now, access=access)
    resumed = set(cycle["done"])
    skipped = set(cycle["skipped"])
    wanted = [item for item in items if item.id not in skipped]
    measured = {key: Measurement(*value) for key, value in cycle["done"].items()}
    stop = _Stop()

    last_save = float("-inf")

    def progress(_index, item) -> None:
        # Guardado de tempos em tempos: se o processo for encerrado, pouco se repete.
        nonlocal last_save
        cycle["done"][item.id] = list(measured[item.id])
        if time.monotonic() - last_save >= SAVE_SECONDS:
            _save(state)
            last_save = time.monotonic()

    # A lista inteira vai junto para que cada pasta continue com o seu dono.
    for key in skipped:
        measured[key] = Measurement()
    space_map.measure_items(items, should_stop=stop, on_item=progress, results=measured)
    for key in skipped:
        measured.pop(key, None)
    if any(item.id not in measured for item in wanted):
        if stop.for_app:
            cycle["next"] = ""
        return False

    def compare(target: dict) -> list[dict]:
        result = space_map.summarize(items, measured)
        # Partes medidas em horas diferentes não fecham a conta do disco inteiro.
        reliable = not resumed and not skipped and result["system_bytes"] is not None
        return watch_rules.evaluate(
            target, now=now, items=_describe(items, measured), muted=muted, access=access,
            unidentified=result["unidentified_bytes"] if reliable else None, unknown=skipped,
        )

    # O que foi medido em outra execução pode ter mudado: confere antes de avisar.
    doubtful = resumed & {alert["item_id"] for alert in compare(copy.deepcopy(state))}
    if doubtful:
        for key in doubtful:
            del measured[key]
            del cycle["done"][key]
        for key in skipped:
            measured[key] = Measurement()
        space_map.measure_items(items, should_stop=stop, on_item=progress, results=measured)
        for key in skipped:
            measured.pop(key, None)
        if any(item.id not in measured for item in wanted):
            cycle["next"] = ""
            return False

    compare(state)
    result = space_map.summarize(items, measured)
    space_map.store(result)
    state.update(cycle=None, last_full=now, last_full_free=free)
    state["history"] = (state["history"] + [{
        "ts": now, "free_bytes": free,
        **{key: result[key] for key in (
            "used_bytes", "system_bytes", "measured_bytes", "unidentified_bytes",
        )},
    }])[-watch_rules.HISTORY_LIMIT:]
    return True


def _confirm_queue(state: dict, *, now: float) -> bool:
    """Mede de novo os itens de avisos antigos na fila. False se não deu para conferir."""
    fixed = (watch_rules.GOAL, watch_rules.UNIDENTIFIED)
    stale = {
        alert["item_id"] for alert in state["pending"]
        if alert["ts"] != now and alert["item_id"] not in fixed
    }
    if not stale or not watch_rules.notification_due(state, now=now):
        return True
    items = _items(state)
    measured = {item.id: Measurement() for item in items if item.id not in stale}
    space_map.measure_items(items, should_stop=_Stop(), results=measured)
    if any(item.id not in measured for item in items):
        return False
    watch_rules.drop_solved(
        state, _describe(items, measured), access=_has_access(), only=stale
    )
    return True


def _notify(state: dict, *, now: float, muted, only=None) -> None:
    text = watch_rules.take_notification(state, now=now, muted=muted, only=only)
    try:
        _save(state)
    except OSError as exc:
        # Com o disco cheio, o aviso importa mais do que o registro.
        record_issue("watch", exc)
    if text:
        notify.send(APP_DISPLAY_NAME, text)


def run_once(*, now: float | None = None) -> str:
    """Uma execução do vigia. Devolve o que foi feito, para os testes e o registro."""
    now = time.time() if now is None else now
    with activity.watch_run() as alone:
        if not alone or activity.app_is_scanning():
            return "busy"
        usage = get_disk_usage()
        if not usage.get("total_bytes"):
            return "no_disk"
        free = int(usage["free_bytes"])
        preferences = load_settings()
        muted = preferences["watch_muted"]
        state = load_state(now)
        watch_rules.drop_handled(state, preferences["watch_solved"])
        watch_rules.check_goal(
            state, now=now, free=free, goal_gb=preferences["free_space_goal_gb"]
        )
        if state["attempt"]:
            # A execução anterior foi encerrada no meio; esta pode ser também.
            _notify(state, now=now, muted=muted, only=(watch_rules.GOAL,))

        outcome = "checked"
        try:
            if watch_rules.full_due(state, now=now, free=free, on_battery=_on_battery()):
                state["attempt"] = now
                _save(state)
                complete = _measure(state, now=now, free=free, muted=muted)
                outcome = "measured" if complete else "partial"
            ready = _confirm_queue(state, now=now)
            state["failures"] = 0
        except Exception as exc:
            record_issue("watch", exc)
            outcome, ready = "failed", False
            state["cycle"] = None
            state["failures"] += 1
            if state["failures"] >= FAILURES_BEFORE_RESET:
                kept = {key: state[key] for key in ("created", "notified_ts", "goal_alert_ts")}
                state = {**watch_rules.new_state(now), **kept}
        state["attempt"] = 0
        _notify(state, now=now, muted=muted, only=None if ready else (watch_rules.GOAL,))
        return outcome


def report(*, now: float | None = None) -> dict:
    """O que o Dashboard mostra sobre o vigia."""
    now = time.time() if now is None else now
    state = load_state(now)
    started = os.path.exists(_state_path())
    since = state["last_full"] or state["created"]
    preferences = load_settings()
    watch_rules.drop_handled(state, preferences["watch_solved"])
    return {
        "last_full": state["last_full"],
        "overdue": started and now - since > watch_rules.FULL_LIMIT,
        "alerts": watch_rules.visible_alerts(
            state, now=now, muted=preferences["watch_muted"]
        ),
    }


def main() -> int:
    signal.alarm(KILL_SECONDS)
    configure_logging()
    try:
        for _ in range(BUSY_RETRIES):
            if run_once() != "busy":
                return 0
            time.sleep(BUSY_SECONDS)
        run_once()
        return 0
    except Exception as exc:
        record_issue("watch", exc)
        return 1
