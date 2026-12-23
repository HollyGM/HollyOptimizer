"""
Regras do vigia: quando medir, quando avisar e o que dizer.

São funções puras sobre um estado em JSON, sem disco, relógio nem notificação,
para que cada regra possa ser testada com datas simuladas.
"""

import time

from .utils import format_size
from .version import BUILD

GB = 1024 ** 3
HOUR = 3600
DAY = 24 * HOUR
ITEM_BYTES = 10 * GB
UNIDENTIFIED_BYTES = 30 * GB
# Um item já avisado precisa cair até aqui para valer um novo aviso de tamanho.
REARM_BYTES = 5 * GB
FULL_EVERY = DAY
FULL_LIMIT = 3 * DAY
GOAL_REPEAT = 3 * DAY
HISTORY_LIMIT = 120
VISIBLE_DAYS = 14 * DAY

UNIDENTIFIED = "unidentified"
GOAL = "goal"
# Categorias em que o app tem uma limpeza ou uma orientação a oferecer.
ACTIONABLE = ("ios_install_cache", "xcode_device_support", "coresimulator", "google_drive_uploads")
GROWTH_GROUPS = ("category", "app")
# Sem o Acesso Total ao Disco, estes somem da lista mesmo existindo.
BEHIND_PERMISSION = ("ios_install_cache", "google_drive_uploads", "docker_containers")


def new_state(now: float) -> dict:
    return {
        "version": 1, "created": now,
        # Referências separadas para "full" (com Acesso Total ao Disco) e
        # "partial": ganhar ou perder a permissão muda o que se enxerga, não o disco.
        "references": {},
        # Compilação que fez a última medição de cada modo: uma versão nova pode
        # dividir os itens de outro jeito, e isso não é crescimento.
        "layout": {},
        # Pasta -> [identificador, nome], para o app manter a identidade mesmo
        # enquanto é reinstalado.
        "owners": {},
        "alerted": [], "unseen": [], "attempt": 0, "failures": 0,
        "last_full": 0, "last_full_free": 0, "cycle": None,
        "goal_alert_ts": 0, "notified_ts": 0,
        "alerts": [], "pending": [], "history": [],
    }


def _freeable(item: dict) -> int:
    """O que o item devolve ao disco. Cópias que dividem blocos não contam."""
    return min(item["bytes"], item.get("freeable", item["bytes"]))


def _elapsed(now: float, since: float) -> float:
    """Tempo decorrido; um relógio que voltou no tempo conta como prazo vencido."""
    return now - since if since <= now else float("inf")


def full_due(state: dict, *, now: float, free: int, on_battery: bool) -> bool:
    last = state["last_full"]
    if on_battery and _elapsed(now, last or state["created"]) < FULL_LIMIT:
        return False
    return (
        bool(state["cycle"])
        or not last
        or _elapsed(now, last) >= FULL_EVERY
        or abs(state["last_full_free"] - free) >= ITEM_BYTES
    )


def _add_alert(state: dict, *, now, item_id, name, title, detail, nav, size) -> dict:
    alert = {
        "item_id": item_id, "name": name, "title": title, "detail": detail, "nav": nav,
        "bytes": size, "ts": now,
    }
    for key in ("alerts", "pending"):
        state[key] = [old for old in state[key] if old["item_id"] != item_id] + [alert]
    return alert


def _drop_alert(state: dict, item_id: str) -> None:
    for key in ("alerts", "pending"):
        state[key] = [alert for alert in state[key] if alert["item_id"] != item_id]


def check_goal(state: dict, *, now: float, free: int, goal_gb: int) -> list[dict]:
    """Aviso de espaço livre abaixo da meta, no máximo a cada 3 dias."""
    if free >= goal_gb * GB:
        _drop_alert(state, GOAL)
        return []
    title = f"O Mac está com {format_size(free)} livres, abaixo da sua meta de {goal_gb} GB."
    if state["goal_alert_ts"] and _elapsed(now, state["goal_alert_ts"]) < GOAL_REPEAT:
        for alert in state["alerts"] + state["pending"]:
            if alert["item_id"] == GOAL:
                alert["title"] = title
        return []
    state["goal_alert_ts"] = now
    return [_add_alert(
        state, now=now, item_id=GOAL, name="Espaço livre", nav="junk-panel", size=free,
        title=title,
        detail="A tela Lixo do Sistema mostra o que dá para limpar com segurança.",
    )]


def drop_handled(state: dict, solved: dict) -> None:
    """Retira os avisos de itens que o usuário limpou pelo app depois do aviso."""
    for alert in state["alerts"] + state["pending"]:
        if alert["ts"] <= solved.get(alert["item_id"], 0):
            _drop_alert(state, alert["item_id"])


def drop_solved(state: dict, items: dict, *, access: bool, only=None, unknown=()) -> None:
    """Retira o aviso do item que diminuiu bastante desde que o aviso foi dado."""
    for alert in state["alerts"] + state["pending"]:
        key = alert["item_id"]
        if key == GOAL or key in unknown or (only is not None and key not in only):
            continue
        item = items.get(key)
        if item is None:
            hidden = not access and (key in BEHIND_PERMISSION or key.startswith("app:"))
            if hidden or key == UNIDENTIFIED:
                continue
            size = 0
        elif item["denied"] and not access:
            # Bloqueado parece vazio, mas não foi resolvido.
            continue
        else:
            size = _freeable(item)
        if size < ITEM_BYTES or size <= alert["bytes"] - ITEM_BYTES:
            _drop_alert(state, key)


def _day(ts: float) -> str:
    return time.strftime("%d/%m", time.localtime(ts))


def evaluate(
    state: dict, *, now: float, items: dict, unidentified: int | None, muted, access: bool,
    unknown=(),
) -> list[dict]:
    """
    Compara uma medição completa com as referências e devolve os avisos novos.

    ``unknown`` traz os itens que não puderam ser medidos, e ``unidentified`` é
    None quando a conta não é confiável: nada disso é comparado.
    """
    mode = "full" if access else "partial"
    references = state["references"].setdefault(mode, {})
    same_layout = bool(references) and state["layout"].get(mode) == BUILD
    state["layout"][mode] = BUILD
    measured = dict(items)
    if unidentified is not None:
        measured[UNIDENTIFIED] = {"bytes": unidentified, "denied": 0}
    drop_solved(state, measured, access=access, unknown=unknown)

    alerts = []
    alerted = set(state["alerted"])
    unseen = set(state["unseen"])
    gone = {
        key: {"name": "", "group": "", "bytes": 0, "freeable": 0, "denied": 0}
        for key in references
        if key not in items and key != UNIDENTIFIED and key not in unknown
    }
    for key, item in {**items, **gone}.items():
        size, denied = item["bytes"], item["denied"]
        real = _freeable(item)
        current = {"bytes": size, "freeable": real, "denied": denied, "ts": now}
        if size < REARM_BYTES and not denied:
            alerted.discard(key)
        old = references.get(key)
        if old is None and same_layout and key not in unseen:
            # Não existia na medição anterior: cresceu a partir do zero.
            old = references[key] = {
                "bytes": 0, "freeable": 0, "denied": 0, "ts": state["last_full"] or now,
            }
        unseen.discard(key)
        if old is None or (old["denied"] and not denied):
            # Primeira medição, ou passou a ser legível: não há com o que comparar.
            references[key] = current
        elif size < old["bytes"]:
            if denied <= old["denied"]:
                references[key] = current
            continue
        else:
            # Fazer ou apagar uma cópia muda o que é liberável, não o ocupado. A
            # referência acompanha essa parte, e só o resto conta como crescimento.
            old["freeable"] = max(
                min(old.get("freeable", real), real), real - (size - old["bytes"])
            )
        if key in muted:
            references[key] = current
            alerted.add(key)
            continue
        if item["group"] not in GROWTH_GROUPS:
            continue

        nav = "junk-panel" if key in ACTIONABLE else ""
        name = item["name"]
        grown = 0
        if references[key] is old:
            grown = real - old["freeable"]
        if grown >= ITEM_BYTES:
            title = (
                f"{name} cresceu {format_size(grown)} desde {_day(old['ts'])} "
                f"e ocupa {format_size(real)}."
            )
        elif nav and real >= ITEM_BYTES and key not in alerted:
            title = f"{name} ocupa {format_size(real)}."
        else:
            continue
        references[key] = current
        alerted.add(key)
        alerts.append(_add_alert(
            state, now=now, item_id=key, name=name, title=title, nav=nav, size=real,
            detail=(
                "O app tem uma limpeza ou orientação para este item." if nav else
                "Este item aparece no Mapa do espaço. O que apagar depende do próprio aplicativo."
            ),
        ))

    unseen.update(key for key in unknown if key not in references)
    state["alerted"] = sorted(alerted)
    state["unseen"] = sorted(unseen)
    if unidentified is not None:
        alerts.extend(_check_unidentified(state, references, now, unidentified, muted, access))
    return alerts


def _check_unidentified(state, references, now, size, muted, access) -> list[dict]:
    current = {"bytes": size, "denied": 0, "ts": now}
    old = references.get(UNIDENTIFIED)
    if UNIDENTIFIED in muted:
        references[UNIDENTIFIED] = current
        return []
    if old is not None and size < old["bytes"]:
        references[UNIDENTIFIED] = current
        return []
    first = old is None
    if first and size < UNIDENTIFIED_BYTES:
        references[UNIDENTIFIED] = current
        return []
    if size <= UNIDENTIFIED_BYTES or (not first and size - old["bytes"] < ITEM_BYTES):
        return []
    references[UNIDENTIFIED] = current
    return [_add_alert(
        state, now=now, item_id=UNIDENTIFIED, name="Espaço não identificado", size=size,
        title=f"{format_size(size)} do disco não foram identificados.",
        detail=(
            "São arquivos que nenhum aplicativo ou pasta medida explica." if access else
            "O app está sem o Acesso Total ao Disco, que permite ler a maior parte."
        ),
        nav="" if access else "permissions-panel",
    )]


def notification_due(state: dict, *, now: float) -> bool:
    return not state["notified_ts"] or _elapsed(now, state["notified_ts"]) >= DAY


def take_notification(state: dict, *, now: float, muted, only=None) -> str:
    """Texto da notificação do dia, ou vazio. O que não couber hoje espera na fila."""
    if not notification_due(state, now=now):
        return ""
    chosen = [
        alert for alert in state["pending"]
        if alert["item_id"] not in muted and (only is None or alert["item_id"] in only)
    ]
    if not chosen:
        return ""
    state["pending"] = [
        alert for alert in state["pending"] if only is not None and alert not in chosen
    ]
    state["notified_ts"] = now
    titles = [alert["title"] for alert in chosen]
    text = " ".join(titles[:3])
    if len(titles) > 3:
        text += f" Há mais {len(titles) - 3} aviso(s) no app."
    return f"{text} Clique para ver."


def visible_alerts(state: dict, *, now: float, muted) -> list[dict]:
    """Avisos ainda atuais para o topo do Dashboard, do mais novo ao mais antigo."""
    return sorted(
        (
            alert for alert in state["alerts"]
            if alert["item_id"] not in muted and now - alert["ts"] < VISIBLE_DAYS
        ),
        key=lambda alert: alert["ts"], reverse=True,
    )
