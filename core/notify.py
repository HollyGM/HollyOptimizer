"""
Notificações do macOS em nome do HollyOptimizer.

Só funcionam no aplicativo compilado: fora dele o macOS não sabe quem está
avisando. A permissão é do usuário; se ele negar, o aviso fica só no Dashboard.
"""

import threading

from .diagnostics import record_issue
from .version import BUNDLE_IDENTIFIER

_STATUS = {0: "not_asked", 1: "denied"}
_delegate = None


def _center():
    """Central de notificações, ou None fora do aplicativo compilado."""
    try:
        from Foundation import NSBundle

        if NSBundle.mainBundle().bundleIdentifier() != BUNDLE_IDENTIFIER:
            return None
        import UserNotifications

        return UserNotifications.UNUserNotificationCenter.currentNotificationCenter()
    except Exception as exc:
        record_issue("notifications", exc)
        return None


def _click_handler():
    """Objeto que recebe o clique. O macOS só guarda uma referência fraca a ele."""
    global _delegate
    if _delegate is None:
        import objc
        from AppKit import NSApplication
        from Foundation import NSObject

        class HollyNotificationDelegate(
            NSObject, protocols=[objc.protocolNamed("UNUserNotificationCenterDelegate")]
        ):
            def userNotificationCenter_didReceiveNotificationResponse_withCompletionHandler_(
                self, center, response, done
            ):
                NSApplication.sharedApplication().performSelectorOnMainThread_withObject_waitUntilDone_(
                    "activateIgnoringOtherApps:", True, False
                )
                done()

        _delegate = HollyNotificationDelegate.alloc().init()
    return _delegate


def handle_clicks() -> None:
    """
    Avisa o macOS de que o app responde ao clique na notificação.

    Precisa valer nos dois processos: no vigia, que envia, e na janela, que abre.
    """
    center = _center()
    if center is None:
        return
    try:
        center.setDelegate_(_click_handler())
    except Exception as exc:
        record_issue("notifications", exc)


def _wait(start, timeout: float):
    """Espera a resposta que o macOS entrega em outra linha de execução."""
    answered = threading.Event()
    answer = []

    def done(*values):
        answer.extend(values)
        answered.set()

    start(done)
    return answer if answered.wait(timeout) else None


def status() -> str:
    """"allowed", "denied", "not_asked", "unavailable" ou "unknown"."""
    center = _center()
    if center is None:
        return "unavailable"
    answer = _wait(
        lambda done: center.getNotificationSettingsWithCompletionHandler_(
            lambda settings: done(int(settings.authorizationStatus()))
        ), 5,
    )
    return _STATUS.get(answer[0], "allowed") if answer else "unknown"


def request_permission() -> str:
    """Mostra o pedido do macOS, que só aparece uma vez, e devolve a situação."""
    center = _center()
    if center is None:
        return "unavailable"
    import UserNotifications

    _wait(
        lambda done: center.requestAuthorizationWithOptions_completionHandler_(
            UserNotifications.UNAuthorizationOptionAlert,
            lambda granted, error: done(bool(granted)),
        ), 60,
    )
    return status()


def send(title: str, body: str) -> bool:
    center = _center()
    if center is None:
        return False
    handle_clicks()
    import UserNotifications

    content = UserNotifications.UNMutableNotificationContent.alloc().init()
    content.setTitle_(title)
    content.setBody_(body)
    # O mesmo identificador substitui o aviso anterior em vez de acumular.
    request = UserNotifications.UNNotificationRequest.requestWithIdentifier_content_trigger_(
        "vigia", content, None
    )
    answer = _wait(
        lambda done: center.addNotificationRequest_withCompletionHandler_(
            request, lambda error: done(str(error) if error else "")
        ), 10,
    )
    if answer and answer[0]:
        record_issue("notifications", RuntimeError(answer[0]))
    return bool(answer) and not answer[0]
