"""First contact only. Ordinary RCI and HTTP certificate timers stay independent."""
import hashlib
import socket
from contextlib import contextmanager
from datetime import timedelta

from django.conf import settings
from django.utils import timezone


class LoginBusy(Exception):
    pass


RETRIES = (15, 45, 120)


@contextmanager
def login_lock(peer_id):
    # The panel, manual checks and both systemd workers share a network namespace.
    # This is separate from the ACL lock acquired during HTTPS promotion.
    with socket.socket(socket.AF_UNIX) as lock:
        try:
            key = f"{settings.KEEN_WG_LOCK}:{peer_id}".encode()
            lock.bind(b"\0keen-panel-login-" + hashlib.sha256(key).digest())
        except OSError:
            raise LoginBusy("Вход уже проверяется. Дождитесь результата в карточке.") from None
        yield


def next_check(connection, transient):
    if not connection.wg_setup_started:
        return {}
    if connection.status == "unknown":
        return {}
    n = connection.wg_retries
    if transient and connection.status == "offline" and n < len(RETRIES):
        return {"wg_retry_at": timezone.now() + timedelta(seconds=RETRIES[n]), "wg_retries": n + 1}
    return {"wg_setup_started": None, "wg_retry_at": None, "wg_retries": 0}


def stage(peer, profile):
    """Distinguish a recent handshake, authenticated access and actionable failures."""
    if not profile:
        return "tunnel"
    if profile.status == "online":
        return "https" if profile.endpoint.startswith("https://") else "http"
    if not peer.handshake:
        return "waiting"
    if peer.tunnel[0] != "online":
        return "disconnected"
    if profile.wg_retry_at:
        return "retry"
    if profile.status == "unknown":
        return "checking"
    from .management.commands.check_status import WG_LOGIN_REFUSED
    from .wg_transport import SNI_MESSAGES
    detail = profile.diagnostic_message
    if detail in SNI_MESSAGES:
        return "name"
    if detail == WG_LOGIN_REFUSED:
        return "password"
    if "401" in detail:
        return "token" if profile.auth_method == "token" else "rights"
    if "403" in detail:
        return "denied"
    if "Сертификат HTTPS" in detail:
        return "certificate"
    return "failed"
