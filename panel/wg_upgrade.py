"""Upgrade a working WireGuard HTTP login without guessing a different router."""
import http.client
import json
import ssl
from copy import copy
from datetime import timedelta
from urllib.parse import urlsplit

from django.db import IntegrityError, transaction

from .models import Connection, ProxyGrant, WireGuardPeer
from .wg_firewall import FirewallError, peer_lock, pending
from .wg_transport import (ROUTER_MODES, acme_name, auto_endpoint, initial_tls,
                           read_peer_pin, router_lan, target, tls_diagnostic)
from .wireguard import HubError


def claim_attempt(connection, now):
    """Reserve one interval across overlapping timer and dashboard refreshes."""
    if connection.wg_https_paused or (connection.wg_https_last_try
                                      and now - connection.wg_https_last_try < timedelta(minutes=180)):
        return False
    if connection.pk and not Connection.objects.filter(
            pk=connection.pk, wg_peer_id=connection.wg_peer_id, endpoint=connection.endpoint,
            username=connection.username, password=connection.password, auth_method=connection.auth_method,
            wg_https_misses=connection.wg_https_misses, wg_https_last_try=connection.wg_https_last_try,
            wg_tls_pin="", wg_peer__deleting=False).update(wg_https_last_try=now):
        return False
    connection.wg_https_last_try = now
    return True


def certificate_name(opener, endpoint):
    """The authenticated router supplies an SNI hint, never a network destination."""
    try:
        with opener.open(endpoint + "/rci/show/acme", timeout=3) as response:
            payload = response.read(16385)
        if len(payload) > 16384:
            return
        data = json.loads(payload)
    except (OSError, ValueError, RecursionError, http.client.HTTPException):
        return
    return acme_name(data, allow_ndns=True)


def verified_https(connection, session, *, just_tried_tls, automatic_at=None):
    """Return a separate, authenticated candidate. Never reuse HTTP cookies on HTTPS."""
    from .management.commands.check_status import probe_connection

    if not connection.wg_peer_id or connection.wg_tls_pin or not connection.endpoint.startswith("http://"):
        return
    # Ephemeral, fixed UI messages only. The HTTP diagnostics stay independent.
    connection.https_issue = "Не удалось подтвердить вход по HTTPS."
    peer = connection.wg_peer
    if peer.tunnel[0] != "online":
        connection.https_issue = "Нет свежего подтверждения связи по WireGuard. Проверьте туннель."
        return
    if (peer.deleting or not session.get("opener")
            or peer.router_id != connection.router_id or not connection.password.startswith("fernet$")):
        return
    try:
        lan = router_lan(peer, urlsplit(connection.endpoint))
        if connection.endpoint != target(peer, "http", 80, lan):
            return
        # A named HTTPS origin always dials the peer IP. For an explicitly
        # selected LAN address, stay on that address and pin the leaf instead.
        if automatic_at is not None and not claim_attempt(connection, automatic_at):
            return
        name = None if lan else certificate_name(session["opener"], connection.endpoint)
        if name:
            endpoint, pin = f"https://{name}:443", ""
        elif just_tried_tls:
            session["https_missing"] = True
            return
        elif lan:
            endpoint, pin = auto_endpoint(peer, lan), read_peer_pin(peer, lan)
        else:
            endpoint, pin = initial_tls(peer)
        candidate = copy(connection)
        candidate.diagnostic_message = ""
        candidate.wg_peer = copy(peer)
        candidate.wg_peer.firewall_http = False
        candidate.endpoint, candidate.wg_tls_pin = endpoint, pin
        secure = {}
        ok, _ = probe_connection(candidate, session=secure)
        if not ok or not secure.get("opener"):
            if not pin and secure.get("tls_unavailable"):
                session["https_missing"] = True
            if candidate.diagnostic_message:
                connection.https_issue = candidate.diagnostic_message
            return
        for field in ("device", "model", "title", "release"):
            before, after = session["version"].get(field), secure["version"].get(field)
            if before and after and before != after:
                connection.https_issue = "Данные роутера по HTTP и HTTPS не совпали."
                return
        connection.https_issue = ""
        return candidate, secure
    except OSError as exc:
        connection.https_issue = tls_diagnostic(exc)
        if isinstance(exc, (TimeoutError, ConnectionError, ssl.SSLError)):
            session["https_missing"] = True
    except (ValueError, RecursionError, http.client.HTTPException, HubError):
        return


def promote(connection, candidate):
    """Commit only if the checked profile is still current. No network I/O under the lock."""
    peer = connection.wg_peer
    try:
        with peer_lock(peer.ip), transaction.atomic():
            current = Connection.objects.filter(
                pk=connection.pk, router_id=peer.router_id, wg_peer_id=peer.pk,
                wg_peer__public=peer.public, wg_peer__enabled=True, wg_peer__registered=True,
                wg_peer__deleting=False, wg_peer__firewall_http=peer.firewall_http,
                endpoint=connection.endpoint, wg_tls_pin="", username=connection.username,
                password=connection.password, auth_method=connection.auth_method,
                checked_at=connection.checked_at)
            shortcuts = peer.apps.filter(login_mode__in=ROUTER_MODES)
            lan = router_lan(peer, urlsplit(candidate.endpoint))
            if (shortcuts.count() > 1 or shortcuts.exclude(lan_ip=lan, scheme="http", port=80).exists()
                    or peer.apps.exclude(login_mode__in=ROUTER_MODES).filter(lan_ip=lan, port=443).exists()):
                connection.https_issue = "Проверьте адрес ярлыка Keenetic и другие приложения на порту 443."
                return False
            if not current.update(endpoint=candidate.endpoint, wg_tls_pin=candidate.wg_tls_pin,
                                  wg_auto_lan=None, wg_auto_http=False,
                                  wg_https_misses=0, wg_https_last_try=None):
                connection.https_issue = "Данные подключения изменились. Обновите карточку и повторите проверку."
                return False
            WireGuardPeer.objects.filter(pk=peer.pk).update(firewall_http=False)
            ProxyGrant.objects.filter(app__in=shortcuts).delete()
            shortcuts.update(scheme="https", port=443, status="unknown", checked_at=None,
                             check_message="", check_started_at=None)
            pending(peer)
    except (FirewallError, IntegrityError):
        connection.https_issue = "Не удалось сохранить переход. Повторите проверку через минуту."
        return False
    return True
