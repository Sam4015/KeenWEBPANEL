"""Upgrade a working WireGuard HTTP login without guessing a different router."""
import http.client
import json
import re
from copy import copy
from urllib.parse import urlsplit

from django.db import IntegrityError, transaction

from .models import Connection, ProxyGrant, WireGuardPeer
from .wg_firewall import FirewallError, peer_lock, pending
from .wg_transport import (DEVICE_NAME, ROUTER_MODES, auto_endpoint, initial_tls,
                           read_peer_pin, router_lan, target)
from .wireguard import HubError

NDNS_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.](?:keenetic|netcraze)[.]link")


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
    acme = data.get("acme") if isinstance(data, dict) else None
    if not isinstance(acme, dict):
        return
    name = acme.get("default-domain")
    if (acme.get("default-domain-certificate-valid") is True
            and isinstance(name, str) and DEVICE_NAME.fullmatch(name.lower())):
        return name.lower()
    name = acme.get("ndns-domain")
    if (acme.get("ndns-domain-acme") is True and acme.get("ndns-domain-error") is False
            and isinstance(name, str) and NDNS_NAME.fullmatch(name.lower())):
        return name.lower()


def verified_https(connection, session, *, just_tried_tls):
    """Return a separate, authenticated candidate. Never reuse HTTP cookies on HTTPS."""
    from .management.commands.check_status import probe_connection

    if not connection.wg_peer_id or connection.wg_tls_pin or not connection.endpoint.startswith("http://"):
        return
    peer = connection.wg_peer
    if (peer.deleting or peer.tunnel[0] != "online" or not session.get("opener")
            or peer.router_id != connection.router_id or not connection.password.startswith("fernet$")):
        return
    try:
        lan = router_lan(peer, urlsplit(connection.endpoint))
        if connection.endpoint != target(peer, "http", 80, lan):
            return
        # A named HTTPS origin always dials the peer IP. For an explicitly
        # selected LAN address, stay on that address and pin the leaf instead.
        name = None if lan else certificate_name(session["opener"], connection.endpoint)
        if name:
            endpoint, pin = f"https://{name}:443", ""
        elif just_tried_tls:
            return
        elif lan:
            endpoint, pin = auto_endpoint(peer, lan), read_peer_pin(peer, lan)
        else:
            endpoint, pin = initial_tls(peer)
        candidate = copy(connection)
        candidate.wg_peer = copy(peer)
        candidate.wg_peer.firewall_http = False
        candidate.endpoint, candidate.wg_tls_pin = endpoint, pin
        secure = {}
        ok, _ = probe_connection(candidate, session=secure)
        if not ok or not secure.get("opener"):
            return
        for field in ("device", "model", "title", "release"):
            before, after = session["version"].get(field), secure["version"].get(field)
            if before and after and before != after:
                return
        return candidate, secure
    except (OSError, ValueError, RecursionError, http.client.HTTPException, HubError):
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
                return False
            if not current.update(endpoint=candidate.endpoint, wg_tls_pin=candidate.wg_tls_pin,
                                  wg_auto_lan=None, wg_auto_http=False):
                return False
            WireGuardPeer.objects.filter(pk=peer.pk).update(firewall_http=False)
            ProxyGrant.objects.filter(app__in=shortcuts).delete()
            shortcuts.update(scheme="https", port=443, status="unknown", checked_at=None,
                             check_message="", check_started_at=None)
            pending(peer)
    except (FirewallError, IntegrityError):
        return False
    return True
