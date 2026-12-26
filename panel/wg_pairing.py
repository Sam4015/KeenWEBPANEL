"""Recognise a second tunnel in an existing authenticated HTTPS session.

Evidence lives only for the current refresh. Never try names from the owner's
other cards on an unrelated device, or retain an index after client deletion.
"""
import http.client
import json
import logging
import re
from ipaddress import IPv4Address
from urllib.parse import urlsplit

from cryptography.fernet import InvalidToken

from .models import Connection
from .wg_onboarding import LoginBusy, login_lock
from .wg_transport import DEVICE_NAME, NDNS_NAME, SNI_MESSAGES, auto_endpoint, pending_profile
from .wireguard import HubError, network

logger = logging.getLogger(__name__)
DEVICE = re.compile(r"Wireguard[0-9]{1,5}", re.I | re.ASCII)


def match(source, rows, opener):
    """Match one waiting peer by its exact tunnel IP and public key, never by display name."""
    origin = urlsplit(source.endpoint)
    peer = source.wg_peer
    if (not peer or peer.router_id != source.router_id or peer.deleting or peer.tunnel[0] != "online" or source.wg_tls_pin
            or source.status != "online" or origin.scheme != "https" or origin.port != 443
            or not (DEVICE_NAME.fullmatch(origin.hostname or "") or NDNS_NAME.fullmatch(origin.hostname or ""))):
        return
    net = network()
    devices = {}
    seen = set()
    for row in rows:
        device = row.get("id") or row.get("interface-name")
        address = row.get("address")
        if not isinstance(device, str) or not DEVICE.fullmatch(device):
            continue
        if device.lower() in seen or len(seen) >= 256:
            return
        seen.add(device.lower())
        if not isinstance(address, str) or address == peer.ip:
            continue
        try:
            if IPv4Address(address) in net:
                devices.setdefault(address, []).append((device, row))
        except ValueError:
            continue
    if not devices:
        return
    pending = Connection.objects.filter(
        router__owner_id=source.router.owner_id, wg_peer__deleting=False,
        wg_peer__enabled=True, wg_peer__registered=True, wg_tls_pin="pending",
        status="offline", diagnostic_message__in=SNI_MESSAGES, auth_method="digest",
        wg_peer__router__wireguardlease__ip__in=list(devices),
    ).exclude(router_id=source.router_id).select_related("wg_peer__router__wireguardlease")
    candidates = list(pending[:2])
    if len(candidates) != 1:
        return
    target = candidates[0]
    other = target.wg_peer
    if (target.router_id != other.router_id or other.tunnel[0] != "online" or not other.public
            or not target.username or not target.password.startswith("fernet$")
            or target.endpoint != auto_endpoint(other) or len(devices[other.ip]) != 1):
        return
    device, row = devices[other.ip][0]
    wg = row.get("wireguard")
    # Some versions omit WireGuard details in the list. Read exactly one
    # matching interface with this session, without opening another login.
    if wg is None or (isinstance(wg, dict) and "public-key" not in wg):
        try:
            with opener.open(source.endpoint + "/rci/show/interface/" + device, timeout=3) as response:
                raw = response.read(65537)
            if len(raw) > 65536:
                return
            detail = json.loads(raw)
        except (OSError, ValueError, RecursionError, http.client.HTTPException):
            return
        if not isinstance(detail, dict) or detail.get("id") != device or detail.get("address") != other.ip:
            return
        wg = detail.get("wireguard")
    if isinstance(wg, dict) and wg.get("public-key") == other.public:
        return target


def finish(source, target, refresh):
    """Revalidate both cards under the target's first-login lock."""
    try:
        with login_lock(target.wg_peer_id):
            owner = source.router.owner_id
            if not Connection.objects.filter(
                    pk=source.pk, router_id=source.router_id, router__owner_id=owner,
                    wg_peer_id=source.wg_peer_id, wg_peer__public=source.wg_peer.public,
                    wg_peer__enabled=True, wg_peer__registered=True, wg_peer__deleting=False,
                    endpoint=source.endpoint, checked_at=source.checked_at, status="online").exists():
                return
            if not pending_profile(target).filter(
                    router_id=target.router_id, router__owner_id=owner, wg_peer__router_id=target.router_id,
                    router__wireguardlease__ip=target.wg_peer.ip, checked_at=target.checked_at,
                    status="offline", diagnostic_message__in=SNI_MESSAGES).exists():
                return
            refresh(target, manual_https=False, paired_name=urlsplit(source.endpoint).hostname)
    except LoginBusy:
        return
    except (OSError, ValueError, HubError, InvalidToken, http.client.HTTPException) as error:
        # The original card succeeded independently. Do not log endpoints or credentials.
        logger.warning("Skipped WireGuard pairing (%s)", type(error).__name__)
