"""Read-only presentation of one router with independent management connections."""
from urllib.parse import urlsplit
from hashlib import sha256

from .wg_onboarding import stage

from django.template.defaultfilters import filesizeformat
from django.utils import timezone

from .models import Connection, DOMAIN_RE, PanelLink


def latest(connections, field, timestamp):
    candidates = [c for c in connections if getattr(c, field) not in (None, "", [])]

    def rank(c):
        when = getattr(c, timestamp)
        return (c.status == Connection.Status.ONLINE, when.timestamp() if when else 0,
                bool(c.wg_peer_id), -c.pk)

    return max(candidates, key=rank, default=None)


def connection_state(connections, peer=None):
    states = {c.status for c in connections}
    if Connection.Status.ONLINE in states or (peer and peer.tunnel[0] == "online"):
        return Connection.Status.ONLINE
    if states == {Connection.Status.OFFLINE} or (not states and peer and peer.tunnel[0] == "offline"):
        return Connection.Status.OFFLINE
    return Connection.Status.UNKNOWN


def https_origin(connection):
    # Never turn the certificate hostname of a WireGuard connection into a public link.
    if connection.wg_peer_id or connection.method != Connection.Method.DIRECT:
        return ""
    try:
        url = urlsplit(connection.endpoint)
        if (url.scheme != "https" or not DOMAIN_RE.fullmatch(url.hostname or "")
                or url.username is not None or url.path not in ("", "/") or url.query or url.fragment):
            return ""
        port = f":{url.port}" if url.port not in (None, 443) else ""
        return f"https://{url.hostname}{port}/"
    except ValueError:
        return ""


def service_label(host):
    if host.endswith((".keenetic.pro", ".keenetic.link", ".keenetic.name")):
        return "KeenDNS"
    if host.endswith((".netcraze.link", ".netcraze.pro")):
        return "CrazeDNS"
    return "HTTPS"


def client_summary(router, panels):
    connections = sorted(router.connections.all(), key=lambda c: c.pk)
    peer = getattr(router, "wg", None)
    apps = sorted(peer.apps.all(), key=lambda a: a.icon_kind_order) if peer else []
    wg = next((c for c in connections if peer and c.wg_peer_id == peer.pk), None)
    others = [c for c in connections if not c.wg_peer_id]
    status = connection_state(connections, peer)
    model = latest(connections, "device_model", "checked_at")
    firmware = latest(connections, "firmware", "firmware_at")
    uptime = latest(connections, "uptime_seconds", "diagnostics_at")
    interfaces = latest(connections, "interfaces_data", "interfaces_at")
    checked = latest(connections, "checked_at", "checked_at")
    # Keep all registered links editable, even when two lead to the same web UI.
    shortcut = next((app for app in apps if app.icon_kind == "keenetic"), None)
    links = [p for p in panels if p.kind == PanelLink.Kind.ROUTER]
    origins = {f"https://{p.domain.lower()}/": p.name or p.domain for p in links}
    for c in others:
        origin = https_origin(c)
        address = urlsplit(origin)
        c.origin_host = address.netloc
        c.access_label = (service_label(address.hostname or "")
                          if c.method == Connection.Method.DIRECT else c.get_method_display())
        if origin:
            origins.setdefault(origin, "Keenetic")
    routes = []
    if shortcut:
        routes.append({"app": shortcut, "label": "WireGuard"})
    for url, name in origins.items():
        address = urlsplit(url)
        host = address.netloc
        label = service_label(address.hostname or "")
        routes.append({"url": url, "label": host if len(origins) > 1 else label, "name": name, "host": host})
    live = live_status(peer, connections) if peer else None
    local_names = {a.name.casefold() for a in apps}
    for link in panels:
        label = link.name.casefold()
        link.offer_vpn = peer and label not in local_names and not (shortcut and label in {"keenui", "keenetic"})
    return {
        "live": live,
        "router": router, "connections": connections, "peer": peer, "wg_connection": wg,
        "other_connections": others, "status": status, "status_label": live["label"] if live else status.label,
        "device_model": model.device_model if model else "", "firmware": firmware, "uptime": uptime,
        "checked": checked, "interfaces": interfaces or wg or next(iter(connections), None),
        "panels": panels, "router_links": links, "extra_links": [p for p in panels if p.kind == PanelLink.Kind.EXTRA],
        "routes": routes, "router_app": shortcut, "apps": [a for a in apps if a != shortcut],
        "updates": [c for c in connections if c.firmware_update_available],
        "partial": status == Connection.Status.ONLINE and any(c.status == Connection.Status.OFFLINE for c in connections),
    }


def live_status(peer, connections):
    """Public status fields only. Polling the card must never probe the router."""
    def stamp(value, fmt="%d.%m.%Y %H:%M:%S"):
        return timezone.localtime(value).strftime(fmt) if value else "—"

    wg = next((c for c in connections if c.wg_peer_id == peer.pk), None)
    state = connection_state(connections, peer)
    online = any(c.status == "online" for c in connections)
    checked = max((c.checked_at for c in connections if c.checked_at), default=None)
    tunnel, detail = peer.tunnel
    rci = "Не настроен"
    if wg:
        rci = {"unknown": "Ожидает проверки", "offline": "Недоступен"}.get(wg.status, wg.get_status_display())
    step = stage(peer, wg)
    # Refresh action forms when a diagnosis changes, even offline -> offline.
    # Never include credentials, certificate names or keys in public status data.
    revision = (step, wg.pk if wg else None, wg.wg_retries if wg else None,
                wg.checked_at if wg and wg.status == "offline" else None,
                wg.diagnostic_message if wg and wg.status == "offline" else "")
    return {
        "step": step, "revision": sha256(repr(revision).encode()).hexdigest()[:20],
        "tunnel": tunnel, "tunnel_label": "Онлайн" if tunnel == "online" else detail,
        "state": state, "label": "VPN онлайн" if state == "online" and not online else state.label,
        "partial": state == "online" and any(c.status == "offline" for c in connections),
        "connections": {str(c.pk): {"status": c.status, "label": c.get_status_display()} for c in connections},
        "joined": bool(peer.handshake),
        "fields": {
            "registered": "Есть" if peer.registered else "Нет",
            "checked": "Проверено " + stamp(checked, "%d.%m %H:%M") if checked else "",
            "handshake": stamp(peer.handshake), "refreshed": stamp(peer.checked_at),
            "traffic": f"{filesizeformat(peer.rx)} / {filesizeformat(peer.tx)}",
            "rci": rci,
            "rci_checked": stamp(wg.checked_at if wg else None, "%d.%m %H:%M"),
            "rci_note": wg.diagnostic_message if wg else "",
            "rules": peer.firewall_message, "rules_checked": stamp(peer.firewall_checked_at, "%d.%m %H:%M"),
        },
    }
