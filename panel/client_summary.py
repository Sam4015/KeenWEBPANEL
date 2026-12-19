"""Read-only presentation of one router with independent management connections."""
from urllib.parse import urlsplit

from .models import Connection, DOMAIN_RE, PanelLink


def latest(connections, field, timestamp):
    candidates = [c for c in connections if getattr(c, field) not in (None, "", [])]

    def rank(c):
        when = getattr(c, timestamp)
        return (c.status == Connection.Status.ONLINE, when.timestamp() if when else 0,
                bool(c.wg_peer_id), -c.pk)

    return max(candidates, key=rank, default=None)


def connection_state(connections):
    states = {c.status for c in connections}
    if Connection.Status.ONLINE in states:
        return Connection.Status.ONLINE
    if states == {Connection.Status.OFFLINE}:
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
    status = connection_state(connections)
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
    return {
        "router": router, "connections": connections, "peer": peer, "wg_connection": wg,
        "other_connections": others, "status": status, "status_label": status.label,
        "device_model": model.device_model if model else "", "firmware": firmware, "uptime": uptime,
        "checked": checked, "interfaces": interfaces or wg or next(iter(connections), None),
        "panels": panels, "router_links": links, "extra_links": [p for p in panels if p.kind == PanelLink.Kind.EXTRA],
        "routes": routes, "router_app": shortcut, "apps": [a for a in apps if a != shortcut],
        "updates": [c for c in connections if c.firmware_update_available],
        "partial": status == Connection.Status.ONLINE and any(c.status == Connection.Status.OFFLINE for c in connections),
    }
