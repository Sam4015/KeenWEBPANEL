"""Restrict direct IPv4 management on verified provider interfaces only.

Never change the router's global HTTP policy. Keep WAN denies independent of
the application grants so removing a client does not expose the web console.
"""
import secrets
from ipaddress import IPv4Address

from .management.commands.check_status import _interface_records
from .models import WanDeny, WireGuardPeer
from .wg_acl import FirewallError, UPLINK, ensure, retire
from .wg_transport import router_endpoint
from .wireguard import network


UNKNOWN = "Не удалось определить внешний IPv4 и интерфейс провайдера."
PORTS = "Проверьте порты управления HTTP и HTTPS на роутере."
FORWARDS = "Проверьте переадресации и UPnP для портов управления."
MANUAL = "На внешнем интерфейсе есть другие входящие правила. Проверьте их вручную."
CHANGED = "Настройки изменились при проверке. Проверьте правила на роутере."


def _port(value):
    if (type(value) not in (int, str) or not str(value).isascii() or not str(value).isdigit()
            or len(str(value)) > 5 or not 1 <= int(value) <= 65535):
        raise FirewallError(PORTS)
    return int(value)


def _ports(http, endpoint, *, http_only):
    if not isinstance(http, dict) or not {"port", "ssl", "security-level"}.intersection(http):
        raise FirewallError(PORTS)
    ssl = http.get("ssl", {})
    if not isinstance(ssl, dict):
        raise FirewallError(PORTS)
    ports = {"http": _port(http.get("port", 80)), "https": _port(ssl.get("port", 443))}
    if ports[endpoint.scheme] != endpoint.port or ports["http"] == ports["https"]:
        raise FirewallError(PORTS)
    # RCI itself can use HTTPS even when only HTTP should be filtered on WAN.
    return {ports["http"]} if http_only else set(ports.values())


def _uplinks(records):
    candidates = {}
    for item in records:
        if item.get("global") not in (True, "yes", "true"):
            continue
        name = item.get("id")
        if (not isinstance(name, str) or not UPLINK.fullmatch(name)
                or item.get("security-level") != "public" or name in candidates
                or item.get("connected") not in (True, "yes", "true") or item.get("state") != "up"):
            raise FirewallError(UNKNOWN)
        address = item.get("address")
        try:
            ip = IPv4Address(address)
        except ValueError:
            raise FirewallError(UNKNOWN) from None
        if (address != str(ip) or ip.is_unspecified or ip.is_loopback or ip.is_multicast
                or ip.is_link_local or ip.is_reserved or ip in network()
                or sum(other.get("address") == address for other in records) != 1):
            raise FirewallError(UNKNOWN)
        candidates[name] = address
    if not candidates:
        raise FirewallError(UNKNOWN)
    return candidates


def _check_redirects(data, ports):
    if data == {}:
        return
    if isinstance(data, dict) and set(data) == {"entry"}:
        data = data["entry"]
    if not isinstance(data, list):
        raise FirewallError(FORWARDS)
    for row in data:
        if not isinstance(row, dict) or row.get("protocol") not in ("tcp", "udp"):
            raise FirewallError(FORWARDS)
        if row["protocol"] == "udp":
            continue
        # A range, DMZ or unknown mapping cannot be assumed harmless.
        if any("range" in k or "end" in k or "through" in k for k in row):
            raise FirewallError(FORWARDS)
        try:
            mapped = {_port(row["port"]), _port(row.get("to-port", row["port"]))}
        except (KeyError, FirewallError):
            raise FirewallError(FORWARDS) from None
        if ports & mapped:
            raise FirewallError(FORWARDS)


def plan(api):
    records = _interface_records(api.request("show/interface"))
    if [r.get("id") for r in records if r.get("address") == api.peer.ip] != [api.device]:
        raise FirewallError(UNKNOWN)
    uplinks = _uplinks(records)
    ip = api.request("show/rc/ip")
    if not isinstance(ip, dict):
        raise FirewallError(PORTS)
    ports = _ports(ip.get("http"), router_endpoint(api.peer), http_only=api.peer.wan_http_only)
    _check_redirects(ip.get("static", []), ports)
    _check_redirects(api.request("show/upnp/redirect"), ports)
    return {(name, address, port) for name, address in uplinks.items() for port in ports}


def _verify(api, desired):
    if plan(api) != desired or api.snapshot() != api.state:
        raise FirewallError(CHANGED)
    if not {name for name, _, _ in desired}.issubset(api.ip_interfaces):
        raise FirewallError(UNKNOWN)
    peer = api.peer
    if not WireGuardPeer.objects.filter(
            pk=peer.pk, public=peer.public, router__wireguardlease__ip=peer.ip,
            enabled=True, registered=True, deleting=False, firewall_enabled=True, wan_guard=True,
            wan_http_only=peer.wan_http_only,
            rci__pk=peer.rci.pk, rci__endpoint=peer.rci.endpoint, rci__status="online").exists():
        raise FirewallError(CHANGED)


def protect(api):
    peer = api.peer
    desired = plan(api)
    existing = {(r.device, r.destination, r.port): r for r in peer.wan_denies.all()}
    active = {device for device, _, _ in desired}
    # Refuse to override manual policy, even if its order appears harmless.
    known = set()
    for rule in existing.values():
        digest, linked = api.state.own(rule)
        if digest and not linked and rule.attached:
            raise FirewallError(CHANGED)
        if linked:
            known.add(rule.label)
    for device in active:
        if set(api.state.groups.get((device, "in"), [])) - known:
            raise FirewallError(MANUAL)
    for key in sorted(desired):
        rule = existing.get(key)
        if rule is None:
            device, destination, port = key
            rule = WanDeny(peer=peer, device=device, destination=destination, port=port,
                           label="KPD" + secrets.token_hex(6).upper())
            if api.state.own(rule)[0]:
                raise FirewallError(CHANGED)
            rule.save(force_insert=True)
        if not api.state.own(rule)[1]:
            _verify(api, desired)
        ensure(api, rule, before_bind=lambda: _verify(api, desired))
    # A new PPPoE lease must be covered before retiring our old /32.
    _verify(api, desired)
    for key in sorted(existing.keys() - desired):
        if key[0] in active:
            retire(api, existing[key])
            _verify(api, desired)
    ports = ", ".join(str(p) for p in sorted({p for _, _, p in desired}))
    if peer.wan_http_only:
        return (f"Запрет HTTP подтверждён на {', '.join(sorted(active))}, TCP {ports}. "
                "Доступ по HTTPS панель не проверяла.")
    return f"Правила запрета подтверждены для текущего IPv4 на {', '.join(sorted(active))}, TCP {ports}."
