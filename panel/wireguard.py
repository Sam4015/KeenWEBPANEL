"""One authoritative peer list in SQLite. The kernel is a recoverable projection."""
import base64
import fcntl
import json
import os
import socket
from datetime import datetime, timedelta, timezone as utc
from ipaddress import IPv4Network, IPv4Address, IPv4Interface
from math import ceil

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from django.conf import settings
from django.db import DatabaseError, transaction
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from .wg_config import render
from .models import (DOMAIN_RE, Connection, PanelLink, ProxyGrant, RemovalNotice, RemovalResult,
                     Router, RouterCertificate, WireGuardLease, WireGuardPeer)
from .secrets import encrypt_secret, decrypt_secret


class HubError(Exception):
    pass


LEASE_HOLD = timedelta(minutes=15)


def network():
    try:
        net = IPv4Network(settings.WG_NETWORK)
        if (20 <= net.prefixlen <= 29 and any(net.subnet_of(IPv4Network(r))
                for r in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
            return net
    except ValueError:
        pass
    raise HubError("Проверьте подсеть WireGuard.")


def slot(ip):
    """The lease is stable for the lifetime of the router."""
    net = network()
    index = int(IPv4Address(ip)) - int(net[2])
    if not 0 <= index < net.num_addresses - 3:
        raise HubError("Адрес вне подсети WireGuard.")
    if not settings.WG_LAN_SLOTS:
        return 0
    if not 0 <= index < settings.WG_LAN_SLOTS <= min(128, net.num_addresses - 3):
        raise HubError("Адрес клиента не входит в доступный диапазон WireGuard. Проверьте настройки хаба.")
    if settings.WG_PORT + settings.WG_LAN_SLOTS - 1 > 65535:
        raise HubError("Диапазон UDP-портов WireGuard выходит за пределы 65535.")
    try:
        lan = IPv4Address(settings.WG_LAN_IP)
        if lan not in net and any(lan in IPv4Network(r) for r in
                                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            return index
    except ValueError:
        pass
    raise HubError("Проверьте LAN IP хаба.")


def endpoint(ip=None):
    host = settings.WG_ENDPOINT
    if not DOMAIN_RE.fullmatch(host):
        try:
            if not IPv4Address(host).is_global:
                raise ValueError()
        except ValueError:
            raise HubError("Укажите домен или публичный IPv4 сервера WireGuard.") from None
    if not 1024 <= settings.WG_PORT <= 65535:
        raise HubError("Неверный UDP-порт WireGuard.")
    return f"{host}:{settings.WG_PORT + (slot(ip) if ip else 0)}"


def application_lan(peer, *, confirmed_only=False):
    """Home address from this peer's authenticated RCI snapshot, never a form field."""
    if not settings.WG_LAN_SLOTS:
        return ""
    slot(peer.ip)
    fallback = "" if confirmed_only else settings.WG_LAN_IP
    rci = getattr(peer, "rci", None)
    if not rci or rci.router_id != peer.router_id:
        return fallback
    addresses = set()
    for item in rci.interfaces_data or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("type", "")).casefold() not in ("bridge", ""):
            continue
        if not {str(item.get(key, "")).casefold() for key in ("rci_id", "name")} & {"bridge0", "home"}:
            continue
        if "ipv4" not in item:
            continue
        try:
            iface = IPv4Interface(str(item["ipv4"]))
            ip = iface.ip
            if iface.network.prefixlen < 31 and ip in (iface.network.network_address, iface.network.broadcast_address):
                return ""
        except ValueError:
            return ""
        if (ip in network() or not any(ip in IPv4Network(block) for block in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
            return ""
        addresses.add(str(ip))
    if len(addresses) > 1:
        return ""
    return next(iter(addresses), fallback)


def reconcile(peers):
    payload = {"network": str(network()), "port": settings.WG_PORT,
               "peers": {peer.public: peer.ip for peer in peers if peer.enabled}}
    if settings.WG_LAN_SLOTS:
        for ip in payload["peers"].values():
            slot(ip)
        payload.update(slots=settings.WG_LAN_SLOTS, lan=settings.WG_LAN_IP)
        # Only a saved application on the identified Home address needs a
        # second /32. Existing hub requests are unchanged for ordinary peers.
        custom = {}
        for peer in peers:
            if not peer.enabled or peer.deleting:
                continue
            destinations = {app.lan_ip for app in peer.apps.all() if app.lan_ip and app.lan_ip != settings.WG_LAN_IP}
            if destinations and (lan := application_lan(peer)) in destinations:
                custom[peer.public] = lan
        if custom:
            payload["app_lan"] = custom

    def exchange():
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(22)
            sock.connect("/run/keen-wg-sync.sock")
            sock.sendall(json.dumps(payload).encode() + b"\n")
            with sock.makefile("rb") as stream:
                return json.loads(stream.readline(600000))

    try:
        result = exchange()
        # Pre-Home helpers reject unknown keys before mutating peers. Keep
        # key revocation working during upgrades without retrying new errors.
        if "app_lan" in payload and result == {"error": "sync failed"}:
            del payload["app_lan"]
            result = exchange()
        if (set(result["stats"]) != set(payload["peers"])
                or len(base64.b64decode(result["public"], validate=True)) != 32):
            raise ValueError()
        return result
    except (OSError, KeyError, TypeError, ValueError):
        raise HubError("Не удалось синхронизировать WireGuard. Проверьте службу и параметры сети.") from None


@sensitive_variables()
def new_keys(peer):
    raw = bytearray(os.urandom(32))
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    key = X25519PrivateKey.from_private_bytes(bytes(raw))
    peer.public = base64.b64encode(key.public_key().public_bytes_raw()).decode()
    peer.encrypted_key = encrypt_secret(base64.b64encode(raw).decode())
    peer.handshake = None
    peer.rx = peer.tx = 0


def release_client(router):
    """Called inside the final deletion transaction, after removing any peer."""
    PanelLink.objects.filter(router=router, owner_id=router.owner_id).delete()
    WireGuardLease.objects.filter(router=router).update(router=None, released_at=timezone.now())
    Router.objects.filter(pk=router.pk, owner_id=router.owner_id).delete()


def expire_leases():
    RouterCertificate.objects.filter(expires_at__lte=timezone.now()).delete()
    # Do not reuse the slot for the lifetime of a
    # gateway session. Never release a reservation still attached to a router.
    cutoff = timezone.now() - LEASE_HOLD
    RemovalNotice.objects.filter(created_at__lte=cutoff).delete()
    WireGuardLease.objects.filter(router=None, released_at__lte=cutoff).delete()


def address_pool():
    net = network()
    size = settings.WG_LAN_SLOTS or net.num_addresses - 3
    if not 1 <= size <= net.num_addresses - 3:
        raise HubError("Количество мест WireGuard не соответствует подсети сервера.")
    slot(net[size + 1])
    return [str(net[i]) for i in range(2, size + 2)]


def capacity():
    """Only totals leave the allocator. A settings page read never frees leases."""
    pool = set(address_pool())
    now = timezone.now()
    attached = waiting = 0
    deadlines = []
    for ip, router_id, released in WireGuardLease.objects.values_list("ip", "router_id", "released_at"):
        if ip not in pool:
            continue
        if router_id is not None:
            attached += 1
        elif released is None:
            waiting += 1
        elif released + LEASE_HOLD > now:
            deadlines.append(released + LEASE_HOLD)
    reserved = waiting + len(deadlines)
    return {"total": len(pool), "free": len(pool) - attached - reserved, "attached": attached,
            "reserved": reserved, "waiting": waiting,
            "minutes": ceil((min(deadlines) - now).total_seconds() / 60) if deadlines else None}


def allocate(router):
    if WireGuardLease.objects.filter(router=router).exists():
        return
    expire_leases()
    used = set(WireGuardLease.objects.values_list("ip", flat=True))
    for ip in address_pool():
        if ip not in used:
            WireGuardLease.objects.create(router=router, ip=ip)
            return
    info = capacity()
    if info["minutes"]:
        hint = f"Повторите через {info['minutes']} мин., когда освободится временный резерв."
    elif info["waiting"] or info["free"]:
        hint = "Повторите после синхронизации хаба."
    else:
        hint = "Нужно увеличить число мест на сервере."
    raise HubError(f"Нет свободных мест WireGuard. Всего мест — {info['total']}. {hint}")


def change(router, operation):
    peer = WireGuardPeer.objects.filter(router=router).first()
    if operation == "create" and not peer:
        allocate(router)
        peer = WireGuardPeer(router=router, wan_guard=True, wan_http_only=True)
        new_keys(peer)
        peer.save()
        return peer
    if operation == "delete-client":
        if not peer or not peer.deleting or peer.firewall_enabled or peer.permits.exists():
            raise HubError("Удаление отложено до завершения отзыва правил.")
        if peer.profile_cleanup == RemovalResult.REQUESTED:
            raise HubError("Ожидаем проверки профиля на роутере.")
        if peer.profile_cleanup:
            RemovalNotice.objects.create(owner_id=router.owner_id, name=router.name, result=peer.profile_cleanup)
        from .wg_rejoin import retire
        retire(peer)
        peer.delete()
        release_client(router)
        return
    if peer and peer.deleting and operation != "enable":
        raise HubError("Клиент уже удаляется.")
    if not peer or operation not in {"enable", "disable", "rotate", "delete"}:
        raise HubError("Состояние клиента изменилось. Обновите страницу.")
    if operation in {"delete", "rotate"} and (peer.firewall_enabled or peer.permits.exists()):
        raise HubError("Сначала отключите управление правилами и дождитесь подтверждения отзыва.")
    if operation == "delete":
        peer.delete()
        return
    if operation == "rotate":
        new_keys(peer)
    else:
        peer.enabled = operation == "enable"
    peer.save(update_fields=["public", "encrypted_key", "handshake", "rx", "tx", "enabled"])
    ProxyGrant.objects.filter(app__peer=peer).delete()
    peer.apps.update(status="unknown", checked_at=None, check_started_at=None, check_message="")
    Connection.objects.filter(wg_peer=peer).update(
        status="unknown", checked_at=None, diagnostic_message="", firmware_update_available=None,
        wg_setup_started=None, wg_retry_at=None, wg_retries=0)


def inventory():
    return list(WireGuardPeer.objects.select_related("router__wireguardlease", "rci").prefetch_related("apps"))


def record(peers, result):
    now = timezone.now()
    for peer in peers:
        peer.checked_at = now
        peer.registered = peer.public in result["stats"]
        if peer.registered:
            stamp, peer.rx, peer.tx = result["stats"][peer.public]
            peer.handshake = datetime.fromtimestamp(stamp, utc.utc) if stamp else None
        else:
            peer.handshake = None
    WireGuardPeer.objects.bulk_update(peers, ["checked_at", "registered", "handshake", "rx", "tx"])


def synchronize(router=None, operation=None, *, setup=None):
    endpoint()
    # Serialize readers of the desired state with modifications and compensation
    # across Gunicorn workers and the timer, including the SQLite commit itself.
    path = str(settings.KEEN_WG_LOCK)
    try:
        with open(path, "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            applied = False
            try:
                with transaction.atomic():
                    if operation == "create" and router.pk is None:
                        # Keep a failed allocation from leaving an empty client.
                        router.save(force_insert=True)
                    if operation:
                        created = change(router, operation)
                        if operation == "create" and setup:
                            setup(created)
                    peers = inventory()
                    applied = True
                    result = reconcile(peers)
                    record(peers, result)
                    # Pre-removal-receipt orphans have no trustworthy deletion time.
                    # Start a full hold only after the hub confirms the current peer set.
                    orphaned = WireGuardLease.objects.filter(router=None, released_at=None)
                    if orphaned.exists():
                        orphaned.filter(ip__in=address_pool()).update(released_at=timezone.now())
                    expire_leases()
                return result["public"]
            except Exception:
                if operation and applied:
                    try:
                        reconcile(inventory())
                    except HubError:
                        raise HubError("Состояние сервера не подтверждено. Срочно проверьте службу и запустите wg_sync.") from None
                raise
    except (OSError, DatabaseError):
        raise HubError("Не удалось сохранить состояние WireGuard. Повторите проверку.") from None


@sensitive_variables()
def client_config(peer, public):
    return render(decrypt_secret(peer.encrypted_key), peer.ip, public, endpoint(peer.ip), network())
