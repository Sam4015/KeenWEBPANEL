"""Reconcile opt-in permissions from the current applications, outside HTTP requests."""
import secrets
import socket
from contextlib import contextmanager
from ipaddress import IPv4Address

from django.db.models import Q
from django.utils import timezone

from .models import ManagedPermit, WireGuardPeer
from .wg_acl import FirewallError, RouterACL
from .wg_removal import cleanup_profile
from .wireguard import HubError, network, synchronize


@contextmanager
def peer_lock(vpn):
    # Shared with the detached probe. Kernel releases the lock even after a crash.
    with socket.socket(socket.AF_UNIX) as lock:
        try:
            lock.bind(b"\0keen-wg-acl-probe-" + IPv4Address(vpn).packed)
        except OSError:
            raise FirewallError("Идёт проверка правил. Повторите действие через несколько секунд.") from None
        yield


def pending(peer):
    if peer.firewall_enabled or peer.permits.exists():
        WireGuardPeer.objects.filter(pk=peer.pk).update(
            firewall_checked_at=None, firewall_message="Изменения ожидают фоновой проверки.")


def retire(api, permit):
    digest, linked = api.state.own(permit)
    if linked:
        api.change(permit, "unbind")
    if digest:
        api.change(permit, "remove")
    # Keep ownership until both rule and binding are verifiably absent.
    permit.delete()


def ensure(api, permit):
    digest, linked = api.state.own(permit)
    if digest and not linked and permit.attached:
        raise FirewallError("Привязка снята вне панели. Проверьте список на роутере.")
    if not digest:
        # A reboot may discard all unsaved state, including the list.
        if permit.attached:
            permit.attached = False
            permit.save(update_fields=["attached"])
        digest = api.change(permit, "create")
    if not permit.fingerprint:
        permit.fingerprint = digest
        permit.save(update_fields=["fingerprint"])
    if not linked:
        api.change(permit, "bind")
    if not permit.attached:
        permit.attached = True
        permit.save(update_fields=["attached"])


def reconcile(peer):
    if not peer.deleting and peer.firewall_enabled and not hasattr(peer, "rci") and not peer.permits.exists():
        return "Настройте RCI через WireGuard."
    desired = set(peer.apps.values_list("lan_ip", "port")) if peer.firewall_enabled and not peer.deleting else set()
    desired = {(ip or peer.ip, port) for ip, port in desired}
    managed = {(p.destination, p.port): p for p in peer.permits.all()}
    if not managed and not desired:
        return "Нет приложений для настройки." if peer.firewall_enabled else "Управляемых правил нет."
    if not peer.enabled or not peer.registered:
        raise FirewallError("Туннель недоступен. Сверка и отзыв разрешений отложены.")
    if hasattr(peer, "rci") and peer.rci.wg_tls_pin == "pending":
        return "Ожидаем первого подключения к Keenetic по HTTPS через WireGuard."
    source = str(network()[1])
    api = RouterACL(peer)
    # Revocations precede new access. Never silently migrate to a different
    # source or tunnel. One tuple can be shared by HTTP and HTTPS.
    for key in sorted(managed.keys() - desired):
        retire(api, managed[key])
    notes = []
    for ip, port in sorted(desired):
        permit = managed.get((ip, port))
        if permit and permit.source != source:
            raise FirewallError("Адрес хаба изменился. Отключите управление и проверьте старые разрешения.")
        if not api.confirmed(ip, port):
            if permit:
                retire(api, permit)
            notes.append(f"{ip}:{port} — адрес или порт не подтверждён")
            continue
        existing = api.state.manual(source, ip, port, permit.label if permit else None)
        if existing:
            if permit:
                retire(api, permit)
            reason = "ручное правило" if existing == "manual" else "конфликт правил, пропущено"
            notes.append(f"{ip}:{port} — {reason}")
            continue
        if not permit:
            label = "KPW" + secrets.token_hex(6).upper()
            permit = ManagedPermit(peer=peer, label=label, device=api.device,
                                   source=source, destination=ip, port=port)
            if api.state.own(permit)[0]:
                raise FirewallError("Имя списка уже занято. Создание отменено.")
            # Commit intent before sending any command. The next cycle recovers
            # from a dropped connection or worker death at any stage.
            permit.save(force_insert=True)
        ensure(api, permit)
    if not peer.firewall_enabled:
        return "Отзыв подтверждён. Управляемых правил нет."
    return " ".join([f"{api.device} · Привязано правил панели — {len(desired) - len(notes)}.", *notes])


def _revocation_due(peer):
    if peer.deleting:
        return True
    permissions = peer.permits.all()
    if not peer.firewall_enabled:
        return permissions.exists()
    desired = {(ip or peer.ip, port) for ip, port in peer.apps.values_list("lan_ip", "port")}
    return any(key not in desired for key in permissions.values_list("destination", "port"))


def sync_firewalls(peer_id=None, *, due_before=None):
    ids = WireGuardPeer.objects.filter(
        Q(deleting=True) | Q(firewall_enabled=True) | Q(permits__isnull=False)).distinct()
    if peer_id is not None:
        ids = ids.filter(pk=peer_id)
    for pk, vpn in ids.values_list("pk", "router__wireguardlease__ip"):
        try:
            with peer_lock(vpn):
                peer = WireGuardPeer.objects.select_related("router__wireguardlease", "rci").filter(pk=pk).first()
                if not peer:
                    continue
                if (due_before and peer.firewall_checked_at and peer.firewall_checked_at > due_before
                        and not _revocation_due(peer)):
                    continue
                try:
                    if peer.deleting and peer.firewall_enabled:
                        # An in-flight setup must never reactivate a pending deletion.
                        WireGuardPeer.objects.filter(pk=pk).update(firewall_enabled=False)
                        peer.firewall_enabled = False
                    message = reconcile(peer)
                    if peer.deleting:
                        # Keep the RCI route until every owned binding and ACL
                        # has been read back as absent. Commit hub and DB together.
                        cleanup_profile(peer)
                        synchronize(peer.router, "delete-client")
                        continue
                except (FirewallError, HubError) as exc:
                    message = str(exc)
                except Exception:
                    # Do not log tokens, router responses, key material or credentials.
                    message = "Сверка не завершена. Проверьте RCI, доступ и адрес приложения."
                WireGuardPeer.objects.filter(pk=pk).update(
                    firewall_checked_at=timezone.now(), firewall_message=message[:500])
        except FirewallError:
            continue
