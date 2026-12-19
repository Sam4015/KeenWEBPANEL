"""One-time, opt-in setup from a saved connection on the same router."""
from urllib.parse import urlsplit

from django.utils.crypto import constant_time_compare, salted_hmac
from django.views.decorators.debug import sensitive_variables

from .client_summary import https_origin
from .models import Connection
from .wireguard import HubError


def source_options(connections, peer):
    for source in connections:
        origin = https_origin(source)
        if not origin or not source.password.startswith("fernet$"):
            continue
        if source.auth_method == Connection.AuthMethod.DIGEST and not source.username:
            continue
        # Reject a stale form after edits, rekeying or recreating a peer. Expose
        # neither the username nor encrypted credentials in the selection value.
        binding = (source.router_id, source.pk, origin, source.auth_method, source.username,
                   source.password, peer.public if peer else None)
        value = salted_hmac("wg-setup", repr(binding), algorithm="sha256").hexdigest()
        yield source, {"value": value, "host": urlsplit(origin).netloc, "name": source.name}


@sensitive_variables()
def configure(peer, source_value, allow_rules, *, creating=False):
    """Called under a transaction. No outbound traffic or application login grants."""
    if peer.deleting:
        raise HubError("Клиент уже удаляется.")
    if hasattr(peer, "rci"):
        raise HubError("Управление уже настроено. Обновите карточку.")
    if source_value:
        options = source_options(peer.router.connections.all(), None if creating else peer)
        source = next((c for c, option in options if constant_time_compare(option["value"], source_value)), None)
        if not source:
            raise HubError("Данные подключения изменились. Обновите карточку и выберите источник заново.")
        url = urlsplit(https_origin(source))
        Connection.objects.create(
            router=peer.router, wg_peer=peer, name=peer.router.name, method=Connection.Method.VPN,
            endpoint=f"https://{url.hostname}:{url.port or 443}", auth_method=source.auth_method,
            username=source.username, password=source.password,
        )
    if allow_rules and not peer.firewall_enabled:
        if peer.permits.exists():
            raise HubError("Дождитесь завершения отзыва предыдущих правил.")
        peer.firewall_enabled = True
        peer.firewall_checked_at = None
        peer.firewall_message = "Ожидается фоновая проверка." if source_value else "Настройте HTTPS RCI или HTTP внутри WireGuard."
        peer.save(update_fields=["firewall_enabled", "firewall_checked_at", "firewall_message"])


def creation_options(post, *, new_client=False):
    source = "" if new_client else post.get("rci_source", "")
    consent = post.get("allow_rules") == "yes"
    if not source and not consent:
        return {}
    return {"setup": lambda peer: configure(peer, source, consent, creating=True)}
