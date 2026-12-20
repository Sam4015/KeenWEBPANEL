"""Set up WireGuard management from new credentials or a saved connection on the same router."""
import hashlib
from urllib.parse import urlsplit

from django import forms
from django.utils.crypto import constant_time_compare, salted_hmac
from django.views.decorators.debug import sensitive_variables

from .client_summary import https_origin
from .models import Connection
from .secrets import encrypt_secret
from .wg_transport import SNI_REQUIRED, auto_endpoint
from .wireguard import HubError


class RouterLogin(forms.Form):
    wg_username = forms.CharField(label="Логин Keenetic", initial="admin", max_length=150,
                                  widget=forms.TextInput(attrs={"autocomplete": "off"}))
    wg_password = forms.CharField(label="Пароль Keenetic", strip=False, max_length=255,
                                  widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}))

    @sensitive_variables()
    def credentials(self):
        return {"auth_method": Connection.AuthMethod.DIGEST, "username": self.cleaned_data["wg_username"],
                "password": "fernet$" + encrypt_secret(self.cleaned_data["wg_password"])}


def auto_profile(peer, credentials, pin="pending"):
    return dict(router=peer.router, wg_peer=peer, name=peer.router.name, method=Connection.Method.VPN,
                endpoint=auto_endpoint(peer), wg_tls_pin=pin, **credentials)


def pairing(peer, current):
    """Offer the local helper only after this specific tunnel rejected bare TLS."""
    if (not current or not peer or peer.deleting or peer.tunnel[0] != "online"
            or current.router_id != peer.router_id or current.wg_peer_id != peer.pk
            or current.endpoint != auto_endpoint(peer) or current.wg_tls_pin != "pending"
            or current.status != "offline" or current.diagnostic_message != SNI_REQUIRED
            or not current.password.startswith("fernet$")):
        return None
    # Bind the form to one checked profile. Do not expose keys or credentials.
    binding = (peer.router_id, peer.pk, peer.ip, peer.public, current.pk, current.checked_at,
               current.username, current.password, current.auth_method)
    return {
        "ip": peer.ip,
        "fingerprint": hashlib.sha256(peer.public.encode()).hexdigest(),
        "binding": salted_hmac("wg-pair", repr(binding), algorithm="sha256").hexdigest(),
    }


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
def configure(peer, source_value, allow_rules, *, creating=False, login=None):
    """Called under a transaction. No outbound traffic or application login grants."""
    if peer.deleting:
        raise HubError("Клиент уже удаляется.")
    if hasattr(peer, "rci"):
        raise HubError("Управление уже настроено. Обновите карточку.")
    if login:
        if source_value:
            raise HubError("Выберите один способ входа в Keenetic.")
        Connection.objects.create(**auto_profile(peer, login.credentials()))
    elif source_value:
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
        peer.firewall_message = ("Ожидается фоновая проверка." if source_value or login else
                                 "Настройте HTTPS RCI или HTTP внутри WireGuard.")
        peer.save(update_fields=["firewall_enabled", "firewall_checked_at", "firewall_message"])


def creation_options(post, *, new_client=False, login=None):
    source = "" if new_client else post.get("rci_source", "")
    consent = post.get("allow_rules") == "yes"
    if not source and not consent and not login:
        return {}
    return {"setup": lambda peer: configure(peer, source, consent, creating=True, login=login)}
