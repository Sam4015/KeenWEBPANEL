"""Set up WireGuard management from new credentials or a saved connection on the same router."""
import hashlib
from urllib.parse import urlsplit

from django import forms
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from django.views.decorators.debug import sensitive_variables

from .client_summary import https_origin
from .models import Connection
from .secrets import encrypt_secret
from .wg_transport import (HTTP_DENIED, HTTP_UNAVAILABLE, REJOIN_FAILED, SNI_DENIALS, SNI_MESSAGES,
                           TLS_REFUSED, TLS_TIMEOUT, auto_endpoint, lan_address)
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


class LocalAccess(forms.Form):
    """Offer server-defined destinations only. A posted value is never a URL to dial."""
    wg_address = forms.ChoiceField(label="Адрес управления", required=False)
    wg_lan = forms.ChoiceField(required=False)
    wg_http = forms.BooleanField(label="Разрешить HTTP только внутри WireGuard", required=False)

    def __init__(self, *args, peer=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.lan = lan_address(peer.ip if peer else None)
        vpn = peer.ip if peer else "IP WireGuard"
        self.fields["wg_lan"].choices = [(self.lan, self.lan)] if self.lan else []
        choices = [("", "Автоматически · сначала HTTPS")]
        if self.lan:
            choices.append((f"tls-{self.lan}", f"HTTPS · LAN {self.lan}"))
        choices.append(("http-vpn", f"HTTP · {vpn}"))
        if self.lan:
            choices.append((f"http-{self.lan}", f"HTTP · LAN {self.lan}"))
        self.fields["wg_address"].choices = choices

    def clean(self):
        data = super().clean()
        if data.get("wg_address", "").startswith("http-") and not data.get("wg_http"):
            self.add_error("wg_http", "Подтвердите HTTP внутри туннеля или выберите HTTPS.")
        return data

    def clean_wg_http(self):
        if self.cleaned_data["wg_http"] and self.data.get("wg_http") != "on":
            raise forms.ValidationError("Подтвердите использование HTTP внутри туннеля.")
        return self.cleaned_data["wg_http"]

    def automatic(self, peer):
        if self.cleaned_data["wg_address"]:
            return {}
        lan = self.cleaned_data["wg_lan"]
        if lan and lan != lan_address(peer.ip):
            raise HubError("Адрес LAN изменился. Обновите страницу.")
        return {"wg_auto_lan": lan or None, "wg_auto_http": self.cleaned_data["wg_http"]}

    def target(self, peer):
        choice = self.cleaned_data["wg_address"]
        lan = self.lan if choice not in ("", "http-vpn") else ""
        if lan and lan != lan_address(peer.ip):
            raise HubError("Адрес LAN изменился. Обновите страницу.")
        if choice.startswith("http-"):
            return f"http://{lan or peer.ip}:80", ""
        return auto_endpoint(peer, lan), "pending"


def local_binding(peer, current):
    if (not current or peer.deleting or peer.tunnel[0] != "online"
            or current.router_id != peer.router_id or current.wg_peer_id != peer.pk
            or current.auth_method != "digest" or not current.password.startswith("fernet$")
            or current.wg_tls_pin not in ("pending", "")):
        return ""
    state = (peer.pk, peer.ip, peer.public, current.pk, current.endpoint, current.wg_tls_pin,
             current.username, current.password, current.checked_at, current.wg_auto_lan, current.wg_auto_http)
    return salted_hmac("wg-local", repr(state), algorithm="sha256").hexdigest()


def pairing(peer, current):
    """Offer the local helper only after this specific tunnel rejected bare TLS."""
    if (not current or not peer or peer.deleting or peer.tunnel[0] != "online"
            or current.router_id != peer.router_id or current.wg_peer_id != peer.pk
            or current.endpoint != auto_endpoint(peer) or current.wg_tls_pin != "pending"
            or current.status != "offline" or current.diagnostic_message not in (*SNI_MESSAGES, REJOIN_FAILED)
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
def configure(peer, source_value, allow_rules, *, creating=False, login=None, local=None, quick_login=False):
    """Called under a transaction. No outbound traffic or application login grants."""
    if peer.deleting:
        raise HubError("Клиент уже удаляется.")
    if hasattr(peer, "rci"):
        raise HubError("Управление уже настроено. Обновите карточку.")
    if login:
        if source_value:
            raise HubError("Выберите один способ входа в Keenetic.")
        profile = auto_profile(peer, login.credentials())
        if local:
            profile["endpoint"], profile["wg_tls_pin"] = local.target(peer)
            profile.update(local.automatic(peer))
            peer.firewall_http = profile["endpoint"].startswith("http://")
            peer.save(update_fields=["firewall_http"])
        Connection.objects.create(**profile, wg_quick_login=quick_login, wg_setup_started=timezone.now())
    elif source_value:
        options = source_options(peer.router.connections.all(), None if creating else peer)
        source = next((c for c, option in options if constant_time_compare(option["value"], source_value)), None)
        if not source:
            raise HubError("Данные подключения изменились. Обновите карточку и выберите источник заново.")
        url = urlsplit(https_origin(source))
        Connection.objects.create(
            router=peer.router, wg_peer=peer, name=peer.router.name, method=Connection.Method.VPN,
            endpoint=f"https://{url.hostname}:{url.port or 443}", auth_method=source.auth_method,
            username=source.username, password=source.password, wg_setup_started=timezone.now(),
        )
    if allow_rules and not peer.firewall_enabled:
        if peer.permits.exists():
            raise HubError("Дождитесь завершения отзыва предыдущих правил.")
        peer.firewall_enabled = True
        peer.firewall_checked_at = None
        peer.firewall_message = ("Ожидается фоновая проверка." if source_value or login else
                                 "Настройте HTTPS RCI или HTTP внутри WireGuard.")
        peer.save(update_fields=["firewall_enabled", "firewall_checked_at", "firewall_message"])


def creation_forms(post, *, auto_id="id_%s"):
    # Older dialogs used an empty password to create just a tunnel.
    mode = post.get("wg_start")
    if mode == "tunnel" or (not mode and not post.get("wg_password")):
        return None, None
    return (RouterLogin(post, auto_id=auto_id, use_required_attribute=False),
            LocalAccess(post, auto_id=auto_id))


def creation_options(post, *, new_client=False, login=None, local=None):
    start = post.get("wg_start")
    source = "" if new_client or start else post.get("rci_source", "")
    quick = bool(login and start in ("managed", "login"))
    consent = (quick and start == "managed") if start else post.get("allow_rules") == "yes"
    if not source and not consent and not login:
        return {}

    def setup(peer):
        configure(peer, source, consent, creating=True, login=login, local=local, quick_login=quick)

    return {"setup": setup}


def guided_access(peer, current):
    """Offer fallbacks only for a first contact with an unavailable HTTPS service."""
    if (not current or current.status != "offline" or current.wg_tls_pin != "pending"
            or current.endpoint != auto_endpoint(peer)
            or current.diagnostic_message not in (*SNI_MESSAGES, TLS_TIMEOUT, TLS_REFUSED,
                                                   HTTP_DENIED, HTTP_UNAVAILABLE)):
        return None
    binding = local_binding(peer, current)
    if binding:
        return {"binding": binding, "lan": lan_address(peer.ip), "tried_http": current.wg_auto_http,
                "sni": current.diagnostic_message in SNI_MESSAGES,
                "denied": current.diagnostic_message in (*SNI_DENIALS, HTTP_DENIED)}


def schedule_download(request, router):
    # The redirect loads instructions. Only the creating session may trigger
    # a single automatic POST, and only for the peer just provisioned.
    if request.POST.get("wg_start") in ("managed", "login", "tunnel") or request.POST.get("download_config") == "yes":
        request.session["wg_download"] = [router.pk, router.wg.public]
