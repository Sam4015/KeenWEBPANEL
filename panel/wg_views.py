import hashlib
from contextlib import nullcontext
import secrets
import uuid
from datetime import timedelta
from functools import wraps
from urllib.parse import urlsplit

from cryptography.fernet import InvalidToken
from django import forms
from django.conf import settings
from django.contrib import messages
from django.db import IntegrityError, transaction
from django.http import HttpResponse, HttpResponseBadRequest, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from django.utils.http import content_disposition_header
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_GET, require_POST

from . import wg_setup
from .wg_onboarding import LoginBusy, login_lock
from .client_summary import live_status
from .models import Connection, DOMAIN_RE, LocalApp, PanelLink, ProxyGrant, Router, WireGuardPeer, validate_domain
from .secrets import encrypt_secret
from .wg_auth import seal_credentials
from .wg_firewall import FirewallError, peer_lock, pending, sync_firewalls
from .wg_health import enqueue, enqueue_checks, refresh_apps, status_data
from .wg_transport import (DEVICE_NAME, NDNS_NAME, HTTPPolicyDenied, HTTPUnavailable, ROUTER_MODES, SNI_MESSAGES, app_target, auto_endpoint,
                           choose_access, initial_tls, lan_address, read_peer_pin, router_autologin, router_endpoint, router_lan,
                           tls_diagnostic, valid_pin)
from .wireguard import HubError, application_lan, client_config, synchronize


def proxy_enabled():
    domain, host = settings.WG_PROXY_DOMAIN, settings.WG_PANEL_HOST
    if not DOMAIN_RE.fullmatch(domain) or not DOMAIN_RE.fullmatch(host) or len(domain) > 220:
        return False
    if domain == host:
        return (settings.SESSION_COOKIE_NAME.startswith("__Host-")
                and settings.CSRF_COOKIE_NAME.startswith("__Host-")
                and not settings.SESSION_COOKIE_DOMAIN and not settings.CSRF_COOKIE_DOMAIN
                and settings.SESSION_COOKIE_SECURE and settings.CSRF_COOKIE_SECURE
                and host in settings.ALLOWED_HOSTS
                and not any(h.startswith((".", "*")) for h in settings.ALLOWED_HOSTS)
                and not any("*" in origin for origin in settings.CSRF_TRUSTED_ORIGINS))
    return not host.endswith("." + domain) and not domain.endswith("." + host)


def entry_problem(request, app):
    if not proxy_enabled():
        return "На сервере нужен HTTPS-прокси приложений."
    if not request.is_secure() or request.get_host() != settings.WG_PANEL_HOST:
        return "Откройте панель через https://" + settings.WG_PANEL_HOST
    if app.peer.deleting:
        return "Клиент удаляется."
    if not app.peer.enabled or not app.peer.registered:
        return "Включите WireGuard и проверьте регистрацию на сервере."
    try:
        app_target(app)
    except (OSError, ValueError, HubError):
        if app.login_mode in ROUTER_MODES:
            return "Параметры управления изменились. Сохраните настройки Keenetic заново."
        return "Проверьте адрес приложения в его настройках. Домашний адрес роутера мог измениться."
    return ""


def reconcile_apps(peer_id, update_addresses):
    if update_addresses:
        try:
            synchronize()
        except HubError:
            # Periodic hub sync will retry. Do not delay rule revocation.
            pass
    sync_firewalls(peer_id)
    refresh_apps(peer_id)


def apps_changed(request, peer, app_id=None, *, old_lan=""):
    update_addresses = old_lan not in ("", settings.WG_LAN_IP) or bool(
        app_id and peer.apps.filter(pk=app_id).exclude(lan_ip__in=["", settings.WG_LAN_IP]).exists())
    rules = peer.firewall_enabled or peer.permits.exists()
    if rules:
        pending(peer)
    if rules or update_addresses:
        # Dispatch only after the POST releases the per-peer lock.
        request.wg_rules_task = (peer.pk, update_addresses)
    elif app_id is not None:
        transaction.on_commit(lambda: enqueue_checks(peer.pk, app_id))


def serialized(view):
    @wraps(view)
    def locked(request, pk, *args, **kwargs):
        if request.method != "POST" or kwargs.get("operation") in {"open", "download", "refresh", "create"}:
            return view(request, pk, *args, **kwargs)
        router = get_object_or_404(Router, pk=pk, owner=request.user)
        if not hasattr(router, "wg"):
            return view(request, pk, *args, **kwargs)
        try:
            login = login_lock(router.wg.pk) if view.__name__ in ("access", "rci") else nullcontext()
            with login, peer_lock(router.wg.ip):
                response = view(request, pk, *args, **kwargs)
            task_args = getattr(request, "wg_rules_task", None)
            if task_args:
                transaction.on_commit(lambda: enqueue(reconcile_apps, *task_args))
            return response
        except (FirewallError, LoginBusy) as exc:
            messages.error(request, str(exc))
            return redirect("router", pk=pk)
    return locked


def firewall(request, router, enable, *, add_http_guard=False):
    peer = get_object_or_404(WireGuardPeer, router=router)
    if peer.deleting:
        return redirect("router", pk=router.pk)
    if enable:
        url = router_endpoint(peer)
        if not url or (url.scheme == "http" and not peer.firewall_http):
            messages.error(request, "Настройте HTTPS RCI или подтвердите HTTP внутри WireGuard.")
            return redirect("router", pk=router.pk)
        if not peer.firewall_enabled and peer.permits.exists():
            messages.error(request, "Дождитесь завершения отзыва предыдущих правил.")
            return redirect("router", pk=router.pk)
    fields = ["firewall_enabled", "firewall_checked_at", "firewall_message"]
    if add_http_guard:
        # Older managed tunnels can opt in, but never downgrade an existing WAN policy.
        if not peer.firewall_enabled or peer.wan_guard or peer.wan_denies.exists():
            return HttpResponseBadRequest("Настройки изменились. Обновите карточку клиента.")
        peer.wan_guard = peer.wan_http_only = True
        fields.extend(["wan_guard", "wan_http_only"])
    peer.firewall_enabled = enable
    peer.firewall_checked_at = None
    peer.firewall_message = ("Ожидается фоновая проверка." if enable else
                             "Ожидается отзыв разрешений." if peer.permits.exists() else "Управляемых правил нет.")
    peer.save(update_fields=fields)
    request.wg_rules_task = (peer.pk, False)
    if add_http_guard:
        return redirect(reverse("router", args=[router.pk]) + "?setup=wg#wg-firewall")
    return redirect("router", pk=router.pk)


@require_POST
@never_cache
@sensitive_variables()
@sensitive_post_parameters("wg_password")
@serialized
def action(request, pk, operation):
    router = get_object_or_404(Router, owner=request.user, pk=pk)
    if (operation in {"disable", "delete", "rotate", "firewall-on", "firewall-off", "guard-http"}
            and request.POST.get("confirm") != operation):
        return HttpResponseBadRequest("Подтвердите действие.")
    if operation == "open-router":
        return open_router(request, get_object_or_404(WireGuardPeer, router=router))
    if operation in {"firewall-on", "firewall-off"}:
        return firewall(request, router, operation == "firewall-on")
    if operation == "guard-http":
        return firewall(request, router, True, add_http_guard=True)
    try:
        if operation == "reuse-rci":
            if not request.POST.get("rci_source"):
                return HttpResponseBadRequest("Выберите сохранённое подключение.")
            with transaction.atomic():
                peer = get_object_or_404(WireGuardPeer, router=router)
                wg_setup.configure(peer, request.POST["rci_source"], request.POST.get("allow_rules") == "yes")
                pending(peer)
            messages.success(request, "Данные сохранены. Панель проверит вход через WireGuard автоматически.")
            return redirect("router", pk=pk)
        if operation == "create":
            login, local = wg_setup.creation_forms(request.POST)
            if login and (not login.is_valid() or not local.is_valid()):
                raise HubError("Проверьте логин, пароль и разрешение на использование HTTP.")
            synchronize(router, operation, **wg_setup.creation_options(request.POST, login=login, local=local))
            wg_setup.schedule_download(request, router)
            return redirect(reverse("router", args=[pk]) + "?setup=wg")
        elif operation in {"download", "refresh"}:
            public = synchronize()
            if operation == "refresh":
                peer = get_object_or_404(WireGuardPeer, router=router)
                enqueue_checks(peer.pk)
                if request.headers.get("Accept") == "application/json":
                    return JsonResponse({"status": "refreshed"})
            if operation == "download":
                peer = get_object_or_404(WireGuardPeer, router=router)
                response = HttpResponse(client_config(peer, public), content_type="application/octet-stream")
                response["Content-Disposition"] = content_disposition_header(True, router.wg_filename)
                return response
        else:
            synchronize(router, operation)
        messages.success(request, "WireGuard удалён с сервера. Клиент сохранён. Удалите старый профиль на Keenetic."
                         if operation == "delete" else "Состояние WireGuard обновлено.")
    except HubError as exc:
        messages.error(request, str(exc))
    except InvalidToken:
        messages.error(request, "Не удалось расшифровать ключ. Проверьте резервную копию секрета панели.")
    return redirect("router", pk=pk)


def clear_management(peer):
    # The Keenetic shortcut depends on the RCI profile. Cascading its grants
    # closes only this shortcut's sessions, leaving other local apps intact.
    peer.apps.filter(login_mode__in=ROUTER_MODES).delete()
    peer.firewall_enabled = peer.firewall_http = False
    peer.firewall_message = ""
    peer.firewall_checked_at = None
    peer.save(update_fields=["firewall_enabled", "firewall_http", "firewall_message", "firewall_checked_at"])


def revoke_shortcuts(peer):
    shortcuts = peer.apps.filter(login_mode__in=ROUTER_MODES)
    ProxyGrant.objects.filter(app__in=shortcuts).delete()
    shortcuts.update(login_mode=LocalApp.LoginMode.ROUTER, status="unknown", checked_at=None,
                     check_message="", check_started_at=None)


class CertificateNameForm(forms.Form):
    hostname = forms.CharField(label="Домен сертификата роутера", max_length=253, validators=[validate_domain],
                               widget=forms.TextInput(attrs={"autocapitalize": "none", "spellcheck": "false",
                                                             "placeholder": "Имя сертификата", "data-acme": ""}))


def suggested_hostname(peer):
    # A suggestion is never used until explicitly submitted by the owner.
    from .client_summary import https_origin
    names = {urlsplit(https_origin(c)).hostname for c in peer.router.connections.filter(wg_peer=None)}
    names.discard(None)
    names.update(d.lower() for d in PanelLink.objects.filter(
        owner=peer.router.owner, router=peer.router, kind=PanelLink.Kind.ROUTER
    ).values_list("domain", flat=True) if DOMAIN_RE.fullmatch(d))
    return next(iter(names)) if len(names) == 1 else ""


@never_cache
@sensitive_post_parameters("wg_password")
@sensitive_variables()
@serialized
def access(request, pk):
    """Verify a selected address before switching an existing management profile."""
    from .management.commands.check_status import WG_LOGIN_REFUSED, read_status

    peer = get_object_or_404(WireGuardPeer, router__owner=request.user, router_id=pk)
    current = getattr(peer, "rci", None)
    action = request.POST.get("access")
    local = action == "local"
    configured_name = current and not current.wg_tls_pin and current.endpoint.startswith("https://")
    if configured_name and action and not local and (current.auth_method != "digest" or action != "password"):
        return redirect("wg_rci", pk=pk)
    saved = bool(current and current.endpoint.startswith("http://") and current.password.startswith("fernet$"))
    pinned = bool(current and valid_pin(current.wg_tls_pin))
    binding = wg_setup.local_binding(peer, current)
    if local and (not binding or not request.is_secure() or not secrets.compare_digest(
            request.POST.get("binding", "").encode(), binding.encode())):
        messages.error(request, "Подключение изменилось или туннель недоступен. Обновите карточку.")
        return redirect("router", pk=pk)
    remembered = None
    if action == "remembered":
        from .wg_rejoin import selected
        pairing = wg_setup.pairing(peer, current)
        if pairing and request.is_secure() and current.auth_method == "digest":
            remembered = selected(current, pairing["binding"], request.POST.get("choice", ""))
        if not remembered:
            messages.error(request, "Запись устарела или туннель изменился. Обновите карточку.")
            return redirect("router", pk=pk)
    if action in ("card_name", "pair"):
        pairing = wg_setup.pairing(peer, current)
        host = request.POST.get("hostname", "")
        if (not pairing or not request.is_secure() or (action == "pair" and request.get_host() != settings.WG_PANEL_HOST)
                or not (DEVICE_NAME.fullmatch(host) or NDNS_NAME.fullmatch(host))
                or not secrets.compare_digest(request.POST.get("binding", "").encode(), pairing["binding"].encode())):
            messages.error(request, "Не удалось подтвердить подключение. Обновите карточку и проверьте туннель.")
            return redirect("router", pk=pk)
    named = action in ("domain", "domain_login", "pair", "card_name")
    form = wg_setup.RouterLogin(request.POST if action in ("password", "domain_login") else None,
                                 initial={"wg_username": (current and current.username) or "admin"})
    context = {"router": peer.router, "login": form, "saved": saved, "peer": peer, "wg_connection": current,
               "pin": current.wg_tls_pin if pinned else ""}

    context["fix_login"] = bool(current and current.diagnostic_message == WG_LOGIN_REFUSED)
    context["inspect_pin"] = bool(pinned and "Сертификат HTTPS" in current.diagnostic_message)
    context["auto_http"] = saved and urlsplit(current.endpoint).port == 80
    if binding:
        context["local_binding"] = binding
        context["local_form"] = wg_setup.LocalAccess(request.POST if local else None, peer=peer)
    can_name = saved or (current and current.wg_tls_pin == "pending" and current.password.startswith("fernet$"))
    if can_name:
        context["domain_form"] = CertificateNameForm(
            request.POST if named else None, initial={"hostname": suggested_hostname(peer)})
        context["need_domain"] = named or (not local and current.diagnostic_message in SNI_MESSAGES)
        context["replace_login"] = action == "domain_login"
        if context["need_domain"]:
            context["local_router"] = lan_address(peer.ip)

    def show():
        # Render only the selected repair. Never send unrelated credential
        # fields, certificate details or action forms with the overview.
        editors = {"login": not current or current.auth_method == "digest",
                   "address": bool(binding), "name": can_name, "certificate": pinned}
        if context.get("guide"):
            editor = "guide"
        elif not current:
            editor = "login"
        elif request.method == "GET" and "edit" in request.GET:
            requested = request.GET["edit"]
            editor = requested if editors.get(requested) else ""
        elif action == "password" or (not action and context["fix_login"]):
            editor = "login"
        elif pinned and (action in ("inspect", "replace") or context["inspect_pin"]):
            editor = "certificate"
        elif local and not context.get("need_domain"):
            editor = "address"
        elif context.get("need_domain") and can_name:
            editor = "name"
        else:
            editor = ""
        context.update(editor=editor, editors=editors, tunnel=peer.tunnel)
        return render(request, "panel/access.html", context)

    if request.method != "POST":
        return show()
    verify = False
    if action in ("inspect", "replace") and pinned:
        try:
            lan = router_lan(peer, urlsplit(current.endpoint))
            if current.endpoint != auto_endpoint(peer, lan):
                raise OSError("Invalid pinned address")
            candidate = read_peer_pin(peer, lan)
        except (OSError, ValueError) as error:
            messages.error(request, tls_diagnostic(error))
            return show()
        if candidate == current.wg_tls_pin:
            messages.info(request, "Сертификат совпадает с сохранённым.")
            return show()
        if action == "inspect":
            context["candidate"] = candidate
            return show()
        if request.POST.get("previous") != current.wg_tls_pin or request.POST.get("candidate") != candidate:
            return HttpResponseBadRequest("Сертификат изменился. Повторите проверку.")
        with transaction.atomic():
            revoke_shortcuts(peer)
            current.wg_quick_login = False
            current.wg_tls_pin = candidate
            current.checked_at = None
            current.status = "unknown"
            current.diagnostic_message = ""
            current.save(update_fields=["wg_quick_login", "wg_tls_pin", "checked_at", "status", "diagnostic_message"])
    else:
        if local and not context["local_form"].is_valid():
            return show()
        if named and (not can_name or not context["domain_form"].is_valid()):
            return show()
        if action == "domain_login":
            if not form.is_valid():
                return show()
            credentials = form.credentials()
        elif remembered or named or local or (action == "reuse" and saved):
            credentials = {field: getattr(current, field) for field in ("username", "password", "auth_method")}
        elif action == "password" and form.is_valid():
            credentials = form.credentials()
        else:
            return show()
        profile = wg_setup.auto_profile(peer, credentials)
        editing = action == "password" and current is not None
        verify = bool(saved or remembered or named or local or (editing and (
            current.checked_at or peer.handshake or configured_name or pinned)))
        if verify:
            # Always dial the selected peer through its own WireGuard interface. A name selects the ordinary
            # CA-verified HTTPS transport, never an exception to certificate checks.
            if named:
                host = context["domain_form"].cleaned_data["hostname"].lower()
                profile.update(endpoint=f"https://{host}:443", wg_tls_pin="")
            try:
                if editing:
                    if current.wg_tls_pin == "pending":
                        lan = router_lan(peer, urlsplit(current.endpoint))
                        if lan:
                            endpoint, pin = current.endpoint, read_peer_pin(peer, lan)
                        else:
                            endpoint, pin = choose_access(peer, wg_auto_lan=current.wg_auto_lan,
                                                          wg_auto_http=current.wg_auto_http)
                    else:
                        endpoint, pin = current.endpoint, current.wg_tls_pin
                    profile.update(endpoint=endpoint, wg_tls_pin=pin)
                    peer.firewall_http = endpoint.startswith("http://")
                elif local:
                    endpoint, pin = context["local_form"].target(peer)
                    if pin:
                        lan = router_lan(peer, urlsplit(endpoint))
                        if lan:
                            pin = read_peer_pin(peer, lan)
                        else:
                            endpoint, pin = choose_access(peer, **context["local_form"].automatic(peer))
                    profile.update(endpoint=endpoint, wg_tls_pin=pin)
                    # Consent applies to this test in memory. Persist it only on success.
                    peer.firewall_http = endpoint.startswith("http://")
                elif remembered:
                    profile.update(endpoint=remembered.endpoint, wg_tls_pin="")
                elif not named:
                    profile["endpoint"], profile["wg_tls_pin"] = initial_tls(peer)
                test = Connection(**profile)
                automatic = ((local and not context["local_form"].cleaned_data["wg_address"])
                             or (editing and current.wg_tls_pin == "pending"))
                fields = read_status(test, timeout=3, upgrade=automatic,
                                     expected_key=remembered.key if remembered else "")
                profile.update(endpoint=test.endpoint, wg_tls_pin=test.wg_tls_pin)
                ok = test.status == Connection.Status.ONLINE
                detail = test.diagnostic_message or "Проверьте доступ к HTTPS и данные входа."
            except HTTPUnavailable as error:
                ok, detail = False, str(error)
                guide = wg_setup.guided_access(peer, current)
                if guide and local and not request.POST.get("wg_lan"):
                    guide.update(tried_http=True, denied=isinstance(error, HTTPPolicyDenied))
                    if guide["denied"] or guide["lan"]:
                        context["guide"] = guide
            except HubError as error:
                ok, detail = False, str(error)
            except InvalidToken:
                ok, detail = False, "Не удалось прочитать сохранённые данные входа."
            except (OSError, ValueError) as error:
                ok, detail = False, tls_diagnostic(error)
            if not ok:
                if named and detail == WG_LOGIN_REFUSED:
                    context["replace_login"] = True
                if local and "403/0x1210" in detail and profile["endpoint"].startswith("http://"):
                    detail = "Роутер запретил HTTP через WireGuard (403/0x1210). Используйте HTTPS."
                if detail in SNI_MESSAGES:
                    context["need_domain"] = True
                    context["local_router"] = lan_address(peer.ip)
                    if local and request.POST.get("wg_http") and not request.POST.get("wg_lan"):
                        guide = wg_setup.guided_access(peer, current)
                        if guide and guide["lan"]:
                            context["guide"] = dict(guide, tried_http=True)
                messages.error(request, f"{detail} Старые настройки сохранены.")
                if remembered:
                    return redirect("router", pk=pk)
                return show()
        with transaction.atomic():
            if current and not Connection.objects.select_for_update().filter(
                    pk=current.pk, wg_peer=peer, endpoint=current.endpoint,
                    wg_tls_pin=current.wg_tls_pin, password=current.password,
                    username=current.username, auth_method=current.auth_method, wg_peer__public=peer.public,
                    wg_auto_http=current.wg_auto_http, wg_auto_lan=current.wg_auto_lan).exists():
                messages.error(request, "Настройки уже изменились. Обновите карточку.")
                return redirect("router", pk=pk)
            if verify:
                endpoint = urlsplit(profile["endpoint"])
                address = dict(lan_ip=router_lan(peer, endpoint), scheme=endpoint.scheme, port=endpoint.port)
                shortcuts = peer.apps.filter(login_mode__in=ROUTER_MODES)
                if shortcuts.exists():
                    if shortcuts.count() != 1 or peer.apps.exclude(login_mode__in=ROUTER_MODES).filter(**address).exists():
                        messages.error(request, f"Порт {endpoint.port} занят другим приложением. Проверьте приложения в карточке. Настройки не изменены.")
                        return show()
                    shortcuts.update(**address)
            elif current and current.wg_tls_pin:
                # A password change must never reset a concurrently enrolled certificate.
                profile.pop("wg_tls_pin")
                profile["endpoint"] = current.endpoint
            if remembered and not remembered.consume(current, automatic=False):
                messages.error(request, "Запись устарела. Обновите карточку.")
                return redirect("router", pk=pk)
            revoke_shortcuts(peer)
            peer.firewall_http = profile["endpoint"].startswith("http://")
            peer.save(update_fields=["firewall_http"])
            profile.update(status="unknown", checked_at=None, diagnostic_message="",
                           wg_auto_lan=None, wg_auto_http=not current and request.POST.get("wg_http") == "on",
                           wg_setup_started=None if verify else timezone.now(), wg_retries=0, wg_retry_at=None)
            if editing and not verify:
                profile.update(wg_auto_lan=current.wg_auto_lan, wg_auto_http=current.wg_auto_http)
            if action in ("password", "domain_login"):
                profile["wg_quick_login"] = False
            if not current or profile["endpoint"] != current.endpoint:
                profile.update(wg_https_misses=0, wg_https_last_try=None)
            if verify:
                if current and current.endpoint == profile["endpoint"]:
                    # Re-saving the same HTTP profile must not restart its automatic checks.
                    fields.pop("wg_https_misses", None)
                    fields.pop("wg_https_last_try", None)
                profile.update(fields)
            Connection.objects.update_or_create(wg_peer=peer, defaults=profile)
    if verify:
        apps_changed(request, peer)
        messages.success(request, f"Вход по {endpoint.scheme.upper()} через WireGuard подтверждён. Настройки сохранены.")
    else:
        pending(peer)
        messages.success(request, "Доступ сохранён. Первая проверка пройдёт после подключения WireGuard.")
    return redirect("router", pk=pk)


class RCIForm(forms.Form):
    scheme = forms.ChoiceField(
        label="Протокол управления", choices=[("https", "HTTPS"), ("http", "HTTP")],
        initial="https", widget=forms.Select(attrs={"data-wg-rci": ""}),
    )
    hostname = forms.CharField(
        label="Домен сертификата роутера", required=False, max_length=253, validators=[validate_domain],
        help_text="Введите имя без https:// и порта. Соединение останется внутри WireGuard.",
    )
    port = forms.IntegerField(label="Порт управления", min_value=1, max_value=65535, initial=443)
    auth_method = forms.ChoiceField(label="Способ входа", choices=[
        (Connection.AuthMethod.DIGEST, "Пароль"), (Connection.AuthMethod.TOKEN, "Токен доступа (KeeneticOS 5.1.9+)"),
    ])
    username = forms.CharField(label="Логин Keenetic", required=False, max_length=150)
    password = forms.CharField(label="Пароль или токен", widget=forms.PasswordInput,
                               strip=False, max_length=255)
    internal = forms.BooleanField(
        label="Разрешить HTTP только внутри WireGuard для этого роутера", required=False,
        help_text="Включает RCI для управления правилами, если оно разрешено. Некоторые модели блокируют HTTP. В этом случае выберите HTTPS.",
    )

    def clean(self):
        data = super().clean()
        if data.get("scheme") == "https" and "hostname" in data and not data["hostname"]:
            self.add_error("hostname", "Укажите домен из сертификата роутера.")
        if data.get("scheme") == "http" and not data.get("internal"):
            self.add_error("internal", "Подтвердите использование HTTP внутри WireGuard.")
        if data.get("auth_method") == "digest" and not data.get("username"):
            self.add_error("username", "Укажите логин.")
        return data


@sensitive_post_parameters("password")
@serialized
def rci(request, pk):
    peer = get_object_or_404(WireGuardPeer, router__owner=request.user, router_id=pk)
    initial = {}
    if hasattr(peer, "rci"):
        url = urlsplit(peer.rci.endpoint)
        initial = {
            "scheme": url.scheme, "port": url.port, "hostname": url.hostname if url.scheme == "https" and not peer.rci.wg_tls_pin else "",
            "auth_method": peer.rci.auth_method, "username": peer.rci.username,
        }
    post = request.POST if request.method == "POST" else None
    if post is not None and "scheme" not in post and post.get("internal"):
        # A form opened before the upgrade had only the explicit HTTP opt-in.
        post = post.copy()
        post["scheme"] = "http"
    form = RCIForm(post, initial=initial)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        host = data["hostname"].lower() if data["scheme"] == "https" else peer.ip
        current = getattr(peer, "rci", None)
        endpoint = f'{data["scheme"]}://{host}:{data["port"]}'
        profile = dict(
            wg_tls_pin="", wg_quick_login=False, wg_auto_lan=None, wg_auto_http=False,
            name=peer.router.name, router=peer.router, method=Connection.Method.VPN,
            auth_method=data["auth_method"], username=data["username"],
            password="fernet$" + encrypt_secret(data["password"]), endpoint=endpoint,
            status="unknown", checked_at=None, diagnostic_message="", firmware_update_available=None,
            wg_setup_started=timezone.now(), wg_retry_at=None, wg_retries=0,
        )
        if not current or endpoint != current.endpoint:
            profile.update(wg_https_misses=0, wg_https_last_try=None)
        http = data["scheme"] == "http" and data["internal"]
        verify = bool(current and (current.firmware_at or current.status == "online"))
        if verify:
            from .management.commands.check_status import read_status
            if peer.tunnel[0] != "online":
                form.add_error(None, "Дождитесь подключения туннеля. Старые настройки сохранены.")
            else:
                peer.firewall_http = http
                candidate = Connection(wg_peer=peer, **profile)
                fields = read_status(candidate, timeout=3)
                if candidate.status != "online":
                    form.add_error(None, candidate.diagnostic_message + " Старые настройки сохранены.")
                else:
                    profile.update(fields)
            if form.errors:
                return render(request, "panel/form.html", {
                    "title": "Порт и способ входа", "form": form, "router": peer.router, "peer": peer,
                })
        with transaction.atomic():
            shortcuts = peer.apps.filter(login_mode__in=ROUTER_MODES)
            if verify and shortcuts.exists():
                address = dict(lan_ip="", scheme=data["scheme"], port=data["port"])
                if (shortcuts.count() != 1
                        or peer.apps.exclude(login_mode__in=ROUTER_MODES).filter(**address).exists()):
                    messages.error(request, "Проверьте адрес и порт ярлыка Keenetic. Старые настройки сохранены.")
                    return redirect("router", pk=pk)
                shortcuts.update(**address)
            peer.firewall_http = http
            peer.save(update_fields=["firewall_http"])
            if shortcuts.filter(login_mode=LocalApp.LoginMode.ROUTER_AUTO).exists():
                messages.info(request, "Данные управления обновлены. Включите автовход заново в настройках приложения Keenetic.")
            revoke_shortcuts(peer)
            Connection.objects.update_or_create(wg_peer=peer, defaults=profile)
        apps_changed(request, peer)
        messages.success(request, "Вход подтверждён." if verify else "Настройки сохранены. Проверим вход после подключения туннеля.")
        return redirect("router", pk=pk)
    return render(request, "panel/form.html", {
        "title": "Порт и способ входа", "form": form, "router": peer.router, "peer": peer,
    })


class RouterShortcutForm(forms.ModelForm):
    auto = forms.BooleanField(label="Входить автоматически", required=False)

    class Meta:
        model = LocalApp
        fields = ["name"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        app = self.instance
        self.endpoint = router_endpoint(app.peer)
        self.lan = router_lan(app.peer, self.endpoint) if self.endpoint else ""
        self.can_login = router_autologin(app.peer)
        self.initial["auto"] = (app.login_mode == LocalApp.LoginMode.ROUTER_AUTO or
                                (not app.pk and self.can_login and app.peer.rci.wg_quick_login))
        if not app.pk:
            self.initial["name"] = "Keenetic"

    def clean(self):
        data = super().clean()
        if not self.endpoint:
            raise forms.ValidationError("Сначала настройте управление роутером через WireGuard.")
        if data.get("auto") and not self.can_login:
            raise forms.ValidationError("Для автовхода нужен подтверждённый доступ RCI с паролем через WireGuard.")
        app = self.instance
        app.scheme, app.port, app.lan_ip = self.endpoint.scheme, self.endpoint.port, self.lan
        app.login_mode = LocalApp.LoginMode.ROUTER_AUTO if data.get("auto") else LocalApp.LoginMode.ROUTER
        app.encrypted_credentials = ""
        return data


APP_PRESETS = {"awg": ("AWG Manager", 2222), "hydra": ("HydraRoute", 2000)}


def quick_apps(peer):
    """Offer only explicit, password-free additions to a managed, working tunnel."""
    if peer.deleting or not peer.firewall_enabled or peer.tunnel[0] != "online" or not proxy_enabled():
        return []
    endpoint = router_endpoint(peer)
    if not endpoint or peer.rci.status != "online" or (endpoint.scheme == "http" and not peer.firewall_http):
        return []
    try:
        lan = application_lan(peer, confirmed_only=True)
    except HubError:
        return []
    if settings.WG_LAN_SLOTS and not lan:
        return []
    apps = list(peer.apps.all())
    choices = []
    for kind, (name, port) in APP_PRESETS.items():
        if any(app.icon_kind == kind or (app.lan_ip == lan and app.port == port) for app in apps):
            continue
        # A stale card cannot add an app to a replacement peer or changed Home IP.
        binding = (peer.router_id, peer.pk, peer.public, peer.ip, peer.rci.pk, kind, lan, port)
        choices.append(dict(kind=kind, name=name, port=port, lan_ip=lan, host=lan or peer.ip,
                            token=salted_hmac("wg-quick-app", repr(binding), algorithm="sha256").hexdigest()))
    return choices


class AppForm(forms.ModelForm):
    lan_ip = forms.ChoiceField(label="Адрес приложения", required=False)
    port = forms.IntegerField(
        label="Порт", min_value=1, max_value=65535,
        help_text="Любой порт от 1 до 65535. Сервис должен отвечать на выбранном IP. "
                  "Для HTTPS нужен доверенный сертификат на этот IP.",
    )
    login = forms.CharField(label="Логин приложения", required=False, max_length=150,
                            widget=forms.TextInput(attrs={"autocomplete": "off"}))
    password = forms.CharField(label="Пароль приложения", required=False, strip=False, max_length=512,
                               widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}))

    class Meta:
        model = LocalApp
        fields = ["name", "lan_ip", "scheme", "port", "login_mode", "login", "password"]
        widgets = {"login_mode": forms.Select(attrs={"data-wg-login": ""})}
        help_texts = {"login_mode": "Выберите способ входа только для доверенного сервиса. "
                                    "При открытии сервер передаст ему сохранённые данные через WireGuard."}

    def __init__(self, *args, preset="", **kwargs):
        super().__init__(*args, **kwargs)
        mode = LocalApp.LoginMode
        choices = [(mode.MANUAL, "Войти в самом приложении")]
        if preset == "awg":
            choices += [(mode.AWG, "Автовход через Keenetic"), (mode.AWG_ENTWARE, "Автовход через Entware")]
        elif preset == "hydra":
            choices.append((mode.HYDRA, "Автовход в HydraRoute"))
        else:
            choices += [(key, label) for key, label in mode.choices if key not in (*ROUTER_MODES, mode.MANUAL)]
        # Keep a previously saved Basic profile editable without offering
        # unrelated application protocols to new AWG/Hydra users.
        if self.instance.login_mode == mode.BASIC and preset in ("awg", "hydra"):
            choices.append((mode.BASIC, "HTTP Basic (сохранённый вход)"))
        self.fields["login_mode"].choices = choices
        address = self.fields["lan_ip"]
        peer = self.instance.peer
        address.choices = [("", f"Адрес туннеля · {peer.ip}")]
        try:
            self.lan = application_lan(peer)
        except HubError as exc:
            self.lan = ""
            address.help_text = str(exc)
        if self.lan:
            address.choices += [(self.lan, f"Домашняя сеть · {self.lan}")]
            address.help_text = "Оба адреса доступны через WireGuard. Выберите адрес туннеля, если приложение слушает только на нём."
        elif not address.help_text:
            address.help_text = "Используем адрес туннеля. Для домашней сети нужен один подтверждённый адрес и изоляция на хабе."
        self.stale_address = bool(self.instance.lan_ip and self.instance.lan_ip != self.lan)
        if self.stale_address:
            self.initial["lan_ip"] = self.lan
        if self.instance._state.adding and preset in APP_PRESETS:
            name, port = APP_PRESETS[preset]
            self.initial.update(name=name, port=port, scheme="http", lan_ip=self.lan)
        if self.is_bound and "lan_ip" not in self.data:
            self.data = self.data.copy()
            self.data["lan_ip"] = self.initial.get("lan_ip") or ""
        # Forms opened before the upgrade did not include a login mode.
        if self.is_bound and "login_mode" not in self.data:
            self.data = self.data.copy()
            self.data["login_mode"] = self.instance.login_mode
        if self.instance.encrypted_credentials and not self.stale_address:
            self.fields["login"].help_text = (
                "Оставьте оба поля пустыми, чтобы сохранить прежние данные."
            )
        self.port_defaults = {}
        if self.instance._state.adding and preset not in ("awg", "hydra"):
            self.port_defaults = dict(APP_PRESETS.values())
            self.port_defaults["HydraRoute Neo"] = APP_PRESETS["hydra"][1]
            self.fields["name"].widget.attrs["list"] = "wg-app-ports"
            self.fields["name"].help_text = "Выберите приложение из списка или введите своё название."
            self.fields["port"].required = False

    def clean_port(self):
        port = self.cleaned_data["port"]
        if port is not None:
            return port
        name = self.cleaned_data.get("name", "").casefold()
        for label, default in self.port_defaults.items():
            if name == label.casefold():
                return default
        raise forms.ValidationError("Укажите порт приложения.")

    def clean(self):
        data = super().clean()
        mode = data.get("login_mode")
        if not mode or mode == LocalApp.LoginMode.MANUAL:
            return data
        login, password = data.get("login"), data.get("password")
        if mode == LocalApp.LoginMode.BASIC and login and ":" in login:
            self.add_error("login", "Логин HTTP Basic не может содержать двоеточие.")
        if login or password:
            if not login and "login" not in self.errors:
                self.add_error("login", "Укажите логин приложения.")
            if not password and "password" not in self.errors:
                self.add_error("password", "Укажите пароль приложения.")
        elif not self.instance.encrypted_credentials:
            self.add_error("password", "Для автовхода нужны логин и пароль приложения.")
        elif self.stale_address or {"lan_ip", "scheme", "port", "login_mode"}.intersection(self.changed_data):
            self.add_error("password", "Для нового адреса или способа входа заново введите логин и пароль.")
        return data

    @sensitive_variables()
    def save(self, commit=True):
        app = super().save(commit=False)
        if app.login_mode == LocalApp.LoginMode.MANUAL:
            app.encrypted_credentials = ""
        elif self.cleaned_data["password"]:
            app.encrypted_credentials = seal_credentials(app, self.cleaned_data["login"], self.cleaned_data["password"])
        if commit:
            app.save()
        return app


@never_cache
@sensitive_post_parameters("login", "password")
@serialized
def app_edit(request, pk, app_pk=None):
    peer = get_object_or_404(WireGuardPeer, router__owner=request.user, router_id=pk)
    app = get_object_or_404(peer.apps, pk=app_pk) if app_pk else LocalApp(peer=peer)
    old_lan = app.lan_ip
    preset = request.GET.get("preset", "")
    link = None
    if not app_pk and "from_link" in request.GET:
        raw = request.GET["from_link"]
        if not raw.isascii() or not raw.isdigit() or len(raw) > 18:
            return HttpResponseBadRequest("Некорректная ссылка.")
        link = get_object_or_404(PanelLink, owner=request.user, router_id=pk, pk=int(raw),
                                 kind=PanelLink.Kind.EXTRA)
        # A public link is only a display hint, never a proxy target.
        preset = {"awgm": "awg", "awg manager": "awg", "hydraroute": "hydra",
                  "hydraroute neo": "hydra", "keenui": "keenetic",
                  "keenetic": "keenetic"}.get(link.name.strip().casefold(), "custom")
    if app_pk:
        preset = app.icon_kind
    elif preset not in ("keenetic", "awg", "hydra", "custom"):
        preset = "custom" if request.method == "POST" else ""
    post = request.POST if request.method == "POST" else None
    quick = post is not None and "quick_app" in post
    if quick:
        if app_pk or link or preset not in APP_PRESETS:
            return HttpResponseBadRequest("Выберите приложение в карточке клиента.")
        choice = next((item for item in quick_apps(peer) if item["kind"] == preset
                       and constant_time_compare(item["token"], post["quick_app"])), None)
        if not choice:
            messages.info(request, "Проверьте список приложений и подключение. Настройки не изменены.")
            return redirect(reverse("router", args=[pk]) + "#apps")
        post = dict(name=choice["name"], port=choice["port"], scheme="http",
                    lan_ip=choice["lan_ip"], login_mode=LocalApp.LoginMode.MANUAL)
    if preset == "keenetic":
        if request.method == "GET" and not app_pk and not link:
            existing = peer.apps.filter(login_mode__in=ROUTER_MODES).first()
            if existing:
                return redirect("wg_app_edit", pk=pk, app_pk=existing.pk)
        form = RouterShortcutForm(post, instance=app, auto_id="app_%s")
    else:
        form = AppForm(post, instance=app, auto_id="app_%s", preset=preset)
    if link:
        form.initial["name"] = link.name or link.domain[:100]
    if link and request.method == "POST" and request.POST.get("confirm_target") != "yes":
        form.add_error(None, "Подтвердите адрес и порт приложения.")
    if request.method == "POST" and form.is_valid():
        try:
            with transaction.atomic():
                if app_pk:
                    ProxyGrant.objects.filter(app=app).delete()
                app.status, app.checked_at = "unknown", None
                app.check_started_at, app.check_message = None, ""
                form.save()
                if preset == "keenetic":
                    Connection.objects.filter(wg_peer=peer).update(wg_quick_login=False)
                apps_changed(request, peer, app.pk, old_lan=old_lan)
            if quick:
                return redirect(reverse("router", args=[pk]) + "#apps")
            return redirect("router", pk=pk)
        except IntegrityError:
            form.add_error(None, "Этот адрес уже добавлен. Откройте настройки существующего приложения.")
    return render(request, "panel/app_form.html", {
        "peer": peer, "form": form, "preset": preset, "link": link, "editing": bool(app_pk),
        "shortcut": peer.apps.filter(login_mode__in=ROUTER_MODES).first() if not app_pk else None,
    })


@require_GET
@never_cache
def app_statuses(request, pk=None):
    apps = LocalApp.objects.filter(peer__router__owner=request.user)
    if pk is not None:
        router = Router.objects.select_related("wg").filter(owner=request.user, pk=pk).first()
        if not router:
            return JsonResponse({"missing": True}, status=404)
        if hasattr(router, "wg") and router.wg.deleting:
            return JsonResponse({"deleting": True, "apps": []})
        apps = apps.filter(peer__router=router)
    fields = ("id", "status", "checked_at", "check_message", "check_started_at")
    result = {"apps": [status_data(app) for app in apps.only(*fields)]}
    if pk is not None and hasattr(router, "wg"):
        connections = list(router.connections.only(
            "router_id", "status", "checked_at", "wg_peer_id", "diagnostic_message",
            "auth_method", "endpoint", "wg_retry_at", "wg_retries"))
        result["live"] = live_status(router.wg, connections)
    return JsonResponse(result)


@require_POST
@never_cache
@sensitive_variables()
@serialized
def app_action(request, pk, app_pk, operation):
    app = get_object_or_404(LocalApp, pk=app_pk, peer__router_id=pk, peer__router__owner=request.user)
    if operation == "delete" and request.POST.get("confirm") == operation:
        with transaction.atomic():
            app.delete()
            apps_changed(request, app.peer, old_lan=app.lan_ip)
        return redirect("router", pk=pk)
    if operation != "open":
        return HttpResponseBadRequest("Подтвердите действие.")
    return open_app(request, app)


def quick_router(peer):
    """Offer the existing, verified management target without a setup form."""
    endpoint = router_endpoint(peer)
    if (not endpoint or (endpoint.scheme == "http" and not peer.firewall_http)
            or peer.rci.status != Connection.Status.ONLINE
            or not peer.enabled or not peer.registered or peer.deleting or not proxy_enabled()):
        return None
    lan = router_lan(peer, endpoint)
    if peer.apps.filter(lan_ip=lan, scheme=endpoint.scheme, port=endpoint.port).exists():
        return None
    auto = peer.rci.wg_quick_login and router_autologin(peer)
    return LocalApp(peer=peer, name="Keenetic", lan_ip=lan, scheme=endpoint.scheme, port=endpoint.port,
                    login_mode=LocalApp.LoginMode.ROUTER_AUTO if auto else LocalApp.LoginMode.ROUTER)


def open_router(request, peer):
    # A second click may arrive from a card rendered before the first POST.
    app = peer.apps.filter(login_mode__in=ROUTER_MODES).first() or quick_router(peer)
    if not app:
        return HttpResponseBadRequest("Обновите карточку и проверьте доступ к Keenetic.")
    return open_app(request, app)


def open_app(request, app):
    problem = entry_problem(request, app)
    if problem:
        return HttpResponseBadRequest(problem)
    if not app.pk:
        try:
            with transaction.atomic():
                app.save(force_insert=True)
                Connection.objects.filter(wg_peer=app.peer).update(wg_quick_login=False)
                apps_changed(request, app.peer, app.pk)
        except IntegrityError:
            return HttpResponseBadRequest("Этот адрес уже добавлен. Обновите карточку.")
    ticket = secrets.token_urlsafe(32)
    grant = ProxyGrant.objects.create(
        app=app, session_id=request.session.session_key, host_id=uuid.uuid4(),
        digest=hashlib.sha256(ticket.encode()).hexdigest(),
        expires=timezone.now() + timedelta(seconds=45))
    return render(request, "panel/proxy_entry.html", {
        "host": f"{grant.host_id.hex}.{settings.WG_PROXY_DOMAIN}", "ticket": ticket,
    })
