from collections import Counter
from hashlib import sha256
from datetime import timedelta
import json
from urllib.parse import urlsplit

from django import forms
from django.conf import settings
from . import traffic, wg_firewall, wg_health, wg_setup, wg_views, wireguard
from .wg_transport import router_lan
from .client_summary import client_summary, connection_state, https_origin, latest

from django.contrib import messages
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import HttpResponseBadRequest, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import path, reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_POST
from .forms import AccountPasswordForm, ClientCreateForm, ConnectionForm, PanelAccessForm, PanelForm, RouterDomainForm, RouterForm, RouterNameForm
from .management.commands.check_status import (
    probe_firmware_update,
    refresh_connection,
    request_firmware_update,
    request_router_reboot,
)
from .models import (Connection, LocalApp, PanelLink, RemovalNotice, RemovalResult,
                     ROUTER_DOMAIN_RE, Router, WireGuardPeer)


def must_rotate(view):
    @login_required
    def wrapped(request, *args, **kwargs):
        if request.user.must_change_password and request.resolver_match.url_name != "change_password":
            return redirect("change_password")
        # A stale tab must not issue new grants or re-enable automation during removal.
        route = request.resolver_match.url_name
        if ("pk" in kwargs and route not in {"router", "router_delete", "wg_rci", "wg_access", "wg_app_statuses"}
                and not (route == "wg_action" and kwargs.get("operation") == "enable")
                and WireGuardPeer.objects.filter(router_id=kwargs["pk"], router__owner=request.user,
                                                 deleting=True).exists()):
            return redirect("router", pk=kwargs["pk"])
        return view(request, *args, **kwargs)
    return wrapped


def login_view(request):
    return auth_views.LoginView.as_view(
        template_name="panel/login.html",
        redirect_authenticated_user=True,
    )(request)


@login_required
def change_password(request):
    if request.method == "POST":
        form = AccountPasswordForm(request.user, request.POST)
        if form.is_valid():
            user = form.save()
            user.must_change_password = False
            user.save(update_fields=["password", "must_change_password"])
            return redirect("overview")
    else:
        form = AccountPasswordForm(request.user)
    return render(request, "panel/form.html", {"title": "Изменение пароля", "form": form, "forced": request.user.must_change_password})


def current_routers(owner):
    # A pending cleanup still needs its tunnel, but is no longer a client.
    return Router.objects.filter(owner=owner).exclude(wg__deleting=True)


def inventory_revision(ids):
    return sha256(repr(sorted(ids)).encode()).hexdigest()[:20]


@must_rotate
@never_cache
def overview(request):
    routers = list(
        current_routers(request.user)
        .select_related("wg").prefetch_related("connections")
        .order_by("name")
    )
    status_counts = Counter()
    firmware_counts = Counter()
    uptime_counts = Counter()
    model_counts = Counter()
    colors = ["#168966", "#dc5763", "#94a5bc", "#1979c9", "#8a68d4", "#e59739", "#3ea3b6", "#bc6479"]

    for router in routers:
        connections = list(router.connections.all())
        state = connection_state(connections, getattr(router, "wg", None)).label
        status_counts[state] += 1
        latest_firmware = latest(connections, "firmware", "firmware_at")
        firmware_counts[latest_firmware.firmware if latest_firmware else "Неизвестно"] += 1
        latest_diagnostic = latest(connections, "uptime_seconds", "diagnostics_at")
        if latest_diagnostic and latest_diagnostic.uptime_seconds is not None:
            uptime = latest_diagnostic.uptime_seconds
            if uptime < 86400:
                uptime_label = "Меньше 1 дня"
            elif uptime < 7 * 86400:
                uptime_label = "1–7 дней"
            elif uptime < 30 * 86400:
                uptime_label = "7–30 дней"
            else:
                uptime_label = "Больше 30 дней"
        else:
            uptime_label = "Неизвестно"
        uptime_counts[uptime_label] += 1

        latest_model_connection = latest(connections, "device_model", "checked_at")
        model = latest_model_connection.device_model if latest_model_connection else ""
        model_counts[model or "Неизвестно"] += 1

    def chart(title, counts, order=None):
        entries = []
        for label, count in (order if order is not None else sorted(counts.items(), key=lambda item: (-item[1], item[0]))):
            index = len(entries) + (0 if title == "Статус клиентов" else 3)
            entries.append({"label": label, "count": count, "color": colors[index % len(colors)]})
        total = sum(item["count"] for item in entries)
        stops = []
        start = 0.0
        for item in entries:
            if not item["count"] or not total:
                continue
            end = start + item["count"] * 360 / total
            stops.append(f"{item['color']} {start:.2f}deg {end:.2f}deg")
            start = end
        gradient = ", ".join(stops) if stops else "#e6eaf0 0deg 360deg"
        return {"title": title, "entries": entries, "total": total, "gradient": gradient}

    status_chart = chart("Статус клиентов", status_counts, [
        ("Активны", status_counts["Онлайн"]),
        ("Офлайн", status_counts["Офлайн"]),
        ("Неизвестно", status_counts["Неизвестно"]),
    ])
    firmware_chart = chart("Версии KeeneticOS", firmware_counts)
    uptime_chart = chart("Время работы", uptime_counts, [
        ("Меньше 1 дня", uptime_counts["Меньше 1 дня"]),
        ("1–7 дней", uptime_counts["1–7 дней"]),
        ("7–30 дней", uptime_counts["7–30 дней"]),
        ("Больше 30 дней", uptime_counts["Больше 30 дней"]),
        ("Неизвестно", uptime_counts["Неизвестно"]),
    ])
    model_chart = chart("Модели роутеров", model_counts)
    return render(request, "panel/overview.html", {
        "inventory_revision": inventory_revision(r.pk for r in routers),
        "router_count": len(routers),
        "active_count": status_counts["Онлайн"],
        "offline_count": status_counts["Офлайн"],
        "unknown_count": status_counts["Неизвестно"],
        "charts": [status_chart, firmware_chart, uptime_chart, model_chart],
        "status_chart": status_chart,
        "firmware_chart": firmware_chart,
        "uptime_chart": uptime_chart,
        "model_chart": model_chart,
    })


@must_rotate
def router_list(request):
    return render(request, "panel/routers.html", {"client_create_auto_open": True})


@must_rotate
@never_cache
def clients(request):
    active = current_routers(request.user)
    deleting = WireGuardPeer.objects.filter(router__owner=request.user, deleting=True)
    if request.headers.get("Accept") == "application/json":
        pending = list(deleting.values_list("router_id", "firewall_checked_at"))
        return JsonResponse({
            "deleting": [pk for pk, _ in pending],
            "paused": [pk for pk, checked in pending if checked],
            "revision": inventory_revision(active.values_list("pk", flat=True)),
        })
    routers = active.select_related("wg", "wireguardlease").prefetch_related(
        "connections", "wg__apps")
    client_panels = {}
    for panel in PanelLink.objects.filter(owner=request.user, router__in=routers).select_related("router"):
        client_panels.setdefault(panel.router_id, []).append(panel)

    clients = [client_summary(router, client_panels.get(router.pk, [])) for router in routers]
    now = timezone.now()
    receipts = list(RemovalNotice.objects.filter(
        owner=request.user, created_at__gte=now - timedelta(minutes=15)).order_by("-pk"))
    for notice in receipts:
        # A reload or a second deletion must not restart the banner timer.
        age_ms = max(0, int((now - notice.created_at).total_seconds() * 1000))
        duration = 5000 if notice.result == RemovalResult.CONFIRMED else 12000
        notice.banner_ms = max(0, duration - age_ms)
        notice.remaining_ms = max(0, 900000 - age_ms)
    return render(request, "panel/clients.html", {
        "inventory_revision": inventory_revision(r.pk for r in routers),
        "pending_removals": deleting.select_related("router"),
        "removals": receipts,
        "clients": clients, "update_count": sum(bool(item["updates"]) for item in clients),
    })


@must_rotate
@require_POST
def dismiss_removal(request, notice_id):
    # A receipt is independent of the client, lease and pending cleanup jobs.
    RemovalNotice.objects.filter(owner=request.user, pk=notice_id).delete()
    if request.headers.get("Accept") == "application/json":
        return JsonResponse({"dismissed": True})
    return redirect("clients")


@must_rotate
def router_detail(request, pk):
    router = get_object_or_404(
        Router.objects.select_related("wg", "wireguardlease").prefetch_related("connections", "wg__apps"),
        owner=request.user, pk=pk)
    if hasattr(router, "wg") and router.wg.deleting:
        return render(request, "panel/removal.html", {"router": router, "peer": router.wg})
    panels = list(PanelLink.objects.filter(owner=request.user, router=router).order_by("kind", "name", "pk"))
    info = client_summary(router, panels)
    if info["wg_connection"] and not info["router_app"]:
        shortcut = wg_views.quick_router(info["peer"])
        if shortcut:
            info["routes"].insert(0, {"label": "WireGuard", "app": shortcut})
            info["quick_router"] = True
    connections = info["connections"]
    chosen = request.GET.get("interfaces")
    if chosen:
        info["interfaces"] = next((c for c in connections if str(c.pk) == chosen), info["interfaces"])
    source = info["interfaces"]
    info["active_interfaces"] = sum(row.get("status_key") == "online" for row in source.interface_items) if source else 0
    if not info["wg_connection"]:
        info["wg_existing_login"] = wg_setup.RouterLogin(auto_id="existing_%s")
        info["wg_existing_form"] = wg_setup.LocalAccess(auto_id="existing_%s")
        info["rci_sources"] = [option for _, option in wg_setup.source_options(connections, info["peer"])]
    else:
        try:
            url = urlsplit(info["wg_connection"].endpoint)
            destination = router_lan(info["peer"], url) or info["peer"].ip
            info["rci_destination"] = f"{destination}:{url.port}"
        except ValueError:
            info["rci_destination"] = "проверьте порт"
    info["proxy_ready"] = wg_views.proxy_enabled()
    info["setup_wg"] = request.GET.get("setup") == "wg"
    if info["peer"]:
        info["show_import"] = (info["peer"].enabled and not info["peer"].handshake
                               and (info["setup_wg"] or not info["routes"]))
        info["quick_apps"] = wg_views.quick_apps(info["peer"])
        info["guide"] = wg_setup.guided_access(info["peer"], info["wg_connection"])
        if info["setup_wg"] and request.session.get("wg_download") == [router.pk, info["peer"].public]:
            del request.session["wg_download"]
            info["download_now"] = True
    info["pairing"] = wg_setup.pairing(info["peer"], info["wg_connection"])
    if info["pairing"]:
        from .wg_rejoin import choices
        info["remembered"] = choices(info["wg_connection"], info["pairing"]["binding"])
    try:
        wg_network = wireguard.network() if settings.WG_ENDPOINT else None
    except wireguard.HubError:
        wg_network = None
    return render(request, "panel/router.html", {
        "wg_network": wg_network,
        **info,
        "client_title": connections[0].name if connections else router.name,
    })


@must_rotate
@require_POST
def router_delete(request, pk):
    cleanup = False
    router = get_object_or_404(Router, owner=request.user, pk=pk)
    with transaction.atomic():
        peer = WireGuardPeer.objects.filter(router=router).first()
        if peer is None:
            wireguard.release_client(router)
        else:
            if request.POST.get("confirm") != "delete-client":
                return HttpResponseBadRequest("Подтвердите удаление клиента вместе с WireGuard.")
            if peer.deleting:
                return redirect("router", pk=pk)
            # Older forms never offered removal on the router. Do not expand
            # their consent or resume an old pending job with new side effects.
            cleanup = request.POST.get("remove_profile") == "yes"
            WireGuardPeer.objects.filter(pk=peer.pk).update(
                profile_cleanup=RemovalResult.REQUESTED if cleanup else "",
                keep_certificate=request.POST.get("keep_certificate") == "yes",
                deleting=True, firewall_enabled=False, firewall_checked_at=None,
                firewall_message="Проверяем отзыв правил и отключение от хаба.")
            # Invalidate proxy grants immediately, even when the router is offline.
            peer.apps.all().delete()
            router.connections.filter(wg_peer__isnull=True).delete()
            PanelLink.objects.filter(owner=request.user, router=router).delete()
            if peer.permits.exists() or (cleanup and hasattr(peer, "rci")):
                transaction.on_commit(lambda: wg_health.enqueue(wg_firewall.sync_firewalls, peer.pk))
                return redirect("clients")
    if peer:
        wg_firewall.sync_firewalls(peer.pk)
        if WireGuardPeer.objects.filter(pk=peer.pk).exists():
            return redirect("clients")
    if not cleanup:
        messages.success(request, f"Клиент «{router.name}» и его данные удалены.", extra_tags="client-removed")
    return redirect("clients")


@must_rotate
@require_POST
def router_rename(request, pk):
    router = get_object_or_404(Router, owner=request.user, pk=pk)
    form = RouterNameForm(request.POST, instance=router)
    if not form.is_valid():
        messages.error(request, "Введите название клиента длиной от 1 до 100 символов.")
        return redirect("router", pk=pk)
    router = form.save()
    primary_connection = router.connections.order_by("pk").first()
    if primary_connection and primary_connection.name != router.name:
        primary_connection.name = router.name
        primary_connection.save(update_fields=["name"])
    messages.success(request, f"Название клиента изменено на «{router.name}».")
    return redirect("router", pk=pk)


@must_rotate
def panel_access_add(request, pk):
    router = get_object_or_404(Router, owner=request.user, pk=pk)
    form = PanelAccessForm(request.POST or None, initial={
        "kind": PanelLink.Kind.EXTRA if request.GET.get("kind") == "extra" else PanelLink.Kind.ROUTER,
    })
    if request.method == "POST" and form.is_valid():
        access = form.save(commit=False)
        access.owner = request.user
        access.router = router
        access.save()
        return redirect("clients")
    return render(request, "panel/form.html", {
        "title": f"Новый адрес панели · {router.name}",
        "form": form,
    })


@must_rotate
def panel_access_edit(request, pk, panel_pk):
    router = get_object_or_404(Router, owner=request.user, pk=pk)
    access = get_object_or_404(PanelLink, owner=request.user, router=router, pk=panel_pk)
    form = PanelAccessForm(
        request.POST or None,
        instance=access,
        initial={"name": access.name or access.domain},
    )
    if request.method == "POST" and form.is_valid():
        form.save()
        return redirect("clients")
    return render(request, "panel/form.html", {
        "title": f"Изменить адрес панели · {router.name}",
        "form": form,
        "delete_url": f"/routers/{router.pk}/panels/{access.pk}/delete/",
        "delete_label": f"Удалить панель «{access.name or access.domain}»",
    })


@must_rotate
def panel_access_delete(request, pk, panel_pk):
    router = get_object_or_404(Router, owner=request.user, pk=pk)
    access = get_object_or_404(PanelLink, owner=request.user, router=router, pk=panel_pk)
    if request.method == "POST":
        access.delete()
    return redirect("clients")


@must_rotate
@sensitive_post_parameters("wg_password", "password")
def router_add(request):
    if request.method == "GET":
        if request.GET.get("capacity") and settings.WG_ENDPOINT:
            try:
                info = wireguard.capacity()
                hint = "" if info["free"] else "Свободных мест WireGuard нет."
                if hint and info["minutes"]:
                    hint += f" Попробуйте через {info['minutes']} мин."
                elif hint:
                    hint += " Проверьте резерв в настройках панели."
            except wireguard.HubError as exc:
                hint = str(exc)
            return JsonResponse({"hint": hint})
        return redirect(f"{reverse('routers')}?open=1")

    # The object-creation dialog creates a client router and its first RCI
    # connection together. The legacy RouterForm path remains available for
    # existing integrations that only submit a router name/domain.
    via = request.POST.get("via")
    if via == "wg":
        if not settings.WG_ENDPOINT:
            messages.error(request, "WireGuard на сервере не настроен.")
            return redirect("routers")
        name = RouterNameForm(request.POST)
        login, local = wg_setup.creation_forms(request.POST, auto_id="new_%s")
        if not name.is_valid() or (login and (not login.is_valid() or not local.is_valid())):
            return render(request, "panel/routers.html", {
                "wg_start": request.POST.get("wg_start"), "wg_name_error": name["name"].errors, "client_create_auto_open": True,
                "wg_local_form": local or wg_setup.LocalAccess(auto_id="new_%s"),
                "wg_login_form": login or wg_setup.RouterLogin(auto_id="new_%s", use_required_attribute=False),
                "client_create_form": ClientCreateForm(initial={
                    "method": "direct", "name": name.cleaned_data.get("name", "")}, auto_id="new_%s"),
            })
        router = Router(owner=request.user, name=name.cleaned_data["name"])
        # Legacy callers without a setup mode expect a saved, retryable card
        # on hub failure. The unified dialog creates client and lease atomically.
        legacy = not request.POST.get("wg_start")
        if legacy:
            router.save()
        try:
            wireguard.synchronize(router, "create", **wg_setup.creation_options(request.POST, new_client=True, login=login, local=local))
            wg_setup.schedule_download(request, router)
        except wireguard.HubError as exc:
            if legacy:
                messages.warning(request, f"Клиент сохранён. {exc} Повторите настройку в карточке.")
                return redirect(reverse("router", args=[router.pk]) + "?setup=wg")
            return render(request, "panel/routers.html", {
                "wg_start": request.POST.get("wg_start"), "client_create_auto_open": True,
                "wg_setup_error": str(exc), "wg_local_form": local or wg_setup.LocalAccess(auto_id="new_%s"),
                "wg_login_form": login or wg_setup.RouterLogin(auto_id="new_%s", use_required_attribute=False),
                "client_create_form": ClientCreateForm(initial={
                    "method": "direct", "name": name.cleaned_data["name"]}, auto_id="new_%s"),
            })
        return redirect(reverse("router", args=[router.pk]) + "?setup=wg")

    if "endpoint" in request.POST or via == "https":
        data = request.POST.copy()
        data["method"] = Connection.Method.DIRECT
        form = ClientCreateForm(data, auto_id="new_%s")
        if form.is_valid():
            with transaction.atomic():
                connection = form.save(commit=False)
                router = Router.objects.create(owner=request.user, name=connection.name)
                connection.router = router
                connection.save()
                host = (urlsplit(connection.endpoint).hostname or "").encode("idna").decode("ascii").lower()
                if ROUTER_DOMAIN_RE.fullmatch(host) and urlsplit(connection.endpoint).port in (None, 443):
                    PanelLink.objects.create(
                        owner=request.user,
                        router=router,
                        kind=PanelLink.Kind.ROUTER,
                        name="KeenUI",
                        domain=host,
                    )
            try:
                connection = refresh_connection(connection) or connection
            except Exception:
                # The client and its first connection are already committed;
                # a network or parser failure must not turn a successful save
                # into an error page or lose the newly created client.
                connection.status = Connection.Status.UNKNOWN
                connection.checked_at = timezone.now()
                connection.diagnostic_message = "Первичная проверка не завершилась. Запустите её вручную."
                connection.save(update_fields=["status", "checked_at", "diagnostic_message"])
                messages.warning(
                    request,
                    "Клиент добавлен, но автоматическая проверка не завершилась. "
                    "Откройте диагностику и запустите проверку ещё раз.",
                )
            else:
                connection.refresh_from_db()
                if connection.status == Connection.Status.ONLINE:
                    details = []
                    if connection.firmware:
                        details.append(f"KeeneticOS {connection.firmware}")
                    if connection.device_model:
                        details.append(connection.device_model)
                    if connection.interfaces_at:
                        details.append(f"интерфейсов: {len(connection.interfaces_data or [])}")
                    summary = ", ".join(details)
                    message = "Клиент добавлен, проверка роутера завершена."
                    if summary:
                        message += f" Получено: {summary}."
                    messages.success(request, message)
                else:
                    messages.warning(
                        request,
                        "Клиент добавлен, но роутер не ответил на первую проверку. "
                        "Проверьте HTTPS-адрес, способ авторизации и доступность веб-интерфейса.",
                    )
            return redirect("clients")
        form.fields["method"].widget = forms.HiddenInput()
        return render(request, "panel/routers.html", {"client_create_form": form, "client_create_auto_open": True})

    form = RouterForm(request.POST or None)
    if form.is_valid():
        router = form.save(commit=False)
        router.owner = request.user
        router.save()
        if form.cleaned_data["craze_domain"]:
            PanelLink.objects.update_or_create(
                owner=request.user,
                kind=PanelLink.Kind.ROUTER,
                router=router,
                defaults={
                    "domain": form.cleaned_data["craze_domain"],
                    "name": f"{router.name} · роутер"[:100],
                },
            )
        return redirect("router", pk=router.pk)
    return render(request, "panel/routers.html", {"client_create_form": form, "client_create_auto_open": True})


@must_rotate
def router_domain(request, pk):
    router = get_object_or_404(Router, owner=request.user, pk=pk)
    existing = PanelLink.objects.filter(
        owner=request.user,
        kind=PanelLink.Kind.ROUTER,
        router=router,
    ).first()
    form = RouterDomainForm(request.POST or None, initial={"domain": existing.domain if existing else ""})
    if request.method == "POST" and form.is_valid():
        domain = form.cleaned_data["domain"]
        if domain:
            panel = PanelLink.objects.filter(
                owner=request.user, kind=PanelLink.Kind.ROUTER, router=router,
            ).first()
            if panel:
                panel.domain = domain
                if not panel.name:
                    panel.name = f"{router.name} · роутер"[:100]
                panel.save(update_fields=["domain", "name"])
            else:
                PanelLink.objects.create(
                    owner=request.user, kind=PanelLink.Kind.ROUTER, router=router,
                    domain=domain, name=f"{router.name} · роутер"[:100],
                )
        else:
            PanelLink.objects.filter(owner=request.user, kind=PanelLink.Kind.ROUTER, router=router).delete()
        return redirect("router", pk=router.pk)
    return render(request, "panel/form.html", {"title": f"CrazeDNS · {router.name}", "form": form})


@must_rotate
def connection_add(request, pk):
    router = get_object_or_404(Router, owner=request.user, pk=pk)
    form = ConnectionForm(request.POST or None, initial={"name": router.name, "method": Connection.Method.DIRECT})
    if request.GET.get("via") == "https":
        form.fields["method"].disabled = True
        form.fields["method"].widget = forms.HiddenInput()
    if request.method == "POST" and form.is_valid():
        connection = form.save(commit=False)
        connection.router = router
        connection.save()
        refresh_connection(connection)
        return redirect("router", pk=pk)
    return render(request, "panel/form.html", {"title": f"Подключение · {router.name}", "form": form})


@must_rotate
def connection_edit(request, pk, connection_pk):
    router = get_object_or_404(Router, owner=request.user, pk=pk)
    connection = get_object_or_404(router.connections.all(), pk=connection_pk)
    if connection.wg_peer_id:
        return redirect("wg_rci", pk=pk)
    form = ConnectionForm(request.POST or None, instance=connection)
    if request.method == "POST" and form.is_valid():
        connection = form.save()
        if router.connections.order_by("pk").values_list("pk", flat=True).first() == connection.pk:
            router.name = connection.name
            router.save(update_fields=["name"])
        refresh_connection(connection)
        return redirect("router", pk=pk)
    connection.origin_host = urlsplit(https_origin(connection)).netloc
    return render(request, "panel/form.html", {
        "title": f"Подключение · {connection.name}", "form": form,
        "router": router, "removable_connection": connection,
    })


@must_rotate
@require_POST
@wg_views.serialized
@transaction.atomic
def connection_delete(request, pk, connection_pk):
    router = get_object_or_404(Router, owner=request.user, pk=pk)
    connection = get_object_or_404(router.connections, pk=connection_pk)
    is_rci = connection.wg_peer_id is not None
    if request.POST.get("confirm") != ("delete-rci" if is_rci else "delete-connection"):
        return HttpResponseBadRequest("Подтвердите удаление выбранного подключения.")
    if is_rci:
        peer = get_object_or_404(WireGuardPeer, pk=connection.wg_peer_id, router=router)
        if peer.deleting:
            return redirect("router", pk=pk)
        if peer.permits.exists():
            # The worker needs these credentials until every owned ACL is gone.
            messages.error(request, "Доступ RCI сохранён. Дождитесь отзыва правил панели в разделе «Межсетевой экран».")
            return redirect("router", pk=pk)
        wg_views.clear_management(peer)
    connection.delete()
    messages.success(request, "Доступ RCI удалён. Туннель WireGuard сохранён." if is_rci else
                     f"Подключение «{connection.name}» удалено. Клиент сохранён.")
    return redirect("router", pk=pk)


@must_rotate
@require_POST
def connection_check(request, pk, connection_pk):
    connection = get_object_or_404(
        Connection, router__owner=request.user, router_id=pk, pk=connection_pk,
    )
    check_https = request.POST.get("check_https") == "1"
    if check_https:
        if not connection.wg_peer_id or connection.wg_peer.router_id != pk:
            return HttpResponseBadRequest("Выберите управление через WireGuard.")
        if connection.endpoint.startswith("https://"):
            messages.info(request, "Подключение уже использует HTTPS через WireGuard.")
            return redirect("router", pk=pk)
        if not connection.endpoint.startswith("http://") or not connection.endpoint.endswith(":80"):
            messages.warning(request, "Автопереход доступен только для HTTP на порту 80.")
            return redirect("router", pk=pk)
    was_http = connection.wg_peer_id and connection.endpoint.startswith("http://")
    if connection.wg_peer_id and connection.wg_peer.router_id == pk:
        wg_views.enqueue_checks(connection.wg_peer_id)
    try:
        # Manual check bypasses the scheduled interval and refreshes the current
        # version, model, uptime, system data and network interfaces from RCI.
        if check_https:
            refresh_connection(connection, manual_https=True)
        else:
            connection = refresh_connection(connection) or connection
        connection.refresh_from_db()
    except Connection.DoesNotExist:
        return redirect("clients")
    except Exception:
        updated = Connection.objects.filter(pk=connection_pk, router__owner=request.user, router_id=pk).update(
            checked_at=timezone.now(), diagnostic_message="Проверка не завершена. Повторите попытку и проверьте доступ к веб-интерфейсу.")
        if not updated:
            return redirect("clients")
        if request.headers.get("Accept") == "application/json":
            return JsonResponse({"status": "error"})
        messages.error(request, f"Не удалось обновить данные подключения «{connection.name}». Проверьте адрес и авторизацию.")
        if request.POST.get("return_to") == "clients":
            return redirect("clients")
        return redirect("router", pk=pk)
    if (connection.wg_peer_id and connection.status == Connection.Status.ONLINE
            and connection.wg_peer.router_id == pk and connection.wg_peer.wan_guard
            and connection.wg_peer.firewall_enabled and not connection.wg_peer.deleting):
        wg_firewall.pending(connection.wg_peer)
        transaction.on_commit(lambda: wg_health.enqueue(wg_firewall.sync_firewalls, connection.wg_peer_id))
    if request.headers.get("Accept") == "application/json":
        return JsonResponse({"status": connection.status})
    if connection.status == Connection.Status.ONLINE:
        if was_http and connection.endpoint.startswith("https://"):
            messages.success(request, f"Вход подтверждён. Управление роутером «{connection.name}» переведено на HTTPS через WireGuard.")
        elif check_https:
            issue = getattr(connection, "https_issue", "") or "Вход по HTTPS не подтверждён."
            messages.warning(request, f"HTTPS не подключён. {issue} Сохранён HTTP через WireGuard.")
        else:
            messages.success(request, f"Данные роутера «{connection.name}» и время работы обновлены.")
    else:
        detail = connection.diagnostic_message or "Роутер не ответил на проверку."
        messages.warning(request, f"Не удалось получить свежие данные от «{connection.name}»: {detail}",
                         extra_tags=f"check-alert check-{connection.pk}")
    if request.POST.get("return_to") == "clients":
        return redirect("clients")
    return redirect("router", pk=pk)


@must_rotate
@require_POST
def interface_order(request, pk, connection_pk):
    connection = get_object_or_404(
        Connection, router__owner=request.user, router_id=pk, pk=connection_pk,
    )
    try:
        payload = json.loads(request.body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return JsonResponse({"error": "Некорректный формат данных."}, status=400)
    order = payload.get("order") if isinstance(payload, dict) else None
    if not isinstance(order, list) or len(order) > 1000 or any(not isinstance(key, str) or len(key) > 200 for key in order):
        return JsonResponse({"error": "Некорректный порядок интерфейсов."}, status=400)

    available = {
        f"{item.get('type') or 'Другие'}::{item.get('name') or ''}"
        for item in (connection.interfaces_data or []) if isinstance(item, dict)
    }
    if len(set(order)) != len(order) or not set(order).issubset(available):
        return JsonResponse({"error": "Список интерфейсов устарел. Обновите страницу."}, status=409)
    connection.interface_order = order
    connection.save(update_fields=["interface_order"])
    return JsonResponse({"saved": True})


@must_rotate
@require_POST
def interface_visibility(request, pk, connection_pk):
    connection = get_object_or_404(
        Connection, router__owner=request.user, router_id=pk, pk=connection_pk,
    )
    try:
        payload = json.loads(request.body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return JsonResponse({"error": "Некорректный формат данных."}, status=400)
    if not isinstance(payload, dict):
        return JsonResponse({"error": "Некорректный формат данных."}, status=400)
    if "hide_inactive" in payload:
        hide_inactive = payload["hide_inactive"]
        if not isinstance(hide_inactive, bool):
            return JsonResponse({"error": "Некорректное состояние фильтра."}, status=400)
        connection.hide_inactive_interfaces = hide_inactive
        connection.save(update_fields=["hide_inactive_interfaces"])
        return JsonResponse({"saved": True, "hide_inactive": hide_inactive})
    hidden = payload.get("hidden_groups")
    if not isinstance(hidden, list) or len(hidden) > 100 or any(not isinstance(name, str) or len(name) > 100 for name in hidden):
        return JsonResponse({"error": "Некорректный список групп."}, status=400)
    available = {group["name"] for group in connection.interface_groups}
    if len(set(hidden)) != len(hidden) or not set(hidden).issubset(available):
        return JsonResponse({"error": "Список групп устарел. Обновите страницу."}, status=409)
    connection.hidden_interface_groups = hidden
    connection.save(update_fields=["hidden_interface_groups"])
    return JsonResponse({"saved": True})


def _firmware_redirect(request, pk):
    if request.POST.get("return_to") == "router":
        return redirect("router", pk=pk)
    return redirect("clients")


@must_rotate
@require_POST
def firmware_check(request, pk, connection_pk):
    connection = get_object_or_404(
        Connection.objects.select_related("router"),
        pk=connection_pk, router_id=pk, router__owner=request.user,
    )
    update = probe_firmware_update(connection)
    connection.firmware_update_at = timezone.now()
    if update is None:
        connection.firmware_update_available = None
        connection.firmware_update_version = ""
        connection.save(update_fields=["firmware_update_available", "firmware_update_version", "firmware_update_at"])
        messages.warning(request, f"Не удалось проверить обновления через подключение «{connection.name}».")
    else:
        connection.firmware_update_available = update["available"]
        connection.firmware_update_version = update["version"] if update["available"] else ""
        connection.save(update_fields=["firmware_update_available", "firmware_update_version", "firmware_update_at"])
        if update["available"]:
            messages.success(request, f"Доступна KeeneticOS {connection.firmware_update_version} для «{connection.name}».")
        else:
            messages.info(request, f"Для «{connection.name}» обновлений нет.")
    return _firmware_redirect(request, pk)


@must_rotate
@require_POST
def firmware_update(request, pk, connection_pk):
    connection = get_object_or_404(
        Connection.objects.select_related("router"),
        pk=connection_pk,
        router_id=pk,
        router__owner=request.user,
    )
    if connection.wg_peer_id and request.POST.get("confirm") != "update":
        messages.error(request, "Подтвердите установку обновления.")
        return _firmware_redirect(request, pk)
    if not connection.firmware_update_available:
        messages.error(request, "Обновление не подтверждено. Сначала проверьте подключение к роутеру.")
        return _firmware_redirect(request, pk)

    update = probe_firmware_update(connection)
    if update is None:
        messages.error(request, "Не удалось повторно проверить обновление. Попробуйте позже.")
        return _firmware_redirect(request, pk)
    if not update["available"]:
        connection.firmware_update_available = False
        connection.firmware_update_version = ""
        connection.firmware_update_at = timezone.now()
        connection.save(update_fields=[
            "firmware_update_available", "firmware_update_version", "firmware_update_at",
        ])
        messages.info(request, "Роутер сообщил, что обновление больше недоступно.")
        return _firmware_redirect(request, pk)

    if request_firmware_update(connection):
        connection.firmware_update_available = None
        connection.firmware_update_version = ""
        connection.firmware_update_at = None
        connection.save(update_fields=[
            "firmware_update_available", "firmware_update_version", "firmware_update_at",
        ])
        messages.success(request, "Команда обновления передана роутеру. Он загрузит прошивку и перезагрузится.")
    else:
        messages.error(request, "Роутер не подтвердил команду обновления. Проверьте подключение и повторите попытку.")
    return _firmware_redirect(request, pk)


@must_rotate
@require_POST
def router_reboot(request, pk, connection_pk):
    connection = get_object_or_404(
        Connection.objects.select_related("router"),
        pk=connection_pk,
        router_id=pk,
        router__owner=request.user,
    )
    if connection.wg_peer_id and request.POST.get("confirm") != "reboot":
        messages.error(request, "Подтвердите перезагрузку.")
        return redirect("router", pk=pk)
    if request_router_reboot(connection):
        messages.success(request, f"Команда перезагрузки передана через подключение «{connection.name}».")
    else:
        messages.error(request, f"Не удалось передать команду перезагрузки через подключение «{connection.name}».")
    return redirect("router", pk=pk)


@must_rotate
def panels_edit(request):
    current = {}
    for item in PanelLink.objects.filter(owner=request.user, router__isnull=True):
        current[item.kind] = item.domain
        current[f"{item.kind}_link"] = item.router_id
    form = PanelForm(request.POST or None, initial=current, user=request.user)
    # Standalone domain settings must never overwrite a client's named links.
    # Older callers may still submit explicit router_link and extra_link values.
    if not any(request.POST.get(key) for key in ("router_link", "extra_link")):
        for key in ("router_link", "extra_link"):
            form.fields[key].widget = forms.HiddenInput()
    if request.method == "POST" and form.is_valid():
        for kind in ("router", "extra"):
            domain = form.cleaned_data[kind]
            linked_router = form.cleaned_data[f"{kind}_link"]
            if domain:
                lookup = {"owner": request.user, "kind": kind, "router": linked_router}
                item = PanelLink.objects.filter(**lookup).first()
                if item:
                    item.domain = domain
                    item.save(update_fields=["domain"])
                else:
                    PanelLink.objects.create(**lookup, domain=domain, name=domain[:100])
            else:
                PanelLink.objects.filter(owner=request.user, kind=kind, router=linked_router).delete()
        return redirect("panels")
    return render(request, "panel/form.html", {"title": "Отдельные домены", "form": form})


@must_rotate
def panels(request):
    return render(request, "panel/panels.html", {
        "panels": PanelLink.objects.filter(owner=request.user).select_related("router", "owner"),
        "apps": LocalApp.objects.filter(peer__router__owner=request.user)
                .select_related("peer__router__wireguardlease").order_by("peer__router__name", "name", "port"),
    })


@must_rotate
def settings_view(request):
    context = {}
    if settings.WG_ENDPOINT:
        try:
            context["wg_capacity"] = wireguard.capacity()
        except wireguard.HubError as exc:
            context["wg_capacity_error"] = str(exc)
    return render(request, "panel/settings.html", context)


urlpatterns = [
    path("routers/<int:pk>/wg/access/", must_rotate(wg_views.access), name="wg_access"),
    path("routers/<int:pk>/wg/rci/", must_rotate(wg_views.rci), name="wg_rci"),
    path("routers/<int:pk>/wg/apps/status/", must_rotate(wg_views.app_statuses), name="wg_app_statuses"),
    path("panels/apps/status/", must_rotate(wg_views.app_statuses), name="all_app_statuses"),
    path("routers/<int:pk>/wg/apps/add/", must_rotate(wg_views.app_edit), name="wg_app_add"),
    path("routers/<int:pk>/wg/apps/<int:app_pk>/", must_rotate(wg_views.app_edit), name="wg_app_edit"),
    path("routers/<int:pk>/wg/apps/<int:app_pk>/<str:operation>/", must_rotate(wg_views.app_action), name="wg_app_action"),
    path("routers/<int:pk>/wg/<str:operation>/", must_rotate(wg_views.action), name="wg_action"),
    path("login/", login_view, name="login"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("password/", change_password, name="change_password"),
    path("", overview, name="overview"),
    path("routers/", router_list, name="routers"),
    path("routers/add/", router_add, name="router_add"),
    path("routers/<int:pk>/", router_detail, name="router"),
    path("routers/<int:pk>/delete/", router_delete, name="router_delete"),
    path("routers/<int:pk>/rename/", router_rename, name="router_rename"),
    path("routers/<int:pk>/domain/", router_domain, name="router_domain"),
    path("routers/<int:pk>/panels/add/", panel_access_add, name="panel_access_add"),
    path("routers/<int:pk>/panels/<int:panel_pk>/", panel_access_edit, name="panel_access_edit"),
    path("routers/<int:pk>/panels/<int:panel_pk>/delete/", panel_access_delete, name="panel_access_delete"),
    path("routers/<int:pk>/connections/add/", connection_add, name="connection_add"),
    path("routers/<int:pk>/connections/<int:connection_pk>/", connection_edit, name="connection_edit"),
    path("routers/<int:pk>/connections/<int:connection_pk>/delete/", connection_delete, name="connection_delete"),
    path("routers/<int:pk>/connections/<int:connection_pk>/check/", connection_check, name="connection_check"),
    path("routers/<int:pk>/connections/<int:connection_pk>/interfaces/traffic/",
         must_rotate(traffic.read), name="interface_traffic"),
    path("routers/<int:pk>/connections/<int:connection_pk>/interfaces/order/", interface_order, name="interface_order"),
    path("routers/<int:pk>/connections/<int:connection_pk>/interfaces/visibility/", interface_visibility, name="interface_visibility"),
    path("routers/<int:pk>/connections/<int:connection_pk>/firmware/check/", firmware_check, name="firmware_check"),
    path("routers/<int:pk>/connections/<int:connection_pk>/update/", firmware_update, name="firmware_update"),
    path("routers/<int:pk>/connections/<int:connection_pk>/reboot/", router_reboot, name="router_reboot"),
    path("clients/", clients, name="clients"),
    path("clients/notices/<int:notice_id>/dismiss/", dismiss_removal, name="dismiss_removal"),
    path("panels/", panels, name="panels"),
    path("panels/edit/", panels_edit, name="panels_edit"),
    path("settings/", settings_view, name="settings"),
]

