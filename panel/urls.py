from collections import Counter
import json
from urllib.parse import urlsplit

from django import forms
from django.conf import settings
from . import wg_views, wireguard

from django.contrib import messages
from django.contrib.auth import views as auth_views
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import path, reverse
from django.utils import timezone
from django.views.decorators.http import require_POST
from .forms import AccountPasswordForm, ClientCreateForm, ConnectionForm, PanelAccessForm, PanelForm, RouterDomainForm, RouterForm, RouterNameForm
from .management.commands.check_status import (
    probe_firmware_update,
    refresh_connection,
    request_firmware_update,
    request_router_reboot,
)
from .models import Connection, LocalApp, PanelLink, ROUTER_DOMAIN_RE, Router


def must_rotate(view):
    @login_required
    def wrapped(request, *args, **kwargs):
        if request.user.must_change_password and request.resolver_match.url_name != "change_password":
            return redirect("change_password")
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


@must_rotate
def overview(request):
    routers = list(
        Router.objects.filter(owner=request.user)
        .prefetch_related("connections")
        .order_by("name")
    )
    status_counts = Counter()
    firmware_counts = Counter()
    uptime_counts = Counter()
    model_counts = Counter()
    router_states = {}
    colors = ["#78ba3c", "#e45c65", "#a4adbb", "#4bbfae", "#55a2d8", "#ffb92e", "#f18a43", "#8a72d6"]

    for router in routers:
        connections = list(router.connections.all())
        statuses = [connection.status for connection in connections]
        if Connection.Status.ONLINE in statuses:
            state = "Онлайн"
        elif statuses and all(status == Connection.Status.OFFLINE for status in statuses):
            state = "Офлайн"
        else:
            state = "Неизвестно"
        router_states[router.pk] = state
        status_counts[state] += 1

        firmware_connections = [connection for connection in connections if connection.firmware]
        latest_firmware = max(
            firmware_connections,
            key=lambda connection: (connection.firmware_at is not None, connection.firmware_at.timestamp() if connection.firmware_at else 0),
            default=None,
        )
        firmware_counts[latest_firmware.firmware if latest_firmware else "Неизвестно"] += 1

        diagnostic_connections = [connection for connection in connections if connection.diagnostics_at]
        latest_diagnostic = max(
            diagnostic_connections,
            key=lambda connection: connection.diagnostics_at.timestamp(),
            default=None,
        )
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

        model_connections = [connection for connection in connections if connection.device_model]
        latest_model_connection = max(
            model_connections,
            key=lambda connection: (
                connection.checked_at is not None,
                connection.checked_at.timestamp() if connection.checked_at else 0,
            ),
            default=None,
        )
        model = latest_model_connection.device_model if latest_model_connection else ""
        model_counts[model or "Неизвестно"] += 1

    def chart(title, counts, order=None):
        entries = []
        for label, count in (order if order is not None else sorted(counts.items(), key=lambda item: (-item[1], item[0]))):
            entries.append({"label": label, "count": count, "color": colors[len(entries) % len(colors)]})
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
        "router_count": len(routers),
        "active_count": status_counts["Онлайн"],
        "status_chart": status_chart,
        "firmware_chart": firmware_chart,
        "uptime_chart": uptime_chart,
        "model_chart": model_chart,
    })


@must_rotate
def router_list(request):
    return render(request, "panel/routers.html", {"client_create_auto_open": True})


@must_rotate
def clients(request):
    routers = Router.objects.filter(owner=request.user).select_related("wg", "wireguardlease").prefetch_related(
        "connections", "wg__apps")
    client_panels = {}
    for panel in PanelLink.objects.filter(owner=request.user, router__in=routers).select_related("router"):
        client_panels.setdefault(panel.router_id, []).append(panel)

    clients = []
    firmware_updates = []
    status_labels = {
        Connection.Status.ONLINE: "Онлайн",
        Connection.Status.OFFLINE: "Офлайн",
        Connection.Status.UNKNOWN: "Неизвестно",
    }
    for router in routers:
        connections = list(router.connections.all())
        model_connections = [connection for connection in connections if connection.device_model]
        latest_model_connection = max(
            model_connections,
            key=lambda connection: (
                connection.checked_at is not None,
                connection.checked_at.timestamp() if connection.checked_at else 0,
            ),
            default=None,
        )
        firmware_updates.extend(
            {"router": router, "connection": connection}
            for connection in connections
            if connection.firmware_update_available
        )
        statuses = {connection.status for connection in connections}
        if Connection.Status.ONLINE in statuses:
            status = Connection.Status.ONLINE
        elif statuses and statuses == {Connection.Status.OFFLINE}:
            status = Connection.Status.OFFLINE
        else:
            status = Connection.Status.UNKNOWN
        clients.append({
            "router": router,
            "device_model": latest_model_connection.device_model if latest_model_connection else "",
            "connections": connections,
            "panels": client_panels.get(router.pk, []),
            "status": status,
            "status_label": status_labels[status],
        })
    return render(request, "panel/clients.html", {
        "clients": clients,
        "firmware_updates": firmware_updates,
    })


@must_rotate
def router_detail(request, pk):
    router = get_object_or_404(Router.objects.prefetch_related("connections"), owner=request.user, pk=pk)
    panels = PanelLink.objects.filter(owner=request.user, router=router).order_by("kind", "domain")
    primary_connection = router.connections.order_by("pk").first()
    model_connections = [connection for connection in router.connections.all() if connection.device_model]
    latest_model_connection = max(
        model_connections,
        key=lambda connection: (
            connection.checked_at is not None,
            connection.checked_at.timestamp() if connection.checked_at else 0,
        ),
        default=None,
    )
    try:
        wg_network = wireguard.network() if settings.WG_ENDPOINT else None
    except wireguard.HubError:
        wg_network = None
    return render(request, "panel/router.html", {
        "wg_network": wg_network,
        "router": router,
        "panels": panels,
        "wg_available": bool(settings.WG_ENDPOINT),
        "client_title": primary_connection.name if primary_connection else router.name,
        "device_model": latest_model_connection.device_model if latest_model_connection else "",
    })


@must_rotate
@require_POST
def router_delete(request, pk):
    router = get_object_or_404(Router, owner=request.user, pk=pk)
    if hasattr(router, "wg"):
        messages.error(request, "Сначала удалите WireGuard, чтобы отозвать ключ на сервере.")
        return redirect("router", pk=pk)
    router_name = router.name
    # PanelLink uses SET_NULL for router references; remove the client's links
    # explicitly so deletion does not leave orphaned panels behind.
    PanelLink.objects.filter(owner=request.user, router=router).delete()
    router.delete()
    messages.success(request, f"Клиент «{router_name}» и его данные удалены.")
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
    form = PanelAccessForm(request.POST or None)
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
def router_add(request):
    if request.method == "GET":
        return redirect(f"{reverse('routers')}?open=1")

    # The object-creation dialog creates a client router and its first RCI
    # connection together. The legacy RouterForm path remains available for
    # existing integrations that only submit a router name/domain.
    if "endpoint" in request.POST:
        data = request.POST.copy()
        data["method"] = Connection.Method.DIRECT
        form = ClientCreateForm(data)
        if form.is_valid():
            with transaction.atomic():
                connection = form.save(commit=False)
                router = Router.objects.create(owner=request.user, name=connection.name)
                connection.router = router
                connection.save()
                host = (urlsplit(connection.endpoint).hostname or "").encode("idna").decode("ascii").lower()
                if ROUTER_DOMAIN_RE.fullmatch(host):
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
    form = ConnectionForm(request.POST or None)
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
    return render(request, "panel/form.html", {"title": f"Подключение · {connection.name}", "form": form})


@must_rotate
@require_POST
def connection_check(request, pk, connection_pk):
    connection = get_object_or_404(
        Connection, router__owner=request.user, router_id=pk, pk=connection_pk,
    )
    if connection.wg_peer_id and connection.wg_peer.router_id == pk:
        wg_views.enqueue_checks(connection.wg_peer_id)
    try:
        # Manual check bypasses the scheduled interval and refreshes the current
        # version, model, uptime, system data and network interfaces from RCI.
        connection = refresh_connection(connection) or connection
        connection.refresh_from_db()
    except Exception:
        connection.checked_at = timezone.now()
        connection.diagnostic_message = "Проверка не завершена. Повторите попытку и проверьте доступ к веб-интерфейсу."
        connection.save(update_fields=["checked_at", "diagnostic_message"])
        messages.error(request, f"Не удалось обновить данные подключения «{connection.name}». Проверьте адрес и авторизацию.")
        if request.POST.get("return_to") == "clients":
            return redirect("clients")
        return redirect("router", pk=pk)
    if connection.status == Connection.Status.ONLINE:
        messages.success(request, f"Данные роутера «{connection.name}» и время работы обновлены.")
    else:
        detail = connection.diagnostic_message or "Роутер не ответил на проверку."
        messages.warning(request, f"Не удалось получить свежие данные от «{connection.name}»: {detail}")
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
    for item in PanelLink.objects.filter(owner=request.user):
        current[item.kind] = item.domain
        current[f"{item.kind}_link"] = item.router_id
    form = PanelForm(request.POST or None, initial=current, user=request.user)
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
    return render(request, "panel/form.html", {"title": "Адреса панелей", "form": form})


@must_rotate
def panels(request):
    return render(request, "panel/panels.html", {
        "panels": PanelLink.objects.filter(owner=request.user).select_related("router", "owner"),
        "apps": LocalApp.objects.filter(peer__router__owner=request.user)
                .select_related("peer__router__wireguardlease").order_by("peer__router__name", "name", "port"),
    })


@must_rotate
def settings_view(request):
    return render(request, "panel/settings.html")


urlpatterns = [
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
    path("routers/<int:pk>/connections/<int:connection_pk>/check/", connection_check, name="connection_check"),
    path("routers/<int:pk>/connections/<int:connection_pk>/interfaces/order/", interface_order, name="interface_order"),
    path("routers/<int:pk>/connections/<int:connection_pk>/interfaces/visibility/", interface_visibility, name="interface_visibility"),
    path("routers/<int:pk>/connections/<int:connection_pk>/firmware/check/", firmware_check, name="firmware_check"),
    path("routers/<int:pk>/connections/<int:connection_pk>/update/", firmware_update, name="firmware_update"),
    path("routers/<int:pk>/connections/<int:connection_pk>/reboot/", router_reboot, name="router_reboot"),
    path("clients/", clients, name="clients"),
    path("panels/", panels, name="panels"),
    path("panels/edit/", panels_edit, name="panels_edit"),
    path("settings/", settings_view, name="settings"),
]

