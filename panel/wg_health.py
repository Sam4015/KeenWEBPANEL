"""One availability check for scheduled runs, saved apps and manual WireGuard checks."""
import asyncio
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import BoundedSemaphore

from django.db import connections
from django.utils import timezone

from .models import LocalApp

log = logging.getLogger(__name__)
# Bound the work admitted by each Gunicorn worker. The timer also checks
# every saved application, including jobs interrupted by a process restart.
_workers = ThreadPoolExecutor(max_workers=2, thread_name_prefix="app-health")
_capacity = BoundedSemaphore(12)


async def check_apps(apps):
    from .wg_proxy import ProbeResult, probe

    limit = asyncio.Semaphore(12)

    async def check(app):
        async with limit:
            try:
                result = await probe(app)
            except Exception:
                # A malformed response from one service must not stall other checks.
                log.warning("Application probe failed for id=%s", app.pk)
                result = ProbeResult(False, "Проверка не завершена. Повторите попытку.")
            return result, timezone.now()

    return await asyncio.gather(*(check(app) for app in apps))


def refresh_apps(peer_id=None, app_id=None):
    query = LocalApp.objects.all()
    if peer_id is not None:
        query = query.filter(peer_id=peer_id)
    if app_id is not None:
        query = query.filter(pk=app_id)
    # Saving, disabling or starting a new check invalidates older in-flight results.
    stamp = timezone.now()
    if not query.update(check_started_at=stamp):
        return
    apps = list(query.filter(check_started_at=stamp).select_related(
        "peer__router__wireguardlease", "peer__rci").defer("encrypted_credentials", "peer__encrypted_key"))
    for app, (result, checked) in zip(apps, asyncio.run(check_apps(apps))):
        LocalApp.objects.filter(pk=app.pk, check_started_at=stamp).update(
            status="online" if result.online else "offline", check_message=result.message,
            checked_at=checked, check_started_at=None)


def _background(task, *args):
    try:
        task(*args)
    except Exception:
        log.error("Background task failed for peer id=%s", args[0])
    finally:
        _capacity.release()
        connections.close_all()


def enqueue(task, *args):
    if not _capacity.acquire(blocking=False):
        log.warning("Application probe queue full, deferring to timer")
        return
    try:
        _workers.submit(_background, task, *args)
    except RuntimeError:
        _capacity.release()
        log.warning("Worker shutting down, deferring application checks to timer")


def enqueue_checks(peer_id, app_id=None):
    return enqueue(refresh_apps, peer_id, app_id)


def status_data(app):
    running = bool(app.check_started_at and app.check_started_at > timezone.now() - timedelta(seconds=90))
    label = {"online": "Доступно", "offline": "Недоступно"}.get(app.status, "Ожидает проверки")
    return {
        "id": app.pk, "status": "unknown" if running else app.status,
        "label": "Проверяем…" if running else label,
        "checked": timezone.localtime(app.checked_at).strftime("%d.%m.%Y %H:%M:%S") if app.checked_at else "",
        "message": "" if running else app.check_message,
    }
