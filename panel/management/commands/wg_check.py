import asyncio

from django.core.management.base import BaseCommand
from django.utils import timezone

from panel.models import Connection, LocalApp
from panel.wg_proxy import probe
from panel.wg_firewall import sync_firewalls
from .check_status import refresh_connection


async def check_apps(apps):
    limit = asyncio.Semaphore(12)

    async def check(app):
        async with limit:
            return await probe(app)

    return await asyncio.gather(*(check(app) for app in apps))


class Command(BaseCommand):
    help = "Probe local services and RCI separately from peer handshakes."

    def handle(self, *args, **options):
        sync_firewalls()
        apps = list(LocalApp.objects.select_related("peer__router__wireguardlease"))
        for app, online in zip(apps, asyncio.run(check_apps(apps))):
            LocalApp.objects.filter(pk=app.pk, port=app.port, scheme=app.scheme, lan_ip=app.lan_ip).update(
                status="online" if online else "offline", checked_at=timezone.now())
        for connection in Connection.objects.filter(wg_peer__enabled=True).select_related(
                "wg_peer__router__wireguardlease"):
            refresh_connection(connection)
