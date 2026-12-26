from datetime import timedelta

from django.core.management.base import BaseCommand
from django.db.models import Q
from django.utils import timezone

from panel.models import Connection
from panel.wg_firewall import sync_firewalls
from panel.wg_health import refresh_apps
from .check_status import refresh_connection


class Command(BaseCommand):
    help = "Probe local services and RCI separately from peer handshakes."

    def handle(self, *args, **options):
        # Do not delay pending revocations behind ordinary router diagnostics.
        # The timer also handles apps and revocations. Its two-minute tick
        # must not cause another login on an already checked router.
        cutoff = timezone.now() - timedelta(minutes=180)
        profiles = Connection.objects.filter(
            Q(checked_at__isnull=True) | Q(checked_at__lte=cutoff) | Q(wg_retry_at__lte=timezone.now()),
            wg_peer__enabled=True, wg_peer__deleting=False, wg_peer__registered=True,
            wg_peer__handshake__isnull=False,
        ).select_related("wg_peer__router__wireguardlease")
        initial = profiles.filter(Q(wg_tls_pin="pending") | Q(checked_at__isnull=True))
        try:
            for connection in initial:
                if connection.wg_tls_pin != "pending" or connection.wg_peer.tunnel[0] == "online":
                    refresh_connection(connection)
        finally:
            sync_firewalls(due_before=cutoff)
            refresh_apps()
        for connection in profiles.exclude(wg_tls_pin="pending").filter(checked_at__isnull=False):
            refresh_connection(connection)
