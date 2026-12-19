from django.core.management.base import BaseCommand

from panel.models import Connection
from panel.wg_firewall import sync_firewalls
from panel.wg_health import refresh_apps
from .check_status import refresh_connection


class Command(BaseCommand):
    help = "Probe local services and RCI separately from peer handshakes."

    def handle(self, *args, **options):
        # Do not delay pending revocations behind ordinary router diagnostics.
        profiles = Connection.objects.filter(wg_peer__enabled=True, wg_peer__deleting=False).select_related(
            "wg_peer__router__wireguardlease")
        pending = list(profiles.filter(wg_tls_pin="pending"))
        try:
            for connection in pending:
                refresh_connection(connection)
        finally:
            sync_firewalls()
            refresh_apps()
        for connection in profiles.exclude(pk__in=[c.pk for c in pending]):
            refresh_connection(connection)
