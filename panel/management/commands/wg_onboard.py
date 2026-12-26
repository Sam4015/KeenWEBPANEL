"""Short-lived fast polling for newly issued profiles, shared across browser tabs."""
import logging
from datetime import timedelta
from time import sleep

from django.core.management.base import BaseCommand
from django.db.models import Q
from django.utils import timezone

from panel.models import Connection
from panel.wg_firewall import sync_firewalls
from panel.wireguard import HubError, synchronize
from .check_status import refresh_connection

logger = logging.getLogger(__name__)


def tick():
    now = timezone.now()
    profiles = Connection.objects.filter(
        wg_setup_started__isnull=False, wg_peer__enabled=True, wg_peer__registered=True,
        wg_peer__deleting=False,
    ).filter(Q(checked_at__isnull=True) | Q(wg_retry_at__lte=now))
    # One shared hub snapshot while importing. Older imports use the ordinary
    # 45-second snapshot but still trigger a check as soon as it arrives.
    if profiles.filter(wg_peer__handshake__isnull=True, wg_setup_started__gt=now-timedelta(minutes=5),
                       wg_peer__checked_at__lte=now-timedelta(seconds=9)).exists():
        synchronize()
    for c in profiles.filter(wg_peer__handshake__isnull=False).select_related(
            "wg_peer__router__wireguardlease").order_by("wg_setup_started"):
        if c.wg_peer.tunnel[0] != "online":
            continue
        try:
            refresh_connection(c)
            if c.status == "online" and c.wg_peer.firewall_enabled:
                sync_firewalls(c.wg_peer_id, due_before=now)
        except Exception as error:
            logger.warning("Initial check %s failed (%s)", c.pk, type(error).__name__)
            # Do not keep attempting a login every three seconds after an
            # unexpected exception, or overwrite a concurrent manual change.
            Connection.objects.filter(
                pk=c.pk, wg_setup_started=c.wg_setup_started, wg_setup_started__isnull=False,
                wg_peer__public=c.wg_peer.public, wg_peer__deleting=False,
                checked_at=c.checked_at, password=c.password, endpoint=c.endpoint,
            ).update(status="offline", diagnostic_message="Не удалось завершить проверку. Повторите вручную.",
                     checked_at=timezone.now(), wg_setup_started=None, wg_retry_at=None, wg_retries=0)


class Command(BaseCommand):
    help = "Check newly joined WireGuard clients even when the card is closed."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")

    def handle(self, *args, **options):
        while True:
            try:
                tick()
            except HubError:
                if options["once"]:
                    raise
                logger.warning("WireGuard hub temporarily unavailable")
                sleep(10)
            if options["once"]:
                return
            sleep(3)
