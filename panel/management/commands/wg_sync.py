from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from panel.models import ProxyGrant
from panel.wireguard import HubError, synchronize


class Command(BaseCommand):
    help = "Restore active peers and update handshake/traffic counters."

    def handle(self, *args, **options):
        ProxyGrant.objects.filter(expires__lte=timezone.now()).delete()
        try:
            synchronize()
        except HubError as exc:
            raise CommandError(str(exc)) from None
