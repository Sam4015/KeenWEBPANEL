from django.core.management.base import BaseCommand
from django.utils import timezone

from panel.management.commands.check_status import probe_panel
from panel.models import PanelLink


class Command(BaseCommand):
    help = "Check HTTPS availability of router and additional web panels."

    def handle(self, *args, **options):
        for panel in PanelLink.objects.iterator():
            panel.status = PanelLink.Status.ONLINE if probe_panel(panel) else PanelLink.Status.OFFLINE
            panel.checked_at = timezone.now()
            panel.save(update_fields=["status", "checked_at"])
