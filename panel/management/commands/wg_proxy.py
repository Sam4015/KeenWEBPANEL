from aiohttp import web
from django.core.management.base import BaseCommand, CommandError

from panel.wg_proxy import application, proxy_enabled


class Command(BaseCommand):
    help = "Run the authenticated application gateway behind Nginx."

    def handle(self, *args, **options):
        if not proxy_enabled():
            raise CommandError("Check WG_PANEL_HOST and WG_PROXY_DOMAIN")
        web.run_app(application(), host="127.0.0.1", port=9187, access_log=None, print=None)
