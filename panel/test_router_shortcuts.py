import re
import ssl
from unittest.mock import patch

from aiohttp import ClientSession, TCPConnector
from aiohttp.test_utils import TestServer
from asgiref.sync import async_to_sync
from django.test import TransactionTestCase, override_settings
from django.utils import timezone

from . import wg_proxy, wg_transport
from .models import Connection, ProxyGrant, Router, User, WireGuardLease, WireGuardPeer
from .secrets import encrypt_secret
from .test_wg_https import HOST, tls_router
from .test_wireguard import CONFIG, KEY
from .wg_transport import app_target


@override_settings(**CONFIG)
class ShortcutTests(TransactionTestCase):
    def setUp(self):
        self.enterContext(patch('panel.wg_views.enqueue_checks'))
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.router = Router.objects.create(owner=self.owner, name="Lab")
        WireGuardLease.objects.create(router=self.router, ip="10.77.0.2")
        self.peer = WireGuardPeer.objects.create(router=self.router, public=KEY, registered=True)
        self.rci = Connection.objects.create(router=self.router, wg_peer=self.peer, method="vpn",
            endpoint=f"https://{HOST}:443", username="admin", password="fernet$" + encrypt_secret("private-password"))
        self.base = f"/routers/{self.router.pk}/wg/"
        self.add = self.base + "apps/add/?preset=keenetic"

    def add_shortcut(self, **params):
        response = self.client.post(self.add, {"name": "Keenetic", **params}, secure=True)
        self.assertEqual(response.status_code, 302)
        return self.peer.apps.get()

    def open(self, app):
        return self.client.post(self.base + f"apps/{app.pk}/open/", secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])

    def test_open_after_login_creates_one_shortcut_without_browser_credentials(self):
        card = f"/routers/{self.router.pk}/"
        url = self.base + "open-router/"
        opts = dict(secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
        self.assertNotContains(self.client.get(card, **opts), url)
        self.rci.status = "online"
        self.rci.save()
        page = self.client.get(card, **opts)
        self.assertContains(page, url, count=1)
        self.assertContains(page, "Открыть Keenetic")
        self.assertContains(page, "каждые 180 минут")
        self.assertEqual(self.client.get(url, **opts).status_code, 405)
        self.assertEqual(self.client.post(url, secure=True).status_code, 400)
        self.assertFalse(self.peer.apps.exists())
        for _ in range(2):
            response = self.client.post(url, {"auto": "on", "port": "9000"}, **opts)
            self.assertContains(response, 'name="ticket"')
            self.assertNotContains(response, "private-password")
        app = self.peer.apps.get()
        self.assertEqual((app.login_mode, app.port, app.encrypted_credentials), ("router", 443, ""))
        self.assertEqual(ProxyGrant.objects.filter(app=app).count(), 2)
        self.assertNotContains(self.client.get(card, **opts), url)
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.post(url, **opts).status_code, 404)

    def test_no_quick_open_for_existing_unrelated_app_on_the_same_port(self):
        self.rci.status = "online"
        self.rci.save()
        app = self.peer.apps.create(name="Custom", scheme="https", port=443)
        request = self.client.post(self.base + "open-router/", secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
        self.assertEqual(request.status_code, 400)
        self.assertEqual(self.peer.apps.get().pk, app.pk)
        self.assertFalse(ProxyGrant.objects.exists())

    @override_settings(WG_LAN_SLOTS=2)
    def test_preset_choices(self):
        url = self.base + "apps/add/"
        response = self.client.get(url, secure=True)
        self.assertContains(response, "Веб-интерфейс роутера")
        self.assertNotContains(response, 'name="login_mode"')
        for preset, port in [("awg", 2222), ("hydra", 2000)]:
            form = self.client.get(url + "?preset=" + preset, secure=True).context["form"]
            self.assertEqual((form["port"].value(), form["scheme"].value(), form["lan_ip"].value()),
                             (port, "http", "192.168.1.1"))
            self.assertEqual(form["login_mode"].value(), "manual")
        response = self.client.post(url+"?preset=custom", dict(name="Forgery", scheme="http", port=8080,
            login_mode="router_auto", login="admin", password="fake"), secure=True)
        self.assertIn("login_mode", response.context["form"].errors)
        self.assertFalse(self.peer.apps.exists())

    def test_rci_required_and_owner_only(self):
        self.rci.delete()
        self.assertContains(self.client.get(self.add, secure=True), f'href="{self.base}access/">Подключить управление')
        self.assertEqual(self.client.post(self.add, {"name": "K"}, secure=True).status_code, 200)
        self.assertFalse(self.peer.apps.exists())
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.post(self.add, {"name": "K"}, secure=True).status_code, 404)

    def test_only_password_over_https_allows_opt_in(self):
        for endpoint, method in [(f"https://{HOST}:443", "token"), ("http://10.77.0.2:80", "digest")]:
            self.rci.endpoint, self.rci.auth_method = endpoint, method
            self.rci.save()
            self.assertNotContains(self.client.get(self.add, secure=True), 'name="auto"')
            self.assertEqual(self.client.post(self.add, dict(name="K", auto="on"), secure=True).status_code, 200)
            app = self.add_shortcut()
            self.assertEqual(app.login_mode, "router")
            self.assertEqual(app_target(app), endpoint)
            self.assertEqual(self.open(app).status_code, 200)
            app.delete()

    def test_reconfigure_revokes_sessions_and_auto_login(self):
        app = self.add_shortcut(auto="on", scheme="http", port=6666, lan_ip="127.0.0.1")
        self.assertEqual((app.port, app.lan_ip, app.scheme, app.login_mode, app.encrypted_credentials),
                         (443, "", "https", "router_auto", ""))
        self.assertNotContains(self.open(app), "private-password")
        self.assertTrue(ProxyGrant.objects.exists())
        self.client.post(self.base+"rci/", dict(scheme="https", port=8443, hostname=HOST, auth_method="digest",
            username="admin", password="new password"), secure=True)
        self.assertFalse(ProxyGrant.objects.exists())
        app.refresh_from_db()
        self.assertEqual(app.login_mode, "router")
        self.assertEqual(self.open(app).status_code, 400)
        self.client.post(self.base+f"apps/{app.pk}/", dict(name="Router"), secure=True)
        app.refresh_from_db()
        self.assertEqual(app.port, 8443)

    @override_settings(WG_LAN_SLOTS=2)
    def test_local_web_login_and_probe_only_via_selected_tunnel(self):
        self.peer.firewall_http = True
        self.peer.save()
        self.rci.endpoint, self.rci.status = "http://192.168.1.1:80", "online"
        self.rci.save()
        app = self.add_shortcut(auto="on")
        self.assertEqual(app.lan_ip, "192.168.1.1")
        self.assertEqual(app_target(app), self.rci.endpoint)
        html = self.open(app).content.decode()
        host = re.search('action="https://([^/]+)', html)[1]
        ticket = re.search('name="ticket" value="([^"]+)"', html)[1]
        self.assertTrue(host.endswith("." + CONFIG["WG_PROXY_DOMAIN"]))
        with tls_router(plain=True) as router:
            async_to_sync(self.browser)(app, host, ticket)
            self.assertEqual(set(router.destinations), {("192.168.1.1", 80)})
            self.assertEqual(set(router.slots), {self.peer.ip})
        with override_settings(WG_LAN_IP="192.168.2.1"):
            self.assertEqual(self.open(app).status_code, 400)

    @override_settings(WG_LAN_SLOTS=2)
    def test_existing_named_profile_to_lan_after_confirmed_tls_only(self):
        self.peer.handshake = self.peer.checked_at = timezone.now()
        self.peer.save()
        app = self.add_shortcut(auto="on")
        self.open(app)
        page = self.client.get(self.base + "access/", secure=True)
        self.assertContains(page, 'href="?edit=address"')
        page = self.client.get(self.base + "access/?edit=address", secure=True)
        self.assertContains(page, 'name="binding"')
        data = {"binding": page.context["local_binding"], "access": "local", "wg_address": "tls-192.168.1.1"}
        self.assertTrue(data["binding"])
        with tls_router(require_sni=True) as server:
            self.client.post(self.base + "access/", data, secure=True)
            self.assertEqual(server.destinations, [("192.168.1.1", 443)])
            self.assertFalse(server.requests)
            self.rci.refresh_from_db()
            self.assertEqual(self.rci.endpoint, f"https://{HOST}:443")
            self.assertTrue(ProxyGrant.objects.exists())
        with tls_router() as server:
            with patch("panel.wg_views.enqueue"):
                response = self.client.post(self.base + "access/", data, secure=True)
            self.assertEqual(response.status_code, 302)
            self.assertFalse(ProxyGrant.objects.exists())
            app.refresh_from_db()
            self.assertEqual(app.login_mode, "router")
            self.assertEqual(app_target(app), "https://192.168.1.1:443")
            self.assertEqual(set(server.slots), {self.peer.ip})
            self.assertEqual(set(server.destinations), {("192.168.1.1", 443)})
            self.assertEqual(set(server.names), {None})
            self.client.post(self.base + f"apps/{app.pk}/", dict(name="K", auto="on"), secure=True)
            app.refresh_from_db()
            app_target(app)
            html = self.open(app).content.decode()
            host = re.search('action="https://([^/]+)', html)[1]
            ticket = re.search('name="ticket" value="([^"]+)"', html)[1]
            async_to_sync(self.browser)(app, host, ticket)
            self.assertEqual(set(server.destinations), {("192.168.1.1", 443)})
            self.assertEqual(set(server.slots), {self.peer.ip})

    def test_https_login_and_probe_without_dns(self):
        app = self.add_shortcut(auto="on")
        html = self.open(app).content.decode()
        host = re.search('action="https://([^/]+)', html)[1]
        ticket = re.search('name="ticket" value="([^"]+)"', html)[1]
        # Cache the related records needed by the async health checker.
        app_target(app)
        with tls_router() as router:
            async_to_sync(self.browser)(app, host, ticket)
            self.assertEqual(set(router.destinations), {("10.77.0.2", 443)})
            self.assertEqual(set(router.names), {HOST})
            self.assertEqual([path for path, _ in router.requests], ["/", "/auth", "/auth", "/rci/show/version", "/"])
        self.assertNotIn("sid", ProxyGrant.objects.get().encrypted_session)
        self.assertTrue(ProxyGrant.objects.get().encrypted_session)

    def test_pinned_router_health_login_and_session_reject_changed_certificate(self):
        self.peer.handshake = self.peer.checked_at = timezone.now()
        self.peer.save()
        with tls_router() as server:
            self.rci.endpoint = wg_transport.auto_endpoint(self.peer)
            self.rci.wg_tls_pin = wg_transport.read_peer_pin(self.peer)
            self.rci.save()
            app = self.add_shortcut(auto="on")
            html = self.open(app).content.decode()
            host = re.search('action="https://([^/]+)', html)[1]
            ticket = re.search('name="ticket" value="([^"]+)"', html)[1]
            app_target(app)
            async_to_sync(self.browser)(app, host, ticket)
            self.assertEqual(set(server.destinations), {("10.77.0.2", 443)})
            self.assertEqual(set(server.names), {None})
        with tls_router() as changed, patch.object(wg_proxy, "device_socket", wg_transport.device_socket):
            self.assertFalse(async_to_sync(wg_proxy.probe)(app))
            self.assertEqual(changed.requests, [])

    async def browser(self, app, host, ticket):
        ctx = ssl.create_default_context()
        def connector(**kwargs):
            kwargs.setdefault("ssl", ctx)
            return TCPConnector(**kwargs)
        async with TestServer(wg_proxy.application(), host="127.0.0.1") as gateway, ClientSession() as browser:
            with patch.object(wg_proxy, "TCPConnector", connector), patch.object(
                    wg_proxy, "device_socket", wg_transport.device_socket):
                self.assertTrue(await wg_proxy.probe(app))
                headers = {"Host": host, "X-Forwarded-Proto": "https"}
                async with browser.post(gateway.make_url(wg_proxy.ENTRY), data={"ticket": ticket},
                        headers={**headers, "Origin": "https://" + CONFIG["WG_PANEL_HOST"]}) as response:
                    self.assertEqual(response.status, 200)
                    self.assertEqual(list(response.cookies), [wg_proxy.AUTH])
                    token = response.cookies[wg_proxy.AUTH].value
                async with browser.get(gateway.make_url("/"), headers=headers, cookies={wg_proxy.AUTH: token}) as response:
                    self.assertEqual(response.status, 200)
                    self.assertIn("5.1.9", await response.text())
                    self.assertFalse(response.cookies)

    def test_invalid_certificate_name_never_downgrades(self):
        self.rci.endpoint = "https://other.example.test:443"
        self.rci.save()
        app = self.add_shortcut()
        app_target(app)
        with tls_router() as server, patch.object(wg_proxy, "device_socket", wg_transport.device_socket):
            ctx = ssl.create_default_context()
            with patch.object(wg_proxy, "TCPConnector", side_effect=lambda **kw: TCPConnector(ssl=ctx, **kw)):
                self.assertFalse(async_to_sync(wg_proxy.probe)(app))
            self.assertEqual(server.requests, [])
            self.assertEqual(server.names, ["other.example.test"])
