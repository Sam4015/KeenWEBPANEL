from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils import timezone

from .client_summary import https_origin
from .models import Connection, PanelLink, Router, User, WireGuardLease, WireGuardPeer
from .test_wireguard import CONFIG, KEY
from .wireguard import HubError


@override_settings(**CONFIG)
class ClientInterfaceTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)

    def provision(self, router, operation):
        self.assertEqual(operation, "create")
        WireGuardLease.objects.create(router=router, ip="10.77.0.2")
        return WireGuardPeer.objects.create(router=router, public=KEY, registered=True)

    def test_delete_uses_one_confirmation_for_all_clients(self):
        router = Router.objects.create(owner=self.owner, name="Lab")
        peer = self.provision(router, "create")
        url = f"/routers/{router.pk}/"
        for enabled in (False, True):
            peer.firewall_enabled = enabled
            peer.save()
            page = self.client.get(url, secure=True)
            self.assertContains(page, 'data-modal="client-delete"')
            self.assertContains(page, f'action="{url}delete/"', count=1)
            self.assertContains(page, 'name="confirm" value="delete-client"')
            self.assertContains(page, "Подтвердить удаление")
            self.assertNotContains(page, "Сначала удалите")
            self.assertEqual(self.client.post(url + "delete/", secure=True).status_code, 400)
            self.assertTrue(WireGuardPeer.objects.filter(pk=peer.pk, deleting=False).exists())
        self.client.force_login(User.objects.create_user(username="foreign"))
        response = self.client.post(url + "delete/", {"confirm": "delete-client"}, secure=True)
        self.assertEqual(response.status_code, 404)
        self.assertTrue(WireGuardPeer.objects.filter(pk=peer.pk, deleting=False).exists())

    def test_wireguard_setup_does_not_save_unrelated_https_fields(self):
        with patch("panel.urls.wireguard.synchronize", side_effect=self.provision):
            result = self.client.post("/routers/add/", {
                "via": "wg", "name": "Дача", "endpoint": "https://unused.example.org",
                "password": "do-not-save",
            }, secure=True)
        router = self.owner.routers.get()
        self.assertRedirects(result, f"/routers/{router.pk}/?setup=wg", fetch_redirect_response=False)
        self.assertFalse(router.connections.exists())
        self.assertFalse(PanelLink.objects.exists())
        page = self.client.get(result.url, secure=True)
        self.assertContains(page, "Скачать WireGuard-конфиг", count=1)
        self.assertContains(page, "Проверить сейчас", count=1)
        self.assertNotContains(page, "do-not-save")
        with patch("panel.wg_views.synchronize"), patch("panel.wg_views.enqueue_checks") as enqueue:
            self.client.post(f"/routers/{router.pk}/wg/refresh/", secure=True)
            enqueue.assert_called_once_with(router.wg.pk)

    @override_settings(WG_ENDPOINT="")
    def test_no_hub_offers_https_only(self):
        page = self.client.get("/clients/", secure=True)
        self.assertNotContains(page, 'name="via" value="wg"')
        self.assertContains(page, 'name="via" value="https" checked')
        self.client.post("/routers/add/", {"via": "wg", "name": "Дача"}, secure=True)
        self.assertFalse(Router.objects.exists())

    def test_hub_failure_can_be_retried_on_same_client(self):
        with patch("panel.urls.wireguard.synchronize", side_effect=HubError("Сбой хаба")):
            page = self.client.post("/routers/add/", {"via": "wg", "name": "Дом"}, secure=True, follow=True)
        self.assertContains(page, "Сбой хаба")
        self.assertContains(page, "Создать WireGuard повторно")
        self.assertEqual(self.owner.routers.get().name, "Дом")

    @patch("panel.urls.refresh_connection", return_value=None)
    def test_token_setup_validation_and_manual_route(self, refresh):
        payload = dict(via="https", name="Офис", endpoint="https://office.example.com:8443",
                       username="unused", auth_method="token")
        page = self.client.post("/routers/add/", payload, secure=True)
        self.assertContains(page, "Введите токен доступа")
        self.assertContains(page, "data-retry")
        refresh.assert_not_called()
        result = self.client.post("/routers/add/", {**payload, "password": "private-token"}, secure=True)
        self.assertRedirects(result, "/clients/", fetch_redirect_response=False)
        c = Connection.objects.get()
        self.assertEqual((c.auth_method, c.username, c.method), ("token", "", "direct"))
        self.assertTrue(c.password.startswith("fernet$"))
        page = self.client.get(f"/routers/{c.router_id}/", secure=True)
        self.assertContains(page, 'href="https://office.example.com:8443/"')
        self.assertNotContains(page, "private-token")

    def test_multiple_connections_one_card_no_implicit_failover(self):
        router = self.owner.routers.create(name="Роман")
        peer = self.provision(router, "create")
        app = peer.apps.create(name="Keenetic", scheme="https", port=443, login_mode="router")
        peer.apps.create(name="AWG Manager", scheme="http", port=2222)
        old = timezone.now() - timedelta(hours=4)
        wg = router.connections.create(name=router.name, method="vpn", wg_peer=peer,
            endpoint="https://cert.example.org:443", status="offline", firmware="5.1.1",
            firmware_at=old, interfaces_data=[{"name": "WG0"}], interfaces_at=old)
        address = "roman.keenetic.pro"
        direct = router.connections.create(name="Дом", method="direct", endpoint=f"https://{address}",
            status="online", firmware="5.1.10", firmware_at=timezone.now(), uptime_seconds=0,
            interfaces_data=[{"name": "Ethernet0"}], interfaces_at=timezone.now())
        self.owner.panels.create(router=router, kind="router", domain=address)
        path = f"/routers/{router.pk}/"
        page = self.client.get(path, secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
        self.assertTrue(page.context["partial"])
        self.assertEqual(page.context["firmware"], direct)
        self.assertEqual(page.context["uptime"], direct)
        self.assertEqual(page.context["interfaces"], direct)
        self.assertEqual([r["label"] for r in page.context["routes"]], ["WireGuard", "KeenDNS"])
        self.assertContains(page, f'action="{path}wg/apps/{app.pk}/open/"', count=1)
        self.assertContains(page, 'data-route="1" hidden')
        self.assertContains(page, "data-route-select", count=1)
        self.assertContains(page, "Проверить сейчас", count=1)
        self.assertNotContains(page, "cert.example.org")
        self.assertEqual(self.client.get(path, {"interfaces": wg.pk}, secure=True).context["interfaces"], wg)
        stranger = User.objects.create_user(username="other")
        other = stranger.routers.create(name="Private").connections.create(name="other")
        self.assertEqual(self.client.get(path, {"interfaces": other.pk}, secure=True).context["interfaces"], direct)
        self.assertEqual(self.client.get("/", secure=True).context["active_count"], 1)
        self.client.force_login(stranger)
        self.assertEqual(self.client.get(path, secure=True).status_code, 404)
        self.assertNotContains(self.client.get("/clients/", secure=True), address)

    def test_only_plain_https_origins_are_offered(self):
        for endpoint in ("https://user:passwd@example.org", "https://example.org/path",
                         "http://example.org", "https://example.org/?token=a", "https://example.org:99999"):
            self.assertEqual(https_origin(Connection(method="direct", endpoint=endpoint)), "")

    def test_standalone_settings_do_not_reuse_a_clients_domain(self):
        router = self.owner.routers.create(name="Лаборатория")
        for host in ("one.example.org", "two.example.org"):
            self.owner.panels.create(router=router, kind="router", domain=host)
        page = self.client.get("/panels/edit/", secure=True)
        self.assertNotContains(page, 'value="two.example.org"')
        self.assertNotContains(page, 'value="one.example.org"')
        self.client.post("/panels/edit/", {"router": "other.example.org", "extra": ""}, secure=True)
        self.assertEqual(self.owner.panels.filter(router=router).count(), 2)
        self.assertEqual(self.owner.panels.get(router=None).domain, "other.example.org")

    def test_https_login_is_recognized_by_installed_hub_activators(self):
        # scripts/activate-hub.py and deployed copies check the asset prefix on /login/.
        self.client.logout()
        page = self.client.get("/login/", secure=True)
        self.assertContains(page, "panel/app.css?v=wireguard-")
        self.assertContains(page, 'name="username"')
        self.assertContains(page, 'name="password"')
