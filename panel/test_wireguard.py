import base64
import configparser
import json
import socket
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from django.core.management import call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.utils import timezone

from deploy.wireguard import hub
from .management.commands.check_status import connection_opener, probe_connection, request_router_reboot
from .models import Connection, Router, User, WireGuardLease, WireGuardPeer
from .wg_transport import NoRedirect, PeerHandler, device_socket, outside_hub, target
from .wireguard import HubError, synchronize


SERVER = base64.b64encode(b"a" * 32).decode()
KEY = base64.b64encode(b"b" * 32).decode()
NET = hub.network("10.77.0.0/24")
CONFIG = dict(WG_ENDPOINT="hub.example.com", WG_NETWORK=str(NET), WG_PORT=51871,
              WG_PROXY_DOMAIN="apps.example.net", WG_PANEL_HOST="panel.example.com",
              ALLOWED_HOSTS=["testserver", "panel.example.com"])


class HelperTests(SimpleTestCase):
    def test_lan_layout_rejects_unsafe_addresses_and_ports(self):
        for slots, ip, port in [(2, "127.0.0.1", 51871), (2, "169.254.169.254", 51871),
                                (1, "10.77.0.2", 51871), (129, "192.168.1.1", 51871),
                                (2, "192.168.1.1", 65535)]:
            with self.assertRaises(ValueError):
                hub.layout(NET, port, slots, ip)

    def test_application_lan_rejects_foreign_or_non_private_targets(self):
        lan = "192.168.1.1"
        devices = hub.layout(NET, 51871, 2, lan)
        request = dict(network=str(NET), port=51871, peers={KEY: str(NET[3])}, slots=2, lan=lan)
        for mapping in ({SERVER: "192.168.2.1"}, {KEY: "127.0.0.1"}, {KEY: "10.77.0.2"},
                        {KEY: "1.1.1.1"}, {KEY: "10.10.1.1/24"}, {KEY: "169.254.169.254"}):
            with patch.object(hub, "run", return_value="[]") as run:
                with self.assertRaises(ValueError):
                    hub.isolated_sync(NET, 51871, dict(request, app_lan=mapping), SERVER, devices, lan)
                self.assertFalse(any(c.args[:2] == ("wg", "set") for c in run.call_args_list))

    def test_lan_sync_rollback_and_mismatch(self):
        lan = "192.168.1.1"
        devices = hub.layout(NET, 51871, 2, lan)
        request = dict(network=str(NET), port=51871, peers={KEY: str(NET[3])}, slots=2, lan=lan)
        with patch.object(hub, "run") as run:
            with self.assertRaises(ValueError):
                hub.isolated_sync(NET, 51871, dict(request, lan="192.168.1.2"), SERVER, devices, lan)
            run.assert_not_called()
            run.side_effect = ["", "", "", f"kwg-lan-1 {KEY} {lan}/32 10.77.0.3/32", OSError(), ""]
            with self.assertRaises(OSError):
                hub.isolated_sync(NET, 51871, request, SERVER, devices, lan)
            run.assert_any_call("wg", "set", "kwg-lan-1", "peer", KEY, "allowed-ips", "10.77.0.3/32,192.168.1.1/32")
            run.assert_called_with("wg", "set", "kwg-lan-1", "peer", KEY, "remove")

    @override_settings(**CONFIG, WG_LAN_SLOTS=2)
    def test_socket_pin_and_no_fallback(self):
        with patch("socket.socket") as factory:
            sock = device_socket("10.77.0.3")
            sock.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"kwg-lan-1\0")
            sock.bind.assert_called_once_with(("10.77.0.1", 0))
            with self.assertRaises(OSError):
                device_socket("10.77.0.4")
            factory.assert_called_once()
            sock.bind.side_effect = OSError()
            with self.assertRaises(OSError):
                device_socket("10.77.0.2")
            sock.close.assert_called_once()

    def test_scoped_device_firewall_and_routes(self):
        with patch.object(hub, "run") as run:
            hub.replace({}, {KEY: "10.77.0.2"})
            run.assert_called_once_with("wg", "set", "wg-panel", "peer", KEY, "allowed-ips", "10.77.0.2/32")
            hub.replace({KEY: "10.77.0.2"}, {})
            run.assert_called_with("wg", "set", "wg-panel", "peer", KEY, "remove")
        self.assertIn('forward iifname "wg-panel" drop', hub.RULES)
        self.assertIn('forward oifname "wg-panel" drop', hub.RULES)
        self.assertNotIn("flush", hub.RULES)

    def test_validation(self):
        for subnet in ["0.0.0.0/0", "127.0.0.0/24", "169.254.169.0/24", "8.8.8.0/24"]:
            with self.assertRaises(ValueError):
                hub.network(subnet)
        for ip in ["10.77.0.0", "10.77.0.1", "10.77.0.255", "10.77.1.1", "1.1.1.1", "0.0.0.0/0"]:
            with self.assertRaises(ValueError):
                hub.config(NET, SERVER, {KEY: ip})
        for key in ["--help", KEY + "\n", SERVER]:
            with self.assertRaises(ValueError):
                hub.config(NET, SERVER, {key: "10.77.0.2"})

    @patch.object(hub, "run")
    def test_interface_route_udp_collision(self, run):
        run.return_value = '[{"ifname":"wg-panel"}]'
        with self.assertRaises(ValueError):
            hub.preflight(NET, 51871)
        run.side_effect = ["[]", '[{"dst":"10.77.0.0/16"}]']
        with self.assertRaises(ValueError):
            hub.preflight(NET, 51871)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("0.0.0.0", 0))
            run.side_effect = ["[]", '[{"dst":"default"}]']
            with self.assertRaises(OSError):
                hub.preflight(NET, sock.getsockname()[1])

    def test_kernel_failure_restores_previous_peers(self):
        peers = {KEY: str(NET[2])}
        with patch.object(hub, "run", side_effect=["51871", "", OSError()]), patch.object(
            hub, "snapshot", side_effect=[{}, peers, peers]
        ), patch.object(hub, "replace") as replace:
            with self.assertRaises(OSError):
                hub.sync(NET, 51871, {"network": str(NET), "port": 51871, "peers": peers}, SERVER)
            replace.assert_called_with(peers, {})

    @override_settings(**CONFIG)
    def test_dns_cannot_rebind_legacy_connection_to_peer(self):
        with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.77.0.2", 443))]), patch(
            "socket.create_connection"
        ) as connect:
            with self.assertRaises(OSError):
                outside_hub(("attacker.invalid", 443), 5, None)
            connect.assert_not_called()


@override_settings(**CONFIG)
class PeerTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.router = Router.objects.create(owner=self.owner, name="Keenetic")
        self.path = f"/routers/{self.router.pk}/"
        self.kernel = {}
        self.stamp = 0
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.settings_lock = override_settings(KEEN_WG_LOCK=Path(self.directory.name) / "lock")
        self.settings_lock.enable()
        self.addCleanup(self.settings_lock.disable)
        self.service = self.enterContext(patch("panel.wireguard.reconcile", side_effect=self.apply))

    def apply(self, peers):
        self.kernel = {p.public: p.ip for p in peers if p.enabled}
        hub.config(NET, SERVER, self.kernel)
        return {"stats": {key: [self.stamp, 100, 200] for key in self.kernel}, "public": SERVER}

    def post(self, action):
        return self.client.post(self.path + "wg/" + action + "/", {"confirm": action}, secure=True)

    def test_live_tunnel_without_apps_is_independent_of_rci(self):
        self.stamp = int(time.time())
        self.post("create")
        peer = WireGuardPeer.objects.get()
        self.service.reset_mock()
        url = self.path + "wg/apps/status/"

        def status():
            response = self.client.get(url, secure=True)
            self.assertEqual(response.json()["apps"], [])
            self.assertNotContains(response, peer.public)
            return response.json()["live"]

        live = status()
        self.assertEqual((live["tunnel"], live["label"], live["fields"]["rci"]),
                         ("online", "VPN онлайн", "Не настроен"))
        self.router.connections.create(name="VPN", method="vpn", wg_peer=peer, status="offline")
        live = status()
        self.assertTrue(live["partial"])
        self.assertEqual((live["tunnel"], live["fields"]["rci"]), ("online", "Недоступен"))
        peer.handshake = timezone.now() - timedelta(seconds=181)
        peer.save()
        self.assertEqual(status()["tunnel"], "offline")
        peer.checked_at = peer.handshake
        peer.save()
        self.assertEqual(status()["tunnel"], "unknown")
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.get(url, secure=True).status_code, 404)
        self.service.assert_not_called()

    def test_select_saved_https_only_on_explicit_creation(self):
        source = self.router.connections.create(
            name="Office", method="direct", endpoint="https://office.netcraze.link:8443",
            username="private-user", password="private-password")
        for url in ("http://home.example.org", "https://home.example.org/path", "https://u@home.example.org"):
            self.router.connections.create(name=url, method="direct", endpoint=url,
                                           auth_method="token", password="other")
        page = self.client.get(self.path, secure=True)
        for secret in ("private-password", "private-user", source.password):
            self.assertNotContains(page, secret)
        option, = page.context["rci_sources"]
        result = self.client.post(self.path + "wg/create/", {
            "rci_source": option["value"], "allow_rules": "yes", "hostname": "wrong.example.org",
        }, secure=True)
        self.assertIn("?setup=wg", result.url)
        peer = WireGuardPeer.objects.get()
        self.assertTrue(peer.firewall_enabled)
        self.assertTrue(peer.wan_guard)
        self.assertEqual(peer.rci.endpoint, source.endpoint)
        self.assertEqual(peer.rci.password, source.password)
        self.assertEqual(peer.rci.username, source.username)
        self.assertFalse(peer.permits.exists())
        self.assertFalse(peer.apps.exists())

    def test_saved_login_download_once_alongside_original_route(self):
        self.router.connections.create(name="Office", method="direct", endpoint="https://office.example.org",
                                       username="owner", password="old")
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, "Использовать вход и скачать конфиг")
        self.assertContains(page, 'name="download_config"')
        result = self.client.post(self.path + "wg/create/", {
            "rci_source": page.context["rci_sources"][0]["value"], "download_config": "yes"
        }, secure=True)
        card = self.client.get(result.url, secure=True)
        self.assertContains(card, "data-download-now", count=1)
        self.assertContains(card, "data-wg-download", count=1)
        self.assertContains(card, self.router.wg_filename)
        self.assertContains(card, 'href="https://office.example.org/"')
        self.assertNotContains(self.client.get(result.url, secure=True), "data-download-now")
        self.assertFalse(WireGuardPeer.objects.get().firewall_enabled)

    def test_reuse_rejects_stale_credentials_wrong_router_and_rekey(self):
        source = self.router.connections.create(name="Home", method="direct", endpoint="https://home.example.org",
                                                username="user", password="old")

        def choice():
            return self.client.get(self.path, secure=True).context["rci_sources"][0]["value"]

        old = choice()
        other = Router.objects.create(owner=self.owner, name="Second")
        self.client.post(f"/routers/{other.pk}/wg/create/", {"rci_source": old}, secure=True)
        source.password = "new"
        source.save()
        self.client.post(self.path + "wg/create/", {"rci_source": old}, secure=True)
        self.service.assert_not_called()
        self.assertFalse(WireGuardPeer.objects.exists())
        self.post("create")
        old = choice()
        self.post("rotate")
        url = self.path + "wg/reuse-rci/"
        self.client.post(url, {"rci_source": old, "allow_rules": "yes"}, secure=True)
        peer = WireGuardPeer.objects.get()
        self.assertFalse(hasattr(peer, "rci"))
        self.assertFalse(peer.firewall_enabled)
        selection = choice()
        self.client.post(url, {"rci_source": selection}, secure=True)
        self.client.post(url, {"rci_source": selection, "allow_rules": "yes"}, secure=True)
        peer.refresh_from_db()
        self.assertEqual(peer.rci.password, source.password)
        self.assertFalse(peer.firewall_enabled)

    def test_new_router_consent_waits_for_https(self):
        self.client.post("/routers/add/", {"name": "Fresh", "via": "wg", "allow_rules": "yes",
                                           "rci_source": "unrelated"}, secure=True)
        peer = WireGuardPeer.objects.get()
        self.assertTrue(peer.firewall_enabled)
        self.assertFalse(hasattr(peer, "rci"))
        self.assertIn("HTTPS", peer.firewall_message)
        self.assertFalse(peer.permits.exists())

    def test_named_download_tracks_rename_and_rotation_without_changing_keys_on_rename(self):
        self.post("create")
        original = self.post("download")
        for name, filename in [("Иван", "Ivan.conf"), ("Офис № 1", "Ofis-1.conf"),
                               ("Захар", "Zakhar.conf"), ("Саня", "Sanya.conf"),
                               ("Артём", "Artyom.conf"), ("Йошкар-Ола", "Yoshkar-Ola.conf"),
                               ("Keen_2", "Keen_2.conf"), ("🏠", f"keen-{self.router.pk}.conf"),
                               ("Office.conf", "Office.conf"), ("CON", "_CON.conf"),
                               ("Дом/Дача", "Dom-Dacha.conf"), ("...", f"keen-{self.router.pk}.conf")]:
            with self.subTest(name=name):
                self.client.post(self.path + "rename/", {"name": name}, secure=True)
                response = self.post("download")
                self.assertEqual(response.content, original.content)
                self.assertEqual(response.headers["Content-Disposition"], f'attachment; filename="{filename}"')
                self.assertContains(self.client.get(self.path, secure=True), filename)
        self.client.post(self.path + "rename/", {"name": "Иван"}, secure=True)
        self.post("rotate")
        rotated = self.post("download")
        self.assertIn("Ivan.conf", rotated.headers["Content-Disposition"])
        self.assertNotEqual(rotated.content, original.content)

    def test_filename_is_one_safe_component(self):
        self.router.name = '../Центр\\А:2"\r\n\u202e' + '🏠' * 82
        filename = self.router.wg_filename
        self.assertLessEqual(len(filename.encode()), 255)
        self.assertNotRegex(filename, r'[/\\:"\r\n\u202e]')
        self.assertEqual(filename, "Tsentr-A-2.conf")
        self.router.name = "щ" * 100
        self.assertLessEqual(len(self.router.wg_filename), 255)
        self.assertRegex(self.router.wg_filename, r"^[A-Za-z0-9_-]+\.conf$")

    def test_multiple_configs_rotation_restart_and_revocation(self):
        self.post("create")
        peer = WireGuardPeer.objects.get()
        self.assertEqual(peer.state, "Ожидает подключения")
        other = Router.objects.create(owner=self.owner, name="Same LAN")
        synchronize(other, "create")
        self.assertEqual(set(self.kernel.values()), {str(NET[2]), str(NET[3])})
        response = self.post("download")
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertIn(".conf", response.headers["Content-Disposition"])
        self.assertEqual(response.content, self.post("download").content)
        cfg = configparser.ConfigParser()
        cfg.read_string(response.content.decode())
        self.assertEqual(cfg["Peer"]["Endpoint"], "hub.example.com:51871")
        self.assertEqual(cfg["Peer"]["AllowedIPs"], "10.77.0.1/32")
        self.assertEqual(cfg["Peer"]["PersistentKeepalive"], "25")
        self.assertEqual(cfg["Peer"]["PublicKey"], SERVER)
        self.assertEqual(cfg["Interface"]["Address"], "10.77.0.2/24")
        raw = cfg["Interface"]["PrivateKey"]
        self.assertNotIn(raw, peer.encrypted_key)
        key = X25519PrivateKey.from_private_bytes(base64.b64decode(raw))
        self.assertEqual(key.public_key().public_bytes_raw(), base64.b64decode(peer.public))
        self.post("rotate")
        self.assertNotIn(peer.public, self.kernel)
        self.assertNotIn(raw.encode(), self.post("download").content)
        self.post("disable")
        self.assertEqual(len(self.kernel), 1)
        self.post("enable")
        expected = self.kernel
        self.kernel = {}
        call_command("wg_sync")
        self.assertEqual(self.kernel, expected)
        self.post("delete")
        self.assertEqual(len(self.kernel), 1)
        self.post("create")
        self.assertEqual(WireGuardLease.objects.count(), 2)

    @override_settings(WG_NETWORK="10.77.0.0/29")
    def test_download_uses_configured_prefix_without_expanding_allowed_ips(self):
        self.post("create")
        cfg = configparser.ConfigParser()
        cfg.read_string(self.post("download").content.decode())
        self.assertEqual(cfg["Interface"]["Address"], "10.77.0.2/29")
        self.assertEqual(cfg["Peer"]["AllowedIPs"], "10.77.0.1/32")
        self.assertContains(self.client.get(self.path, secure=True), "10.77.0.2/29")

    @override_settings(WG_LAN_SLOTS=2)
    def test_per_lease_endpoint_and_capacity(self):
        self.post("create")
        other = Router.objects.create(owner=self.owner, name="Same LAN")
        synchronize(other, "create")
        for index, router in enumerate((self.router, other)):
            cfg = self.client.post(f"/routers/{router.pk}/wg/download/", secure=True).content.decode()
            self.assertIn(f"Endpoint = hub.example.com:{51871 + index}", cfg)
            self.assertIn(f"Address = 10.77.0.{2 + index}/24", cfg)
            self.assertIn("AllowedIPs = 10.77.0.1/32", cfg)
            self.assertNotIn("192.168.1.1", cfg)
        extra = Router.objects.create(owner=self.owner, name="Extra")
        with self.assertRaises(HubError):
            synchronize(extra, "create")
        self.assertFalse(WireGuardLease.objects.filter(router=extra).exists())
        self.post("delete")
        self.post("create")
        self.assertIn(b"Endpoint = hub.example.com:51871", self.post("download").content)

    @override_settings(WG_LAN_SLOTS=2)
    def test_capacity_counts_detached_only_after_confirmed_sync_and_full_hold(self):
        self.post("create")
        original = self.post("download").content
        orphan = WireGuardLease.objects.create(ip="10.77.0.3")
        page = self.client.get("/settings/", secure=True)
        self.assertContains(page, "Свободно 0 из 2")
        self.assertEqual(page.context["wg_capacity"]["waiting"], 1)
        self.assertNotContains(page, orphan.ip)
        with patch("panel.wireguard.reconcile", side_effect=HubError("Offline")), self.assertRaises(HubError):
            synchronize()
        orphan.refresh_from_db()
        self.assertIsNone(orphan.released_at)
        synchronize()
        orphan.refresh_from_db()
        self.assertIsNotNone(orphan.released_at)
        now = orphan.released_at
        extra = self.owner.routers.create(name="Extra")
        with patch("panel.wireguard.timezone.now", return_value=now + timedelta(minutes=14)):
            synchronize()
            with self.assertRaisesRegex(HubError, "Повторите через 1 мин"):
                synchronize(extra, "create")
            self.assertContains(self.client.get("/settings/", secure=True), "через 1 мин")
        with patch("panel.wireguard.timezone.now", return_value=now + timedelta(minutes=15)):
            self.assertContains(self.client.get("/settings/", secure=True), "Свободно 1 из 2")
            self.assertTrue(WireGuardLease.objects.filter(pk=orphan.pk).exists())
            synchronize(extra, "create")
        self.assertEqual(extra.wg.ip, orphan.ip)
        self.assertEqual(self.post("download").content, original)

    @override_settings(WG_LAN_SLOTS=8)
    def test_capacity_growth_retains_allocations_and_configuration(self):
        self.post("create")
        cfg = self.post("download").content
        other = self.owner.routers.create(name="Private")
        synchronize(other, "create")
        synchronize(other, "delete")
        self.assertContains(self.client.get("/settings/", secure=True), "Свободно 6 из 8")
        with override_settings(WG_LAN_SLOTS=32):
            synchronize()
            self.assertContains(self.client.get("/settings/", secure=True), "Свободно 30 из 32")
            self.assertEqual(self.post("download").content, cfg)
            synchronize(other, "create")
            self.assertEqual(other.wg.ip, "10.77.0.3")
            for i in range(30):
                last = self.owner.routers.create(name=str(i))
                synchronize(last, "create")
            self.assertEqual(last.wg.ip, "10.77.0.33")
            config = self.client.post(f"/routers/{last.pk}/wg/download/", secure=True).content
            self.assertIn(b"Endpoint = hub.example.com:51902", config)
            self.assertContains(self.client.get("/settings/", secure=True), "Свободно 0 из 32")
            with self.assertRaisesRegex(HubError, "Нет свободных мест WireGuard"):
                synchronize(self.owner.routers.create(name="Overflow"), "create")

    def test_capacity_for_shared_hub_and_bad_configuration(self):
        with override_settings(WG_LAN_SLOTS=0, WG_NETWORK="10.77.0.0/29"):
            self.assertContains(self.client.get("/settings/", secure=True), "Свободно 5 из 5")
        with override_settings(WG_LAN_SLOTS=129):
            self.assertTrue(self.client.get("/settings/", secure=True).context["wg_capacity_error"])
        with override_settings(WG_ENDPOINT=""):
            self.assertNotContains(self.client.get("/settings/", secure=True), 'id="wg-capacity"')

    def test_confirm_authorization_and_ui(self):
        self.post("create")
        response = self.client.get(self.path, secure=True)
        self.assertContains(response, "Скачать WireGuard-конфиг")
        self.assertContains(response, "Ожидает подключения")
        self.assertNotContains(response, WireGuardPeer.objects.get().encrypted_key)
        self.assertEqual(self.client.post(self.path + "wg/delete/", secure=True).status_code, 400)
        self.client.post(self.path + "delete/", secure=True)
        self.assertTrue(Router.objects.exists())
        self.assertEqual(self.client.get(self.path + "wg/download/", secure=True).status_code, 405)
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.owner)
        self.assertEqual(client.post(self.path + "wg/download/", secure=True).status_code, 403)
        self.client.force_login(User.objects.create_user(username="other"))
        for op in ("download", "rotate", "delete", "enable", "rci", "apps/add"):
            self.assertEqual(self.post(op).status_code, 404)
        self.client.logout()
        self.assertEqual(self.post("download").status_code, 302)

    def test_client_removal_immediate_hub_revoke_and_anonymous_slot_expiration(self):
        self.post("create")
        peer = WireGuardPeer.objects.get()
        other = self.owner.routers.create(name="Other")
        synchronize(other, "create")
        other_key = other.wg.public
        self.router.connections.create(name="Public", method="direct", password="old")
        peer.apps.create(name="AWGM", scheme="http", port=2222)
        self.owner.panels.create(router=self.router, kind="extra", domain="private.example.org")
        self.owner.panels.create(router=other, kind="extra", domain="other.example.org")
        response = self.client.post(self.path + "delete/", {"confirm": "delete-client"}, secure=True)
        self.assertRedirects(response, "/clients/", fetch_redirect_response=False)
        self.assertEqual(list(self.kernel), [other_key])
        self.assertFalse(Router.objects.filter(pk=self.router.pk).exists())
        self.assertFalse(Connection.objects.exists())
        self.assertFalse(peer.apps.exists())
        self.assertEqual(self.owner.panels.get().router_id, other.pk)
        lease = WireGuardLease.objects.get(router=None)
        self.assertIsNotNone(lease.released_at)
        lease.released_at = timezone.now() - timedelta(minutes=16)
        lease.save()
        synchronize()
        self.assertFalse(WireGuardLease.objects.filter(router=None).exists())
        self.assertEqual(self.kernel, {other_key: other.wg.ip})

    def test_failed_hub_removal_retries_without_user_action(self):
        self.post("create")
        with patch("panel.wireguard.reconcile", side_effect=HubError("Сбой хаба")):
            self.client.post(self.path + "delete/", {"confirm": "delete-client"}, secure=True)
        self.assertTrue(WireGuardPeer.objects.get().deleting)
        self.assertContains(self.client.get("/clients/", secure=True), "Удаление приостановлено")
        self.assertEqual(self.post("download").status_code, 302)
        call_command("wg_check")
        self.assertFalse(Router.objects.exists())
        self.assertFalse(self.kernel)

    def test_rollback_on_failure(self):
        self.post("create")
        old = WireGuardPeer.objects.get().public
        with patch("panel.wireguard.record", side_effect=HubError("failed")):
            self.post("rotate")
        self.assertEqual(WireGuardPeer.objects.get().public, old)
        self.assertEqual(list(self.kernel), [old])

    def test_rci_and_handshake_independent(self):
        self.stamp = int(time.time())
        self.post("create")
        data = {"auth_method": "token", "port": 80, "password": "test-token"}
        url = self.path + "wg/rci/"
        self.client.post(url, data, secure=True)
        self.assertFalse(Connection.objects.exists())
        self.client.post(url, {**data, "internal": "on"}, secure=True)
        c = Connection.objects.get()
        self.assertEqual(c.endpoint, "http://10.77.0.2:80")
        opener = connection_opener(c)
        self.assertIn(("X-NDMA-TKN", "test-token"), opener.addheaders)
        self.assertTrue(any(isinstance(h, PeerHandler) for h in opener.handlers))
        self.assertTrue(any(isinstance(h, NoRedirect) for h in opener.handlers))
        with patch("panel.management.commands.check_status.connection_opener") as factory:
            factory.return_value.open.side_effect = HTTPError(c.endpoint, 403, "", {}, None)
            call_command("wg_check")
        c.refresh_from_db()
        self.assertEqual(c.status, "offline")
        self.assertEqual(c.wg_peer.state, "Туннель доступен")
        self.assertContains(self.client.get(self.path, secure=True), "RCI недоступен")
        c.wg_peer.handshake -= timedelta(minutes=5)
        self.assertEqual(c.wg_peer.state, "Офлайн")
        self.client.post(url, {**data, "auth_method": "digest", "username": "admin", "internal": "on"}, secure=True)
        c.refresh_from_db()
        with patch("panel.management.commands.check_status.password_opener") as password:
            connection_opener(c)
            password.assert_called_once_with(c.endpoint, "admin", "test-token", peer_ip="10.77.0.2")
        c.endpoint = "http://10.77.0.3:80"
        self.assertEqual(probe_connection(c), (False, ""))
        self.assertFalse(request_router_reboot(c))

    def test_loopback_rci_challenge_token_and_command_permissions(self):
        import hashlib
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from threading import Thread

        seen = []

        class FakeRouter(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, body, **headers):
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def do_GET(self):
                seen.append(self.path)
                if self.path == "/auth":
                    return self.answer(401, {}, **{"X-NDM-Realm": "keen", "X-NDM-Challenge": "nonce"})
                if self.headers.get("X-NDMA-TKN") == "redirect":
                    return self.answer(302, {}, Location="http://10.77.0.3/forbidden")
                if self.headers.get("Cookie") == "sid=ok" or self.headers.get("X-NDMA-TKN") == "allowed":
                    return self.answer(200, {"title": "5.1.9"})
                self.answer(403, {})

            def do_POST(self):
                seen.append(self.path)
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                challenge = hashlib.md5(b"admin:keen:password", usedforsecurity=False).hexdigest()
                digest = hashlib.sha256(("nonce" + challenge).encode()).hexdigest()
                if self.path == "/auth" and data == {"login": "admin", "password": digest}:
                    return self.answer(200, {}, **{"Set-Cookie": "sid=ok; Path=/"})
                self.answer(200, {"status": "error", "error": "forbidden"})

        self.post("create")
        with ThreadingHTTPServer(("127.0.0.1", 0), FakeRouter) as router:
            thread = Thread(target=router.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(router.shutdown)

            class LocalDial(socket.socket):
                def connect(inner, dest):
                    self.assertEqual(dest, ("10.77.0.2", 80))
                    return super().connect(router.server_address)

            with patch("panel.wg_transport.device_socket", LocalDial):
                for method, password, expected in [("digest", "password", True), ("token", "allowed", True),
                                                   ("token", "denied", False), ("token", "redirect", False)]:
                    self.client.post(self.path + "wg/rci/", {
                        "auth_method": method, "username": "admin", "password": password, "internal": "on", "port": 80,
                    }, secure=True)
                    item = Connection.objects.get()
                    self.assertEqual(probe_connection(item)[0], expected)
                    self.assertFalse(request_router_reboot(item))
            self.assertNotIn("/forbidden", seen)
            self.assertIn("/rci/system/reboot", seen)

    def test_app_ports_default_on_every_peer_and_allow_overrides(self):
        self.post("create")
        other = Router.objects.create(owner=self.owner, name="Second")
        self.client.post(f"/routers/{other.pk}/wg/create/", secure=True)
        for router, name in [(self.router, "HydraRoute"), (other, " hydraroute neo ")]:
            self.assertFalse(router.wg.apps.exists())
            path = f"/routers/{router.pk}/wg/apps/add/"
            self.assertContains(self.client.get(path, secure=True), 'value="HydraRoute" data-port="2000"')
            self.assertEqual(self.client.post(path, {"name": name, "scheme": "http"}, secure=True).status_code, 302)
            self.assertEqual(router.wg.apps.get().port, 2000)
            self.client.post(path, {"name": "AWG Manager", "scheme": "http", "port": ""}, secure=True)
            self.assertEqual(router.wg.apps.get(name="AWG Manager").port, 2222)

        data = {"name": "HydraRoute", "scheme": "https", "port": 8443}
        self.client.post(path, data, secure=True)
        app = other.wg.apps.get(scheme="https")
        edit_url = f"/routers/{other.pk}/wg/apps/{app.pk}/"
        self.assertNotContains(self.client.get(edit_url, secure=True), "wg-app-ports")
        self.client.post(edit_url, {**data, "port": ""}, secure=True)
        app.refresh_from_db()
        self.assertEqual(app.port, 8443)
        for invalid in ({"name": "Custom", "port": ""}, {"port": 0}, {"port": 65536}):
            response = self.client.post(path, {**data, **invalid}, secure=True)
            self.assertIn("port", response.context["form"].errors)

    def test_app_fixed_to_own_peer(self):
        self.post("create")
        path = self.path + "wg/apps/add/"
        data = {"name": "AWG Manager", "scheme": "http", "port": "2222", "ip": "169.254.169.254"}
        self.client.post(path, data, secure=True)
        app = self.router.wg.apps.get()
        self.assertEqual(target(app.peer, app.scheme, app.port), "http://10.77.0.2:2222")
        for patch_data in ({"scheme": "file"}, {"port": 0}, {"port": 65536}, {}):
            self.assertEqual(self.client.post(path, {**data, **patch_data}, secure=True).status_code, 200)
        self.assertEqual(app.peer.apps.count(), 1)


class MigrationTests(TransactionTestCase):
    def test_app_login_migration_preserves_existing_panels(self):
        owner = User.objects.create_user(username="legacy")
        router = Router.objects.create(owner=owner, name="existing")
        peer = WireGuardPeer.objects.create(router=router, public=KEY)
        previous = [("panel", "0012_wireguard")]
        try:
            executor = MigrationExecutor(connection)
            executor.migrate(previous)
            old_app = executor.loader.project_state(previous).apps.get_model("panel", "LocalApp")
            old_app.objects.create(peer_id=peer.pk, name="Custom", scheme="http", port=8081)
        finally:
            executor = MigrationExecutor(connection)
            executor.migrate(executor.loader.graph.leaf_nodes())
        peer.refresh_from_db()
        self.assertFalse(peer.wan_guard)
        app = peer.apps.get()
        self.assertEqual((app.port, app.login_mode, app.encrypted_credentials), (8081, "manual", ""))

    def test_reverse_preserves_legacy_data_only(self):
        owner = User.objects.create_user(username="legacy")
        router = Router.objects.create(owner=owner, name="existing")
        old = Connection.objects.create(router=router, name="legacy", method="direct",
                                        endpoint="https://existing.example.com", password="old")
        peer = WireGuardPeer.objects.create(router=router, public=KEY)
        Connection.objects.create(router=router, wg_peer=peer, name="internal",
                                  method="vpn", endpoint="http://10.77.0.2:80")
        try:
            MigrationExecutor(connection).migrate([("panel", "0011_connection_hide_inactive_interfaces")])
        finally:
            executor = MigrationExecutor(connection)
            executor.migrate(executor.loader.graph.leaf_nodes())
        self.assertEqual(Connection.objects.get().password, old.password)
        self.assertEqual(Connection.objects.get().router.owner, owner)


@override_settings(**CONFIG)
class ConcurrentPeerTests(TransactionTestCase):
    def test_simultaneous_workers_serialize_allocations(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        start = Barrier(4)
        owner = User.objects.create_user(username="owner")
        routers = [Router.objects.create(owner=owner, name=str(i)) for i in range(4)]

        def submit(router):
            start.wait(timeout=10)
            try:
                synchronize(router, "create")
            finally:
                connection.close()

        def apply(peers):
            return {"public": SERVER, "stats": {p.public: [0, 0, 0] for p in peers}}

        with tempfile.TemporaryDirectory() as tmp, override_settings(KEEN_WG_LOCK=Path(tmp) / "lock"), patch(
            "panel.wireguard.reconcile", side_effect=apply
        ), ThreadPoolExecutor(4) as pool:
            list(pool.map(submit, routers))
        self.assertEqual(WireGuardLease.objects.values("ip").distinct().count(), 4)
        self.assertEqual(WireGuardPeer.objects.values("public").distinct().count(), 4)
