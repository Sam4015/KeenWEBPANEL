"""Automatic HTTPS, including first contact, migration and certificate rotation."""
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase, override_settings
from django.utils import timezone

from .management.commands.check_status import probe_connection, refresh_connection
from .models import Connection, Router, User, WireGuardPeer
from .secrets import decrypt_secret
from .test_wg_https import tls_router
from .test_wireguard import CONFIG, SERVER
from .wg_transport import auto_endpoint, read_peer_pin, router_endpoint


@override_settings(**CONFIG)
class AutoRCITests(TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.enterContext(override_settings(KEEN_WG_LOCK=Path(folder) / "lock"))
        self.hub = self.enterContext(patch("panel.wireguard.reconcile", side_effect=lambda peers: {
            "public": SERVER, "stats": {p.public: (0, 0, 0) for p in peers}}))
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.data = {"name": "Дом", "via": "wg", "wg_username": "admin", "wg_password": "private-login"}

    def create(self, **params):
        self.response = self.client.post("/routers/add/", {**self.data, **params}, secure=True)
        self.peer = WireGuardPeer.objects.get()
        self.path = f"/routers/{self.peer.router_id}/"
        self.access = self.path + "wg/access/"

    def online(self):
        self.peer.handshake = self.peer.checked_at = timezone.now()
        self.peer.save()

    def test_new_client_password_only_in_vpn_waits_for_handshake_and_enrolls(self):
        self.create(allow_rules="yes", endpoint="https://other.invalid", hostname="other.invalid", port=80)
        c = self.peer.rci
        self.assertEqual(c.endpoint, "https://10.77.0.2:443")
        self.assertEqual(c.wg_tls_pin, "pending")
        self.assertTrue(self.peer.firewall_enabled)
        self.assertIsNone(router_endpoint(self.peer))
        self.assertNotIn("private-login", c.password)
        self.assertEqual(decrypt_secret(c.password.removeprefix("fernet$")), "private-login")
        page = self.client.get(self.response.url, secure=True)
        self.assertNotContains(page, "private-login")
        self.assertContains(page, "Скачать WireGuard-конфиг", count=1)
        with patch("panel.wg_transport.device_socket") as dial:
            call_command("wg_check")
            dial.assert_not_called()
        c.refresh_from_db()
        self.assertEqual(c.status, "unknown")
        self.online()
        with tls_router() as server:
            call_command("wg_check")
            c.refresh_from_db()
            self.assertEqual((c.status, c.firmware), ("online", "5.1.9"))
            self.assertEqual(c.wg_tls_pin, read_peer_pin(self.peer))
            self.assertEqual(set(server.destinations), {("10.77.0.2", 443)})
            self.assertEqual(set(server.names), {None})
            self.assertEqual(server.requests[0][0], "/auth")
            self.assertEqual(len(server.names), len(server.requests) + 2)

    def test_empty_login_does_not_create_router_or_echo_password(self):
        result = self.client.post("/routers/add/", {**self.data, "wg_username": " "}, secure=True)
        self.assertIn("wg_username", result.context["wg_login_form"].errors)
        self.assertNotContains(result, "private-login")
        self.assertFalse(Router.objects.exists())
        self.hub.assert_not_called()

    def test_add_later_and_no_access_to_another_owner(self):
        self.create(wg_password="")
        self.assertFalse(Connection.objects.exists())
        self.client.force_login(User.objects.create_user(username="another"))
        self.assertEqual(self.client.post(self.access, {**self.data, "access": "password"}, secure=True).status_code, 404)
        self.client.force_login(self.owner)
        self.client.post(self.access, {**self.data, "access": "password"}, secure=True)
        self.assertEqual(Connection.objects.get().wg_tls_pin, "pending")
        self.assertFalse(self.peer.firewall_enabled)

    def test_http_refusal_migration_only_after_success(self):
        self.create(wg_password="")
        self.online()
        self.client.post(self.path + "wg/rci/", {"scheme": "http", "port": 80, "auth_method": "token",
                         "password": "allowed", "internal": "on"}, secure=True)
        c = Connection.objects.get()
        shortcut = self.peer.apps.create(name="Keenetic", scheme="http", port=80, login_mode="router")
        c.status = "offline"
        c.diagnostic_message = "403/0x1210"
        c.save()
        self.assertContains(self.client.get(self.path, secure=True), "Перейти на HTTPS")
        with patch("panel.wg_transport.device_socket", side_effect=OSError):
            self.assertContains(self.client.post(self.access, {"access": "reuse"}, secure=True), "Старые настройки сохранены")
        c.refresh_from_db()
        self.assertEqual(c.endpoint, "http://10.77.0.2:80")
        with tls_router() as server:
            response = self.client.post(self.access, {"access": "reuse"}, secure=True)
            self.assertEqual(response.status_code, 302)
            self.assertEqual(server.requests, [("/rci/show/version", "10.77.0.2:443")])
            c.refresh_from_db()
            self.assertEqual(c.endpoint, auto_endpoint(self.peer))
            self.assertEqual(c.wg_tls_pin, read_peer_pin(self.peer))
            self.assertEqual(c.auth_method, "token")
            self.assertFalse(c.wg_peer.firewall_http)
            shortcut.refresh_from_db()
            self.assertEqual((shortcut.scheme, shortcut.port), ("https", 443))

    def test_rotation_stops_before_auth_until_confirmation_and_rechecks(self):
        self.create()
        self.online()
        c = Connection.objects.get()
        with tls_router():
            self.assertTrue(probe_connection(c)[0])
        old = c.wg_tls_pin
        with tls_router() as other:
            refresh_connection(c)
            self.assertEqual(c.status, "offline")
            self.assertIn("Сертификат HTTPS", c.diagnostic_message)
            self.client.post(self.access, {**self.data, "access": "password"}, secure=True)
            c.refresh_from_db()
            self.assertEqual(c.wg_tls_pin, old)
            response = self.client.post(self.access, {"access": "inspect"}, secure=True)
            candidate = response.context["candidate"]
            self.assertEqual(other.requests, [])
            self.assertNotEqual(candidate, old)
        with tls_router() as server:
            request = {"access": "replace", "previous": old, "candidate": candidate}
            self.assertEqual(self.client.post(self.access, request, secure=True).status_code, 400)
            c.refresh_from_db()
            self.assertEqual(c.wg_tls_pin, old)
            request["candidate"] = read_peer_pin(self.peer)
            self.assertEqual(self.client.post(self.access, request, secure=True).status_code, 302)
            self.assertEqual(server.requests, [])
            c.refresh_from_db()
            self.assertTrue(probe_connection(c)[0])

    def test_expired_leaf_never_enrolls_or_receives_credentials(self):
        self.create()
        self.online()
        c = Connection.objects.get()
        now = timezone.now()
        with tls_router() as server, patch("panel.wg_transport.timezone.now", return_value=now + timedelta(days=1)):
            c.wg_peer.handshake = c.wg_peer.checked_at = now + timedelta(days=1)
            self.assertFalse(probe_connection(c)[0])
            self.assertIn("срок действия", c.diagnostic_message)
            self.assertEqual(server.requests, [])
            self.assertEqual(server.destinations, [("10.77.0.2", 443)])
        c.refresh_from_db()
        self.assertEqual(c.wg_tls_pin, "pending")

    def test_stale_peer_and_wrong_target_never_enroll(self):
        self.create()
        self.online()
        c = Connection.objects.get()
        with patch("panel.wg_transport.device_socket") as dial:
            c.wg_peer.handshake -= timedelta(minutes=5)
            self.assertFalse(probe_connection(c)[0])
            c.wg_peer.handshake = timezone.now()
            c.endpoint = "https://10.77.0.3:443"
            self.assertFalse(probe_connection(c)[0])
            c.endpoint = auto_endpoint(c.wg_peer)
            c.wg_tls_pin = "invalid"
            self.assertFalse(probe_connection(c)[0])
            dial.assert_not_called()

    def test_parallel_enrollment_does_not_overwrite_new_pin(self):
        self.create()
        self.online()
        c = Connection.objects.get()
        Connection.objects.filter(pk=c.pk).update(wg_tls_pin="b"*64)
        with tls_router() as server:
            self.assertFalse(probe_connection(c)[0])
            self.assertEqual(server.requests, [])
        c.refresh_from_db()
        self.assertEqual(c.wg_tls_pin, "b"*64)
