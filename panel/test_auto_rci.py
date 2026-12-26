"""Automatic HTTPS, including first contact, migration and certificate rotation."""
import hashlib
import ssl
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
from .test_wg_https import HOST, Keenetic, tls_router
from .test_wireguard import CONFIG, SERVER
from .wg_auth import keenetic_response
from .wg_transport import SNI_REQUIRED, auto_endpoint, read_peer_pin, router_endpoint


DIAGNOSTICS = ["/rci/show/version", "/rci/show/system", "/rci/show/interface"]
ALIASES = ["my.keenetic.net", "my.netcraze.net"]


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

    def test_creation_defaults_and_https_only_retry(self):
        page = self.client.get("/routers/?open=1", secure=True)
        self.assertContains(page, 'id="new_wg_http" autocomplete="off" checked')
        self.assertNotContains(page, 'id="new_wg_address"')
        self.assertNotContains(page, 'name="wg_lan"')
        invalid = self.client.post("/routers/add/", {**self.data, "wg_start": "managed", "name": ""}, secure=True)
        self.assertNotContains(invalid, 'id="new_wg_http" autocomplete="off" checked')
        self.create(wg_start="managed")
        self.assertFalse(self.peer.rci.wg_auto_http)

    def test_new_client_automatic_http_login_stays_on_vpn_ip(self):
        self.create(wg_start="managed", wg_http="on")
        self.online()
        with tls_router(plain=True) as server:
            server.unreachable = {(self.peer.ip, 443)}
            call_command("wg_check")
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443), (self.peer.ip, 80)})
        connection = Connection.objects.get()
        self.assertEqual((connection.status, connection.endpoint), ("online", f"http://{self.peer.ip}:80"))
        self.assertTrue(connection.wg_peer.firewall_http)
        self.assertTrue(connection.wg_peer.wan_http_only)
        result = self.client.post(self.path + "wg/open-router/", secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
        self.assertContains(result, 'name="ticket"')
        self.assertEqual(self.peer.apps.get().login_mode, "router_auto")

    def test_unified_entry_creates_one_download_then_verified_autologin(self):
        self.create(wg_start="managed", wg_http="on")
        self.assertTrue(self.peer.firewall_enabled)
        self.assertTrue(self.peer.wan_guard and self.peer.wan_http_only)
        self.assertTrue(self.peer.rci.wg_auto_http)
        self.assertIsNone(self.peer.rci.wg_auto_lan)
        self.assertTrue(self.peer.rci.wg_quick_login)
        first = self.client.get(self.response.url, secure=True)
        self.assertContains(first, "data-download-now", count=1)
        self.assertContains(first, "Dom.conf")
        self.assertNotContains(self.client.get(self.response.url, secure=True), "data-download-now")
        opts = dict(secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
        url = self.path + "wg/open-router/"
        self.assertEqual(self.client.post(url, **opts).status_code, 400)
        self.online()
        with tls_router():
            call_command("wg_check")
        card = self.client.get(self.path, **opts)
        self.assertContains(card, "Автовход включён")
        self.assertNotContains(card, "private-login")
        for _ in range(2):
            self.assertContains(self.client.post(url, **opts), 'name="ticket"')
        self.assertEqual(self.peer.apps.get().login_mode, "router_auto")
        self.assertFalse(Connection.objects.get().wg_quick_login)

    def test_new_entry_in_existing_card_and_password_change_revokes_quick_login(self):
        router = Router.objects.create(owner=self.owner, name="Захар")
        path = f"/routers/{router.pk}/"
        page = self.client.get(path, secure=True)
        self.assertContains(page, 'id="existing_wg_username"')
        result = self.client.post(path + "wg/create/", {**self.data, "wg_start": "login"}, secure=True)
        self.assertEqual(result.status_code, 302)
        page = self.client.get(result.url, secure=True)
        self.assertContains(page, "data-download-now", count=1)
        self.assertContains(page, "Zakhar.conf")
        self.assertTrue(Connection.objects.get().wg_quick_login)
        self.client.post(path + "wg/access/", {"access": "password", "wg_username": "new",
                                                "wg_password": "updated"}, secure=True)
        self.assertFalse(Connection.objects.get().wg_quick_login)

    def test_unified_entry_no_password_requires_explicit_tunnel_mode(self):
        invalid = self.client.post("/routers/add/", {**self.data, "wg_start": "managed", "wg_password": ""}, secure=True)
        self.assertIn("wg_password", invalid.context["wg_login_form"].errors)
        self.assertFalse(Router.objects.exists())
        self.create(wg_start="tunnel", allow_rules="yes", wg_http="on")
        self.assertFalse(Connection.objects.exists())
        self.assertFalse(self.peer.firewall_enabled)
        self.assertContains(self.client.get(self.response.url, secure=True), "data-download-now")

    @override_settings(WG_LAN_SLOTS=2)
    def test_guide_only_offers_http_on_absent_https_and_uses_same_tunnel(self):
        self.create(wg_start="login")
        self.assertFalse(self.peer.firewall_enabled)
        self.online()
        with tls_router(plain=True) as server:
            server.unreachable = {(self.peer.ip, 443)}
            refresh_connection(self.peer.rci)
            self.assertEqual(server.destinations, [(self.peer.ip, 443)])
            page = self.client.get(self.path, secure=True)
            self.assertContains(page, "Разрешить HTTP внутри WireGuard")
            self.assertContains(page, "Проверить локальный адрес 192.168.1.1")
            data = dict(access="local", binding=page.context["guide"]["binding"], wg_http="on")
            self.client.post(self.access, {**data, "binding": "old"}, secure=True)
            self.assertEqual(len(server.destinations), 1)
            self.assertEqual(self.client.post(self.access, data, secure=True).status_code, 302)
            self.assertEqual(set(server.slots), {self.peer.ip})
            self.assertEqual(set(server.destinations), {(self.peer.ip, 80), (self.peer.ip, 443)})
        card = self.client.get(self.path, secure=True)
        self.assertContains(card, "HTTP через WireGuard")
        self.assertContains(card, "Автовход включён")
        self.assertNotContains(card, "Разрешить HTTP внутри WireGuard")

    @override_settings(WG_LAN_SLOTS=2)
    def test_guide_http_denial_then_confirmed_lan(self):
        self.create(wg_start="managed")
        self.online()
        with tls_router() as server, patch("panel.wg_transport.http_challenge") as challenge:
            from .wg_transport import HTTPPolicyDenied
            challenge.side_effect = HTTPPolicyDenied("Роутер запретил HTTP через WireGuard (403/0x1210).")
            server.unreachable = {(self.peer.ip, 443)}
            refresh_connection(self.peer.rci)
            binding = self.client.get(self.path, secure=True).context["guide"]["binding"]
            data = dict(access="local", binding=binding, wg_http="on")
            page = self.client.post(self.access, data, secure=True)
            self.assertContains(page, "Проверьте «Пользователи и доступ»")
            self.assertContains(page, "Подтверждаю адрес")
            self.assertFalse(Connection.objects.get().wg_peer.firewall_http)
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})
            response = self.client.post(self.access, {**data, "wg_lan": "192.168.1.1"}, secure=True)
            self.assertEqual(response.status_code, 302)
            self.assertEqual(Connection.objects.get().endpoint, "https://192.168.1.1:443")
            self.assertEqual(set(server.slots), {self.peer.ip})

    def test_no_http_prompt_on_tls_failure_or_wrong_password(self):
        self.create(wg_start="managed", wg_http="on")
        self.online()
        with tls_router() as server:
            with patch("panel.wg_transport.fingerprint", side_effect=ssl.SSLCertVerificationError()):
                refresh_connection(self.peer.rci)
                self.assertFalse(server.requests)
                self.assertNotContains(self.client.get(self.path, secure=True), "Разрешить HTTP внутри WireGuard")
            server.expected_login = {"invalid": True}
            refresh_connection(self.peer.rci)
            card = self.client.get(self.path, secure=True)
            self.assertNotContains(card, "Разрешить HTTP внутри WireGuard")
            self.assertContains(card, "Проверить логин и пароль")
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})

    def test_new_client_password_only_in_vpn_waits_for_handshake_and_enrolls(self):
        self.create(allow_rules="yes", endpoint="https://other.invalid", hostname="other.invalid", port=80)
        c = self.peer.rci
        self.assertEqual(c.endpoint, "https://10.77.0.2:443")
        self.assertEqual(c.wg_tls_pin, "pending")
        self.assertTrue(self.peer.firewall_enabled)
        self.assertTrue(self.peer.wan_guard)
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

    @override_settings(WG_LAN_SLOTS=2)
    def test_auto_https_lan_after_vpn_refused_and_no_rediscovery(self):
        self.create(wg_lan="192.168.1.1", wg_http="on", allow_rules="yes")
        with tls_router() as server:
            server.unreachable = {(self.peer.ip, 443)}
            call_command("wg_check")
            self.assertFalse(server.destinations)
            self.online()
            call_command("wg_check")
            c = Connection.objects.get()
            self.assertEqual((c.endpoint, c.status), ("https://192.168.1.1:443", "online"))
            self.assertEqual(server.destinations[0], (self.peer.ip, 443))
            self.assertEqual(set(server.destinations[1:]), {("192.168.1.1", 443)})
            self.assertEqual(set(server.slots), {self.peer.ip})
            self.assertEqual(router_endpoint(c.wg_peer).hostname, "192.168.1.1")
            self.assertFalse(c.wg_auto_http or c.wg_auto_lan or c.wg_peer.firewall_http)
            server.destinations.clear()
            call_command("wg_check")
            self.assertFalse(server.destinations)
            refresh_connection(c)
            self.assertEqual(set(server.destinations), {("192.168.1.1", 443)})
        with tls_router() as changed:
            refresh_connection(c)
            self.assertEqual(c.status, "offline")
            self.assertFalse(changed.requests)
            self.assertEqual(changed.destinations, [("192.168.1.1", 443)])

    @override_settings(WG_LAN_SLOTS=2)
    def test_auto_http_lan_after_absent_services_only_with_both_permissions(self):
        self.create(wg_lan="192.168.1.1", wg_http="on")
        self.online()
        with tls_router(plain=True) as server:
            server.unreachable = {(self.peer.ip, 443), ("192.168.1.1", 443), (self.peer.ip, 80)}
            call_command("wg_check")
            c = Connection.objects.get()
            self.assertEqual((c.status, c.endpoint, c.wg_tls_pin), ("online", "http://192.168.1.1:80", ""))
            self.assertTrue(c.wg_peer.firewall_http)
            self.assertFalse(c.wg_auto_http or c.wg_auto_lan)
            self.assertEqual(server.destinations[:3], [(self.peer.ip, 443), ("192.168.1.1", 443), (self.peer.ip, 80)])
            self.assertEqual(set(server.destinations[3:]), {("192.168.1.1", 80)})
            self.assertEqual(set(server.slots), {self.peer.ip})
            self.assertEqual([path for path, _ in server.requests], ["/auth"] * 3 + DIAGNOSTICS)
            self.assertContains(self.client.get(self.path, secure=True), "Открыть Keenetic")

    @override_settings(WG_LAN_SLOTS=2)
    def test_auto_http_vpn_rechecks_before_saving_existing_client(self):
        self.create()
        self.online()
        page = self.client.get(self.access, secure=True)
        data = dict(access="local", binding=page.context["local_binding"], wg_http="on")
        with tls_router(plain=True) as server:
            server.unreachable = {(self.peer.ip, 443)}
            result = self.client.post(self.access, data, secure=True)
            self.assertRedirects(result, self.path, fetch_redirect_response=False)
            c = Connection.objects.get()
            self.assertTrue(c.wg_peer.firewall_http)
            self.assertEqual((c.status, c.endpoint), ("online", f"http://{self.peer.ip}:80"))
            self.assertEqual(set(server.destinations), {(self.peer.ip, 80), (self.peer.ip, 443)})

    @override_settings(WG_LAN_SLOTS=2)
    def test_auto_denies_changed_lan_and_stale_permissions(self):
        response = self.client.post("/routers/add/", {**self.data, "wg_lan": "10.77.0.3"}, secure=True)
        self.assertIn("wg_lan", response.context["wg_local_form"].errors)
        self.assertFalse(Connection.objects.exists())
        self.create(wg_lan="192.168.1.1", wg_http="on")
        self.online()
        c = Connection.objects.get()
        with patch("panel.wg_transport.device_socket") as dial:
            with override_settings(WG_LAN_IP="192.168.2.1"):
                refresh_connection(c)
                self.assertIn("Адрес LAN изменился", c.diagnostic_message)
            Connection.objects.update(wg_auto_lan=None, wg_auto_http=False)
            self.assertFalse(probe_connection(c)[0])
            dial.assert_not_called()
        with tls_router() as server:
            server.unreachable = {(self.peer.ip, 443)}
            refresh_connection(Connection.objects.get())
            self.assertEqual(server.destinations, [(self.peer.ip, 443)])

    @override_settings(WG_LAN_SLOTS=2)
    def test_auto_never_retries_rejected_login_elsewhere(self):
        self.create(wg_lan="192.168.1.1", wg_http="on")
        self.online()
        with tls_router() as server:
            server.expected_login = {"invalid": True}
            refresh_connection(Connection.objects.get())
            self.assertIn("401", Connection.objects.get().diagnostic_message)
            self.assertEqual(len(server.requests), 2)
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})
            c = Connection.objects.get()
            self.assertEqual(c.wg_tls_pin, read_peer_pin(self.peer))
            self.assertFalse(c.wg_auto_http or c.wg_auto_lan)

    @override_settings(WG_LAN_SLOTS=2)
    def test_auto_stops_at_invalid_certificate_before_first_login(self):
        self.create(wg_lan="192.168.1.1", wg_http="on")
        self.online()
        with tls_router() as server, patch("panel.wg_transport.fingerprint", side_effect=ssl.SSLCertVerificationError()):
            refresh_connection(Connection.objects.get())
            self.assertFalse(server.requests)
            self.assertEqual(server.destinations, [(self.peer.ip, 443)])

    @override_settings(WG_LAN_SLOTS=2)
    def test_strict_sni_can_use_confirmed_lan_without_a_domain(self):
        self.create(wg_lan="192.168.1.1")
        self.online()
        error = ssl.SSLError()
        error.reason = "TLSV1_UNRECOGNIZED_NAME"
        with tls_router() as server, patch("panel.wg_transport.initial_tls", side_effect=error):
            refresh_connection(Connection.objects.get())
            c = Connection.objects.get()
            self.assertEqual((c.status, c.endpoint), ("online", "https://192.168.1.1:443"))
            self.assertEqual(set(server.destinations), {("192.168.1.1", 443)})

    @override_settings(WG_LAN_SLOTS=2)
    def test_auto_reports_http_policy_when_https_and_lan_unreachable(self):
        self.create(wg_lan="192.168.1.1", wg_http="on")
        self.online()
        def deny(handler):
            handler.server.requests.append((handler.path, handler.headers.get("Authorization")))
            handler.send_response(403)
            handler.send_header("X-Detail", "0x1210, insufficient security level; secret-content")
            handler.end_headers()

        with tls_router(plain=True) as server, patch.object(Keenetic, "do_GET", deny):
            server.unreachable = {(self.peer.ip, 443), ("192.168.1.1", 443), ("192.168.1.1", 80)}
            call_command("wg_check")
            c = Connection.objects.get()
            self.assertEqual((c.status, c.wg_tls_pin), ("offline", "pending"))
            self.assertFalse(c.wg_peer.firewall_http)
            self.assertEqual(server.requests, [("/auth", None)])
            self.assertNotIn("secret-content", c.diagnostic_message)
            self.assertIn("403/0x1210", c.diagnostic_message)
            card = self.client.get(self.path, secure=True)
            self.assertContains(card, "Роутер запретил HTTP через туннель")
            self.assertNotContains(card, "Разрешить HTTP внутри WireGuard")
            self.assertContains(card, "Другие настройки доступа")
            self.assertLessEqual(len(c.diagnostic_message), Connection._meta.get_field("diagnostic_message").max_length)
            page = self.client.get(self.access, secure=True)
            data = dict(access="local", binding=page.context["local_binding"], wg_lan="192.168.1.1", wg_http="on")
            page = self.client.post(self.access, data, secure=True)
            self.assertContains(page, "403/0x1210")
            self.assertNotContains(page, "secret-content")
            self.assertEqual(server.requests, [("/auth", None)] * 2)

        # A later manual refresh should enrol the original peer once its policy permits login.
        with tls_router(plain=True) as server:
            server.unreachable = {(self.peer.ip, 443), ("192.168.1.1", 443)}
            refresh_connection(Connection.objects.get())
            c = Connection.objects.get()
            self.assertEqual((c.status, c.endpoint), ("online", f"http://{self.peer.ip}:80"))
            self.assertNotIn("0x1210", c.diagnostic_message)
            self.assertEqual(set(server.slots), {self.peer.ip})
            self.assertEqual({host for _, host in server.requests}, {self.peer.ip + ":80"})

    def test_auto_does_not_infer_http_policy_from_unrelated_403(self):
        self.create(wg_http="on")
        self.online()

        def deny(handler):
            handler.server.requests.append((handler.path, handler.headers.get("Authorization")))
            handler.send_response(403)
            handler.send_header("X-Detail", "0x12101, unrelated error")
            handler.end_headers()

        with tls_router(plain=True) as server, patch.object(Keenetic, "do_GET", deny):
            server.unreachable = {(self.peer.ip, 443)}
            refresh_connection(Connection.objects.get())
            c = Connection.objects.get()
            self.assertNotIn("0x1210", c.diagnostic_message)
            self.assertEqual(c.status, "offline")
            self.assertEqual(server.requests, [("/auth", None)])

    @override_settings(WG_LAN_SLOTS=2)
    def test_auto_policy_denial_does_not_mask_confirmed_lan_success(self):
        self.create(wg_lan="192.168.1.1", wg_http="on")
        self.online()
        normal = Keenetic.do_GET

        def handle(handler):
            if handler.headers["Host"] != self.peer.ip + ":80":
                return normal(handler)
            handler.send_response(403)
            handler.send_header("X-Detail", "0x1210, insufficient security level")
            handler.end_headers()

        with tls_router(plain=True) as server, patch.object(Keenetic, "do_GET", handle):
            server.unreachable = {(self.peer.ip, 443), ("192.168.1.1", 443)}
            call_command("wg_check")
            c = Connection.objects.get()
            self.assertEqual((c.status, c.endpoint), ("online", "http://192.168.1.1:80"))
            self.assertEqual(set(host for _, host in server.requests), {"192.168.1.1:80"})

    def test_auto_preserves_sni_assistance_on_http_policy_denial(self):
        self.create(wg_http="on")
        self.online()
        error = ssl.SSLError()
        error.reason = "TLSV1_UNRECOGNIZED_NAME"

        def deny(handler):
            handler.send_response(403)
            handler.send_header("X-Detail", "0x1210")
            handler.end_headers()

        with tls_router(plain=True), patch("panel.wg_transport.initial_tls", side_effect=error), patch.object(
                Keenetic, "do_GET", deny):
            call_command("wg_check")
        c = Connection.objects.get()
        self.assertIn("403/0x1210", c.diagnostic_message)
        self.assertIn("SNI", c.diagnostic_message)
        self.assertLessEqual(len(c.diagnostic_message), Connection._meta.get_field("diagnostic_message").max_length)
        self.assertTrue(self.client.get(self.access, secure=True).context["need_domain"])
        self.assertTrue(self.client.get(self.path, secure=True).context["pairing"])

    def test_first_login_with_link_san_does_not_need_http(self):
        self.create(wg_start="managed", wg_http="on")
        self.online()
        host = "office.netcraze.link"
        with tls_router(require_sni=True, hostname=host) as server:
            server.aliases = {ALIASES[1]}
            call_command("wg_check")
            profile = Connection.objects.get()
            self.assertEqual((profile.status, profile.endpoint), ("online", f"https://{host}:443"))
            self.assertFalse(profile.wg_peer.firewall_http)
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})
            self.assertEqual(server.requests[:5], [(p, host + ":443") for p in ["/auth", "/auth", *DIAGNOSTICS]])
            self.assertEqual({origin for _, origin in server.requests}, {host + ":443"})

    def test_strict_sni_can_reuse_unique_online_name_of_same_router_without_dns(self):
        from .wg_transport import saved_tls_name
        host = "a" * 24 + ".keenetic.io"
        self.create(wg_start="managed", wg_http="on")
        self.online()
        other = Router.objects.create(owner=self.owner, name="Другой")
        other.connections.create(method="direct", endpoint="https://other.keenetic.link",
                                 status="online", checked_at=timezone.now())
        direct = self.peer.router.connections.create(method="direct", endpoint=f"https://{host}",
                                                     status="offline", checked_at=timezone.now())
        self.assertIsNone(saved_tls_name(self.peer))
        direct.status = "online"
        direct.save()
        duplicate = self.peer.router.connections.create(method="direct", endpoint="https://other.netcraze.link",
                                                        status="online", checked_at=timezone.now())
        self.assertIsNone(saved_tls_name(self.peer))
        duplicate.delete()
        with tls_router(require_sni=True, hostname=host) as server:
            call_command("wg_check")
            profile = Connection.objects.get(wg_peer=self.peer)
            self.assertEqual((profile.status, profile.endpoint), ("online", f"https://{host}:443"))
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})
            self.assertEqual(server.names[:4], [None, *ALIASES, host])
            self.assertEqual({origin for _, origin in server.requests}, {host + ":443"})

    def test_strict_sni_denied_accepts_name_from_current_card_only(self):
        from .wg_transport import SNI_HTTP_DENIED
        self.create(wg_start="managed", wg_http="on")
        self.online()
        Connection.objects.update(status="offline", diagnostic_message=SNI_HTTP_DENIED, checked_at=timezone.now())
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, 'value="card_name"', count=1)
        self.assertNotContains(page, "Вставьте")
        self.assertContains(page, "data-certificate-file")
        self.assertContains(page, "/rci/show/acme")
        host = "a" * 24 + ".keenetic.io"
        post = {"access": "card_name", "hostname": host, "binding": page.context["pairing"]["binding"]}
        with tls_router(require_sni=True, hostname=host) as server:
            self.client.post(self.access, {**post, "binding": ""}, secure=True)
            self.client.post(self.access, {**post, "hostname": '{"acme":{}}'}, secure=True)
            self.assertFalse(server.destinations)
            self.client.post(self.access, post, secure=True)
            profile = Connection.objects.get()
            self.assertEqual((profile.status, profile.endpoint), ("online", f"https://{host}:443"))
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})
            self.assertNotContains(self.client.get(self.path, secure=True), 'value="card_name"')
            server.destinations.clear()
            self.client.post(self.access, post, secure=True)
            self.assertFalse(server.destinations)

    def test_auto_http_unknown_service_does_not_receive_a_login(self):
        self.create(wg_http="on")
        self.online()
        def unrelated(handler):
            handler.server.requests.append((handler.path, handler.headers.get("Authorization")))
            handler.send_response(302)
            handler.send_header("Location", "https://example.test/")
            handler.end_headers()

        with tls_router(plain=True) as server, patch.object(Keenetic, "do_GET", unrelated):
            server.unreachable = {(self.peer.ip, 443)}
            refresh_connection(Connection.objects.get())
            self.assertEqual(server.requests, [("/auth", None)])
            c = Connection.objects.get()
            self.assertEqual((c.status, c.endpoint, c.wg_tls_pin), ("offline", auto_endpoint(self.peer), "pending"))
            self.assertFalse(c.wg_peer.firewall_http)

    def test_discover_device_sni_then_keep_one_session_and_skip_early_ticks(self):
        self.create()
        self.online()
        host = "0123456789abcdef01234567.netcraze.io"
        with tls_router(require_sni=True, hostname=host) as server:
            server.aliases = {ALIASES[1]}
            call_command("wg_check")
            c = Connection.objects.get()
            self.assertEqual((c.endpoint, c.wg_tls_pin, c.status), (f"https://{host}:443", "", "online"))
            self.assertEqual((c.device_model, c.firmware, c.uptime_seconds), ("Hopper (KN-3811)", "5.1.9", 3660))
            self.assertEqual(server.names, [None, *ALIASES] + [host] * 5)
            self.assertEqual(server.requests, [(p, host+":443") for p in ["/auth", "/auth", *DIAGNOSTICS]])
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})
            server.names.clear()
            Connection.objects.update(checked_at=timezone.now() - timedelta(minutes=179))
            call_command("check_status")
            call_command("wg_check")
            self.assertEqual(server.names, [])
            refresh_connection(c)
            self.assertEqual(server.names, [host] * 5)
            server.names.clear()
            Connection.objects.update(checked_at=timezone.now() - timedelta(minutes=180))
            call_command("wg_check")
            call_command("wg_check")
            self.assertEqual(server.names, [host] * 5)

    def test_discovered_name_needs_a_trusted_certificate_and_successful_login(self):
        self.create()
        self.online()
        host = "a" * 24 + ".keenetic.io"
        with tls_router(require_sni=True, hostname=host) as server:
            server.aliases = {ALIASES[0]}
            untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            with patch("panel.wg_transport.ssl.create_default_context", return_value=untrusted):
                refresh_connection(self.peer.rci)
            self.assertFalse(server.requests)
            self.assertEqual(Connection.objects.get().wg_tls_pin, "pending")
            server.expected_login = {"invalid": True}
            refresh_connection(self.peer.rci)
            self.assertEqual(server.requests, [("/auth", host+":443")] * 2)
            profile = Connection.objects.get()
            self.assertEqual((profile.wg_tls_pin, profile.endpoint), ("pending", auto_endpoint(self.peer)))
            self.assertIn("401", profile.diagnostic_message)
            call_command("wg_check")
            self.assertEqual(len(server.requests), 2)

    def test_public_acme_lookup_without_login_or_redirects(self):
        from .wg_transport import initial_tls
        self.create()
        self.online()
        host = "a" * 24 + ".keenetic.io"
        requests = []

        def acme(handler):
            requests.append((handler.path, handler.headers))
            if len(requests) == 1:
                handler.send_response(302)
                handler.send_header("Location", "https://other.invalid/")
                handler.end_headers()
                return
            handler.send_response(200)
            handler.end_headers()
            handler.wfile.write(b'{"acme":{"default-domain":"aaaaaaaaaaaaaaaaaaaaaaaa.keenetic.io",'
                                b'"default-domain-certificate-valid":true}}')

        with tls_router(require_sni=True, hostname=ALIASES[0]) as server, patch.object(Keenetic, "do_GET", acme):
            with self.assertRaises(ssl.SSLError):
                initial_tls(self.peer)
            self.assertEqual(len(requests), 1)
            self.assertEqual(initial_tls(self.peer), (f"https://{host}:443", ""))
            self.assertEqual(len(requests), 2)
            for path, headers in requests:
                self.assertEqual(path, "/rci/show/acme")
                self.assertEqual(headers["Host"], ALIASES[0] + ":443")
                for header in ("Authorization", "X-NDMA-TKN", "Cookie"):
                    self.assertNotIn(header, headers)
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})

    def test_unknown_san_never_receives_credentials(self):
        self.create()
        self.online()
        with tls_router(require_sni=True, hostname="other.example.test") as server:
            server.aliases = set(ALIASES)
            refresh_connection(self.peer.rci)
            self.assertEqual(server.names, [None, *ALIASES])
            self.assertFalse(server.requests)
            self.assertEqual(Connection.objects.get().wg_tls_pin, "pending")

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
            self.assertEqual(server.requests, [(p, "10.77.0.2:443") for p in DIAGNOSTICS])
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

    def test_sni_alert_then_verified_hostname_preserves_password_and_tunnel(self):
        self.create(allow_rules="yes")
        self.online()
        c = self.peer.rci
        password = c.password
        self.owner.panels.create(router=self.peer.router, kind="router", domain=HOST)
        with tls_router(require_sni=True) as server:
            refresh_connection(c)
            self.assertEqual(c.diagnostic_message, SNI_REQUIRED)
            self.assertEqual(server.names, [None, *ALIASES])
            self.assertEqual(server.requests, [])
            page = self.client.get(self.access, secure=True)
            self.assertTrue(page.context["need_domain"])
            self.assertContains(page, f'value="{HOST}"')
            self.assertNotContains(page, "private-login")
            self.assertNotContains(page, password)
            result = self.client.post(self.access, {"access": "domain", "hostname": HOST.upper()}, secure=True)
            self.assertRedirects(result, self.path, fetch_redirect_response=False)
            self.assertEqual(server.names[3:], [HOST] * 5)
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})
            self.assertEqual(server.requests, [(p, HOST+":443") for p in ["/auth", "/auth", *DIAGNOSTICS]])
        c.refresh_from_db()
        self.assertEqual((c.endpoint, c.wg_tls_pin, c.password), (f"https://{HOST}:443", "", password))
        self.assertEqual((c.status, c.firmware), ("online", "5.1.9"))
        self.assertEqual((c.device_model, c.uptime_seconds), ("Hopper (KN-3811)", 3660))
        self.assertEqual(c.interfaces_data[0]["name"], "Home")
        self.assertTrue(c.wg_peer.firewall_enabled)
        self.assertEqual(self.peer.router.connections.count(), 1)

    def setup_pair(self):
        self.create(allow_rules="yes")
        self.online()
        self.options = dict(secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
        self.device = "0" * 24 + ".netcraze.io"
        self.assertNotContains(self.client.get(self.path + "?setup=wg", **self.options), "data-wg-pair")
        self.server = self.enterContext(tls_router(require_sni=True, hostname=self.device))
        call_command("wg_check")
        self.assertFalse(self.server.requests)
        self.server.destinations.clear()
        self.assertNotContains(self.client.get(self.path, **self.options), "data-wg-pair")
        card = self.client.get(self.path + "?setup=wg", **self.options)
        self.assertContains(card, "data-wg-pair")
        self.assertNotContains(card, self.peer.public)
        self.assertNotContains(card, self.peer.encrypted_key)
        self.assertNotContains(card, "private-login")
        data = card.context["pairing"]
        self.assertEqual(data["ip"], self.peer.ip)
        self.assertEqual(data["fingerprint"], hashlib.sha256(self.peer.public.encode()).hexdigest())
        return {"access": "pair", "binding": data["binding"], "hostname": self.device}

    def test_local_certificate_link_only_for_configured_lan_after_sni(self):
        self.create()
        with override_settings(WG_LAN_SLOTS=1, WG_LAN_IP="192.168.10.1"):
            self.assertNotContains(self.client.get(self.access, secure=True), "/rci/show/acme")
            Connection.objects.update(diagnostic_message=SNI_REQUIRED)
            page = self.client.get(self.access, secure=True)
            self.assertContains(page, 'href="http://192.168.10.1/rci/show/acme"')
            self.assertContains(page, 'rel="noopener noreferrer"')
            with override_settings(WG_LAN_IP="127.0.0.1"):
                self.assertNotContains(self.client.get(self.access, secure=True), "/rci/show/acme")

    @override_settings(WG_LAN_SLOTS=2)
    def test_two_peers_same_lan_separate_sockets_and_pins(self):
        self.create(wg_address="tls-192.168.1.1")
        self.online()
        first = self.peer
        self.data["name"] = "Second"
        self.data["wg_address"] = "tls-192.168.1.1"
        self.client.post("/routers/add/", self.data, secure=True)
        self.peer = WireGuardPeer.objects.exclude(pk=first.pk).get()
        self.online()
        first.handshake = first.checked_at = timezone.now()
        first.save()
        self.assertNotEqual(first.ip, self.peer.ip)
        for peer in (first, self.peer):
            c = Connection.objects.get(wg_peer=peer)
            with tls_router() as server:
                refresh_connection(c)
                self.assertEqual(c.status, "online")
                self.assertEqual(c.endpoint, "https://192.168.1.1:443")
                self.assertEqual(set(server.slots), {peer.ip})
                self.assertEqual(set(server.destinations), {("192.168.1.1", 443)})
                self.assertEqual(set(server.names), {None})
                self.assertEqual(c.wg_tls_pin, read_peer_pin(peer, "192.168.1.1"))
            with tls_router() as changed:
                self.assertFalse(probe_connection(c)[0])
                self.assertFalse(changed.requests)
        with override_settings(WG_LAN_SLOTS=0), patch("panel.wg_transport.device_socket") as dial:
            self.assertFalse(probe_connection(c)[0])
            self.assertIsNone(router_endpoint(c.wg_peer))
            dial.assert_not_called()

    @override_settings(WG_LAN_SLOTS=2)
    def test_local_http_requires_consent_and_no_arbitrary_destinations(self):
        for addr, consent in [("http-vpn", ""), ("http-192.168.1.1", ""), ("http-10.77.0.3", "on"),
                              ("tls-127.0.0.1", "on"), ("http-192.168.1.1:2222", "on")]:
            result = self.client.post("/routers/add/", {**self.data, "wg_address": addr, "wg_http": consent}, secure=True)
            self.assertTrue(result.context["wg_local_form"].errors)
            self.assertFalse(Router.objects.exists())
        self.hub.assert_not_called()
        self.create(wg_address="http-vpn", wg_http="on", allow_rules="yes")
        with tls_router(plain=True) as server:
            call_command("wg_check")
            self.assertFalse(server.requests)
            self.online()
            call_command("wg_check")
            c = Connection.objects.get()
            self.assertEqual(c.status, "online")
            self.assertTrue(c.wg_peer.firewall_http and c.wg_peer.firewall_enabled)
            self.assertEqual(set(server.destinations), {(self.peer.ip, 80)})
            self.assertEqual(set(server.slots), {self.peer.ip})
            self.assertContains(self.client.get(self.path, secure=True), "Открыть Keenetic")

    @override_settings(WG_LAN_SLOTS=2)
    def test_local_retry_requires_fresh_binding_and_preserves_profile_on_denial(self):
        self.create()
        self.online()
        before = self.peer.rci.password
        page = self.client.get(self.access, secure=True)
        data = dict(access="local", binding=page.context["local_binding"], wg_address="http-192.168.1.1")
        with patch("panel.wg_transport.device_socket") as dial:
            self.client.post(self.access, data, secure=True)
            data["wg_http"] = "on"
            self.client.post(self.access, {**data, "binding": "wrong"}, secure=True)
            self.client.post(self.access, {**data, "wg_address": "http-127.0.0.1"}, secure=True)
            dial.assert_not_called()

        def denied(handler):
            handler.send_response(403)
            handler.send_header("X-Detail", "0x1210")
            handler.end_headers()

        with tls_router(plain=True) as server, patch.object(Keenetic, "do_GET", denied):
            page = self.client.post(self.access, data, secure=True)
            self.assertContains(page, "403/0x1210")
            self.assertEqual(server.destinations, [("192.168.1.1", 80)])
            c = Connection.objects.get()
            self.assertEqual((c.endpoint, c.wg_tls_pin, c.password), (auto_endpoint(self.peer), "pending", before))
            self.assertFalse(c.wg_peer.firewall_http)
        with tls_router(plain=True) as server:
            response = self.client.post(self.access, data, secure=True)
            self.assertEqual(response.status_code, 302)
            c = Connection.objects.get()
            self.assertEqual((c.endpoint, c.status, c.password), ("http://192.168.1.1:80", "online", before))
            self.assertTrue(c.wg_peer.firewall_http)
            self.assertEqual(set(server.destinations), {("192.168.1.1", 80)})
            server.destinations.clear()
            self.client.post(self.access, data, secure=True)
            self.assertFalse(server.destinations)

    def test_strict_sni_paired_via_local_browser_after_config_import(self):
        post = self.setup_pair()
        result = self.client.post(self.access, post, **self.options)
        self.assertRedirects(result, self.path, fetch_redirect_response=False)
        self.assertEqual(set(self.server.destinations), {(self.peer.ip, 443)})
        self.assertEqual(self.server.requests, [(p, self.device + ":443") for p in ["/auth", "/auth", *DIAGNOSTICS]])
        c = Connection.objects.get()
        self.assertEqual((c.endpoint, c.wg_tls_pin, c.status), ("https://" + self.device + ":443", "", "online"))
        self.assertTrue(c.wg_peer.firewall_enabled)
        page = self.client.get(self.path + "?setup=wg", **self.options)
        self.assertNotContains(page, "data-wg-pair")
        self.assertContains(page, "Открыть Keenetic")
        self.assertContains(page, "Hopper (KN-3811)")
        self.server.destinations.clear()
        self.client.post(self.access, post, **self.options)
        self.assertFalse(self.server.destinations)

    def test_pair_only_current_profile_trusted_host_owner_and_device_name(self):
        post = self.setup_pair()
        for change in ({"binding": ""}, {"binding": "другое"}, {"hostname": "test.example.org"},
                       {"hostname": "https://" + self.device}, {"hostname": self.device + ":443"}):
            self.client.post(self.access, {**post, **change}, **self.options)
        self.client.post(self.access, post, secure=True)
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.post(self.access, post, **self.options).status_code, 404)
        self.client.force_login(self.owner)
        WireGuardPeer.objects.update(handshake=timezone.now() - timedelta(minutes=5))
        self.client.post(self.access, post, **self.options)
        self.online()
        Connection.objects.update(username="other")
        self.client.post(self.access, post, **self.options)
        self.assertFalse(self.server.destinations)
        self.assertEqual(Connection.objects.get().wg_tls_pin, "pending")

    def test_pair_rejects_bad_certificate_and_preserves_pending_profile(self):
        post = self.setup_pair()
        post["hostname"] = "1" * 24 + ".keenetic.io"
        self.server.aliases = {post["hostname"]}
        page = self.client.post(self.access, post, **self.options)
        self.assertContains(page, "Сертификат HTTPS")
        self.assertNotContains(page, "private-login")
        self.assertFalse(self.server.requests)
        self.assertEqual(Connection.objects.get().wg_tls_pin, "pending")

    def check_default_domain(self, suffix):
        # Synthetic device name. Never use a real router identifier or public DNS.
        host = "0123456789abcdef01234567." + suffix
        self.create()
        self.online()
        profile = self.peer.rci
        password = profile.password
        self.assertFalse(self.owner.panels.exists())
        with tls_router(require_sni=True, hostname=host) as server:
            call_command("wg_check")
            profile.refresh_from_db()
            self.assertEqual(profile.diagnostic_message, SNI_REQUIRED)
            for name in ("my.keenetic.net", "my.netcraze.net", "f" * 24 + "." + suffix):
                page = self.client.post(self.access, {"access": "domain", "hostname": name}, secure=True)
                self.assertContains(page, "Старые настройки сохранены")
                profile.refresh_from_db()
                self.assertEqual(profile.wg_tls_pin, "pending")
                self.assertEqual(profile.endpoint, auto_endpoint(self.peer))
            self.assertEqual(server.requests, [])
            self.assertEqual(server.names, [None, *ALIASES, *ALIASES, "f" * 24 + "." + suffix])
            server.names.clear()
            result = self.client.post(self.access, {"access": "domain", "hostname": host}, secure=True)
            self.assertRedirects(result, self.path, fetch_redirect_response=False)
            server.requests.clear()
            call_command("wg_check")
            self.assertFalse(server.requests)
            Connection.objects.update(checked_at=timezone.now() - timedelta(minutes=180))
            call_command("wg_check")
            self.assertIn(("/rci/show/version", host + ":443"), server.requests)
            self.assertEqual(set(server.names), {host})
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})
        profile.refresh_from_db()
        self.assertEqual((profile.status, profile.password), ("online", password))
        self.assertEqual(profile.endpoint, f"https://{host}:443")
        self.assertEqual(self.peer.router.connections.count(), 1)
        self.assertFalse(self.owner.panels.exists())

    def test_keenetic_default_domain_without_keendns(self):
        self.check_default_domain("keenetic.io")

    def test_netcraze_default_domain_without_crazedns(self):
        self.check_default_domain("netcraze.io")

    def test_rejected_login_can_be_corrected_without_losing_sni_or_saving_bad_password(self):
        self.create()
        self.online()
        c = self.peer.rci
        old_password = c.password
        data = {"access": "domain_login", "hostname": HOST, "wg_username": "operator"}
        with tls_router(require_sni=True) as server:
            server.expected_login = {"login": "operator", "password": keenetic_response(
                "operator", "test-secret", "keen", "nonce")}
            page = self.client.post(self.access, {"access": "domain", "hostname": HOST}, secure=True)
            self.assertContains(page, "Keenetic отклонил вход (HTTP 401)")
            self.assertContains(page, 'value="domain_login"')
            self.assertContains(page, 'id="id_wg_password"', count=1)
            self.assertNotContains(page, "private-login")
            self.assertNotContains(page, "входа по IP")
            self.assertEqual(len(server.requests), 2)
            page = self.client.post(self.access, data, secure=True)
            self.assertIn("wg_password", page.context["login"].errors)
            self.assertEqual(len(server.requests), 2)
            page = self.client.post(self.access, {**data, "wg_password": "not-the-password"}, secure=True)
            self.assertNotContains(page, "not-the-password")
            self.assertContains(page, f'value="{HOST}"')
            self.assertEqual(len(server.requests), 4)
            c.refresh_from_db()
            self.assertEqual((c.password, c.username, c.wg_tls_pin), (old_password, "admin", "pending"))
            response = self.client.post(self.access, {**data, "wg_password": "test-secret"}, secure=True)
            self.assertRedirects(response, self.path, fetch_redirect_response=False)
            self.assertEqual(len(server.requests), 9)
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})
            self.assertEqual(set(server.names), {HOST})
        c.refresh_from_db()
        self.assertEqual((c.endpoint, c.username, c.status), (f"https://{HOST}:443", "operator", "online"))
        self.assertEqual(decrypt_secret(c.password.removeprefix("fernet$")), "test-secret")

    def test_401_after_login_is_not_reported_as_password_refusal(self):
        self.create()
        self.online()
        with tls_router(require_sni=True) as server:
            server.reject_session = True
            page = self.client.post(self.access, {"access": "domain", "hostname": HOST}, secure=True)
            self.assertContains(page, "RCI отклонил сеанс (HTTP 401)")
            self.assertNotContains(page, 'value="domain_login"')
            self.assertEqual(len(server.requests), 3)
        self.assertEqual(Connection.objects.get().wg_tls_pin, "pending")

    def test_401_for_token_never_switches_to_password(self):
        self.create(wg_password="")
        self.online()
        self.client.post(self.path + "wg/rci/", {"scheme": "http", "port": 80, "auth_method": "token",
                         "password": "denied", "internal": "on"}, secure=True)
        with tls_router(require_sni=True) as server:
            server.reject_session = True
            page = self.client.post(self.access, {"access": "domain", "hostname": HOST}, secure=True)
            self.assertContains(page, "RCI отклонил токен (HTTP 401)")
            self.assertNotContains(page, 'value="domain_login"')
            self.assertEqual(server.requests, [("/rci/show/version", HOST+":443")])
        self.assertEqual(Connection.objects.get().auth_method, "token")

    def test_untrusted_or_invalid_hostname_keeps_pending_and_never_authenticates(self):
        self.create()
        self.online()
        c = self.peer.rci
        with tls_router() as server:
            for host in ("", "10.77.0.3", "https://router.example.test", "foo:443", "user@host.test"):
                page = self.client.post(self.access, {"access": "domain", "hostname": host}, secure=True)
                self.assertIn("hostname", page.context["domain_form"].errors)
            self.assertEqual(server.destinations, [])
            page = self.client.post(self.access, {"access": "domain", "hostname": "wrong.test"}, secure=True)
            self.assertContains(page, "Старые настройки сохранены")
            self.assertContains(page, "Сертификат HTTPS")
            self.assertEqual(server.names, ["wrong.test"])
            self.assertEqual(server.requests, [])
        c.refresh_from_db()
        self.assertEqual(c.wg_tls_pin, "pending")
        self.assertEqual(c.endpoint, auto_endpoint(self.peer))

    def test_reuse_http_with_sni_token_and_same_tunnel(self):
        self.create(wg_password="")
        self.online()
        self.client.post(self.path + "wg/rci/", {"scheme": "http", "port": 80, "auth_method": "token",
                         "password": "allowed", "internal": "on"}, secure=True)
        with tls_router(require_sni=True) as server:
            page = self.client.post(self.access, {"access": "reuse"}, secure=True)
            self.assertContains(page, SNI_REQUIRED)
            self.assertTrue(page.context["need_domain"])
            self.assertEqual(server.requests, [])
            result = self.client.post(self.access, {"access": "domain", "hostname": HOST}, secure=True)
            self.assertRedirects(result, self.path, fetch_redirect_response=False)
            self.assertEqual(server.requests, [(p, HOST+":443") for p in DIAGNOSTICS])
            self.assertFalse(Connection.objects.get().wg_peer.firewall_http)

    def test_named_flow_cannot_replace_saved_pin_or_cross_routers(self):
        self.create()
        self.online()
        self.owner.panels.create(router=self.owner.routers.create(name="Second"), kind="router", domain=HOST)
        self.assertNotContains(self.client.get(self.access, secure=True), HOST)
        Connection.objects.filter(pk=self.peer.rci.pk).update(wg_tls_pin="a"*64)
        with tls_router() as server:
            self.client.post(self.access, {"access": "domain", "hostname": HOST}, secure=True)
            self.assertEqual(server.destinations, [])
        self.assertEqual(Connection.objects.get().wg_tls_pin, "a"*64)

    def test_stale_pending_probe_does_not_replace_verified_domain_status(self):
        self.create()
        self.online()
        c = self.peer.rci
        Connection.objects.filter(pk=c.pk).update(wg_tls_pin="", endpoint=f"https://{HOST}:443",
                                                   status="online", diagnostic_message="ok")
        with tls_router(require_sni=True):
            refresh_connection(c)
        c.refresh_from_db()
        self.assertEqual((c.status, c.diagnostic_message), ("online", "ok"))
