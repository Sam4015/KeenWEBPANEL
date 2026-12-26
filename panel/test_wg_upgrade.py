"""Two real loopback listeners behind one simulated WireGuard device."""
import json
import socket
import ssl
import uuid
from contextlib import contextmanager
from datetime import timedelta
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase, override_settings
from django.utils import timezone

from .management.commands.check_status import refresh_connection
from .models import Connection, ProxyGrant, Router, User, WireGuardLease, WireGuardPeer
from .secrets import encrypt_secret
from .test_wg_https import Keenetic, tls_router
from .test_wireguard import CONFIG, KEY
from .wg_transport import auto_endpoint, read_peer_pin
from .wg_upgrade import promote

NAME = "a" * 24 + ".netcraze.io"
ACME = {"default-domain": NAME, "default-domain-certificate-valid": True}


@contextmanager
def router_pair(acme=ACME, *, require_sni=True, hostname=NAME, direct=False):
    original = Keenetic.do_GET

    def get(handler):
        if handler.path != "/rci/show/acme":
            return original(handler)
        if handler.headers.get("Cookie") != "sid=ok" or not handler.server.plain:
            handler.send_error(403)
            return
        handler.server.requests.append((handler.path, handler.headers["Host"]))
        handler.send_response(200)
        handler.end_headers()
        handler.wfile.write(json.dumps(acme if direct else {"acme": acme}).encode())

    with tls_router(plain=True) as http, tls_router(require_sni=require_sni, hostname=hostname) as tls:
        class Dial(socket.socket):
            def __init__(self, peer_ip):
                super().__init__()
                self.peer_ip = peer_ip

            def connect(self, address):
                listener = {80: http, 443: tls}[address[1]]
                listener.destinations.append(address)
                listener.slots.append(self.peer_ip)
                super().connect(listener.server_address)

        with patch("panel.wg_transport.device_socket", Dial), patch.object(Keenetic, "do_GET", get):
            yield http, tls


@override_settings(**CONFIG, WG_LAN_SLOTS=2, WG_LAN_IP="192.168.1.1")
class UpgradeTests(TestCase):
    def setUp(self):
        owner = User.objects.create_user(username="owner")
        self.client.force_login(owner)
        router = Router.objects.create(owner=owner, name="Office")
        self.peer = WireGuardPeer.objects.create(router=router, public=KEY, registered=True,
                                                 handshake=timezone.now(), checked_at=timezone.now(), firewall_http=True)
        WireGuardLease.objects.create(router=router, ip="10.77.0.3")
        self.http = f"http://{self.peer.ip}:80"
        self.c = Connection.objects.create(
            router=router, wg_peer=self.peer, method="vpn", username="admin", auth_method="digest",
            password="fernet$" + encrypt_secret("test-password"), endpoint=self.http, status="online",
            checked_at=timezone.now() - timedelta(minutes=181))
        self.path = f"/routers/{router.pk}/wg/access/"

    def test_access_overview_after_pause_is_read_only_until_manual_check(self):
        previous = timezone.now()
        Connection.objects.update(wg_https_misses=3, wg_https_last_try=previous)
        with patch("panel.wg_transport.device_socket") as dial:
            page = self.client.get(self.path, secure=True)
            self.assertContains(page, 'Проверить HTTPS вручную', count=1)
            self.assertContains(page, 'Изменить настройки', count=1)
            for hidden in ('id="id_wg_password"', 'name="binding"', 'name="hostname"', 'Удалить доступ RCI'):
                self.assertNotContains(page, hidden)
            for editor, field in (("address", "binding"), ("login", "wg_password"), ("name", "hostname")):
                page = self.client.get(self.path + "?edit=" + editor, secure=True)
                self.assertContains(page, f'id="id_{field}"' if editor == "login" else f'name="{field}"')
                self.assertNotContains(page, 'name="check_https"')
                self.assertNotContains(page, self.c.password)
            dial.assert_not_called()
        self.c.refresh_from_db()
        self.assertEqual((self.c.wg_https_misses, self.c.wg_https_last_try), (3, previous))

    def test_access_shows_only_relevant_repair_and_guards_unavailable_editors(self):
        from .management.commands.check_status import WG_LOGIN_REFUSED
        Connection.objects.update(status="offline", diagnostic_message=WG_LOGIN_REFUSED)
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, 'id="id_wg_password"')
        self.assertNotContains(page, 'name="check_https"')
        pin = "b" * 64
        Connection.objects.update(status="online", diagnostic_message="", endpoint=auto_endpoint(self.peer),
                                  wg_tls_pin=pin)
        for query in ("", "?edit=name", "?edit=address"):
            page = self.client.get(self.path + query, secure=True)
            self.assertContains(page, 'HTTPS через WireGuard')
            self.assertNotContains(page, pin)
            self.assertNotContains(page, 'name="check_https"')
            self.assertNotContains(page, 'name="hostname"')
            self.assertNotContains(page, 'name="binding"')
        Connection.objects.update(status="offline", diagnostic_message="Сертификат HTTPS изменился")
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, pin)
        self.assertContains(page, 'value="inspect"')
        self.assertNotContains(page, 'id="id_wg_password"')

    def test_strict_sni_after_first_http_login(self):
        self.c.endpoint = auto_endpoint(self.peer)
        self.c.wg_tls_pin = "pending"
        self.c.wg_auto_http = self.c.wg_quick_login = True
        self.c.checked_at = None
        self.c.save()
        self.peer.firewall_http = False
        self.peer.save()
        with router_pair() as (http, tls):
            call_command("wg_check")
            self.assertIn(("/rci/show/acme", self.peer.ip + ":80"), http.requests)
            self.assertEqual({host for _, host in tls.requests}, {NAME + ":443"})
            self.assertEqual(set(http.slots + tls.slots), {self.peer.ip})
            self.assertEqual(set(tls.destinations), {(self.peer.ip, 443)})
        c = Connection.objects.get()
        self.assertEqual((c.endpoint, c.status, c.wg_tls_pin), (f"https://{NAME}:443", "online", ""))
        self.assertTrue(c.wg_quick_login)
        self.assertFalse(c.wg_auto_http or c.wg_peer.firewall_http)

    def test_due_upgrade_preserves_auto_login_and_revokes_only_router_session(self):
        app = self.peer.apps.create(name="Keenetic", scheme="http", port=80, login_mode="router_auto")
        other = self.peer.apps.create(name="AWG", scheme="http", port=2222)
        for obj in (app, other):
            ProxyGrant.objects.create(app=obj, session_id=self.client.session.session_key, host_id=uuid.uuid4(),
                                      expires=timezone.now() + timedelta(minutes=5))
        self.peer.firewall_enabled = True
        self.peer.firewall_checked_at = timezone.now()
        self.peer.save()
        with router_pair(), patch("panel.management.commands.wg_check.refresh_apps"):
            call_command("wg_check")
        app.refresh_from_db()
        self.assertEqual((app.scheme, app.port, app.login_mode), ("https", 443, "router_auto"))
        self.assertIsNone(app.peer.firewall_checked_at)
        self.assertEqual(ProxyGrant.objects.get().app_id, other.pk)
        self.assertEqual(Connection.objects.get().password, self.c.password)

    def test_no_upgrade_checks_for_existing_https_by_name_or_pin(self):
        with router_pair(require_sni=False) as (http, tls), patch("panel.wg_upgrade.verified_https") as upgrade:
            for endpoint, pin in [(f"https://{NAME}:443", ""), (auto_endpoint(self.peer), read_peer_pin(self.peer))]:
                self.c.endpoint, self.c.wg_tls_pin = endpoint, pin
                self.c.checked_at = timezone.now() - timedelta(minutes=181)
                self.c.save()
                call_command("wg_check")
                self.c.refresh_from_db()
                self.assertEqual((self.c.endpoint, self.c.wg_tls_pin, self.c.status), (endpoint, pin, "online"))
            upgrade.assert_not_called()
            self.assertFalse(http.destinations)
            self.assertFalse(any(path.endswith("acme") for path, _ in tls.requests))

    def test_timer_skips_fresh_http_until_180_minutes_then_pins_ip(self):
        with router_pair({}, require_sni=False) as (http, tls):
            Connection.objects.update(checked_at=timezone.now() - timedelta(minutes=179))
            call_command("wg_check")
            self.assertFalse(http.destinations or tls.destinations)
            Connection.objects.update(checked_at=timezone.now() - timedelta(minutes=180))
            call_command("wg_check")
            self.c.refresh_from_db()
            self.assertEqual(self.c.endpoint, auto_endpoint(self.peer))
            self.assertEqual(self.c.wg_tls_pin, read_peer_pin(self.peer))

    def test_rejected_cert_or_login_keeps_http_and_shortcut(self):
        app = self.peer.apps.create(name="Keenetic", scheme="http", port=80, login_mode="router_auto")
        with router_pair() as (http, tls):
            with patch("panel.wg_transport.ssl.create_default_context",
                       return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)):
                refresh_connection(self.c)
            self.assertFalse(tls.requests)
            self.assertEqual(self.c.wg_https_misses, 1)
            tls.expected_login = {"invalid": True}
            refresh_connection(self.c, manual_https=True)
            self.assertTrue(tls.requests)
        app.refresh_from_db()
        self.c.refresh_from_db()
        self.assertEqual((self.c.status, self.c.endpoint, app.port, app.login_mode),
                         ("online", self.http, 80, "router_auto"))
        self.assertTrue(self.c.wg_peer.firewall_http)

    def test_stale_settings_and_conflicting_app_block_upgrade(self):
        with router_pair(), patch("panel.wg_upgrade.promote", side_effect=promote) as save:
            self.peer.apps.create(name="Other", scheme="https", port=443)
            refresh_connection(self.c)
            self.assertEqual(Connection.objects.get().endpoint, self.http)
            self.peer.apps.all().delete()
            def concurrent(connection, candidate):
                Connection.objects.update(username="changed")
                return promote(connection, candidate)
            save.side_effect = concurrent
            refresh_connection(self.c, manual_https=True)
            self.assertEqual(save.call_count, 2)
            self.assertEqual(Connection.objects.get().endpoint, self.http)
            self.assertTrue(WireGuardPeer.objects.get().firewall_http)

    def test_wrong_name_is_not_dialed_and_lan_stays_on_its_own_ip(self):
        with router_pair({**ACME, "default-domain": "outsider.invalid"}) as (http, tls):
            refresh_connection(self.c)
            self.assertNotIn("outsider.invalid", tls.names)
            self.assertFalse(tls.requests)
            self.assertEqual(self.c.endpoint, self.http)
        self.c.wg_https_last_try = None
        self.c.endpoint = "http://192.168.1.1:80"
        self.c.save()
        with router_pair(require_sni=False) as (http, tls):
            refresh_connection(self.c)
            self.assertEqual(self.c.endpoint, "https://192.168.1.1:443")
            self.assertEqual({ip for ip, _ in tls.destinations + http.destinations}, {"192.168.1.1"})
            self.assertEqual(set(tls.slots + http.slots), {self.peer.ip})

    def test_access_setup_for_tunnel_only_and_opt_out(self):
        self.c.delete()
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, 'name="wg_http" autocomplete="off" checked')
        for extra in ({"wg_http": "on"}, {}):
            result = self.client.post(self.path, dict(access="password", wg_username="admin",
                                                      wg_password="example", **extra), secure=True)
            self.assertEqual(result.status_code, 302)
            self.assertEqual(Connection.objects.get().wg_auto_http, bool(extra))
            Connection.objects.all().delete()

    def test_manual_check_accepts_verified_ndns_name_without_default_domain(self):
        name = "office.netcraze.link"
        metadata = {"ndns-domain": name, "ndns-domain-acme": True, "ndns-domain-error": False}
        with router_pair(metadata, hostname=name) as (http, tls), patch("panel.wg_views.enqueue_checks"):
            from django.urls import reverse
            url = reverse("connection_check", args=[self.c.router_id, self.c.pk])
            self.assertEqual(self.client.post(url, secure=True).status_code, 302)
            self.assertEqual(Connection.objects.get().endpoint, f"https://{name}:443")
            self.assertEqual(set(tls.destinations), {(self.peer.ip, 443)})

    def test_no_extra_calls_on_incorrect_password_or_custom_port(self):
        with router_pair() as (http, tls):
            http.expected_login = {"wrong": True}
            refresh_connection(self.c)
            self.assertFalse(any(path.endswith("acme") for path, _ in http.requests))
            self.assertFalse(tls.destinations)
            self.assertEqual(self.c.endpoint, self.http)
            self.c.endpoint = f"http://{self.peer.ip}:8080"
            from .wg_upgrade import verified_https
            with patch("panel.wg_upgrade.certificate_name") as lookup:
                self.assertIsNone(verified_https(self.c, {"opener": object()}, just_tried_tls=False))
                lookup.assert_not_called()

    def test_three_misses_persist_but_regular_rci_continues(self):
        start = timezone.now()
        with router_pair({}) as (http, tls), patch("panel.wg_upgrade.initial_tls", side_effect=TimeoutError) as attempt:
            for index in range(4):
                now = start + timedelta(minutes=180 * index)
                WireGuardPeer.objects.update(handshake=now, checked_at=now)
                with patch("django.utils.timezone.now", return_value=now):
                    call_command("wg_check")
                    self.c.refresh_from_db()
                    self.assertEqual(self.c.checked_at, now)
                    self.assertEqual((self.c.endpoint, self.c.status), (self.http, "online"))
                    self.assertEqual(self.c.wg_https_misses, min(index + 1, 3))
                    self.assertEqual(attempt.call_count, min(index + 1, 3))
                    self.assertEqual(self.c.wg_https_paused, index >= 2)
                if index == 0:
                    with patch("django.utils.timezone.now", return_value=now + timedelta(minutes=179)):
                        call_command("wg_check")
                        self.assertEqual(attempt.call_count, 1)
            refresh_connection(self.c)
            self.assertEqual(sum(path.endswith("acme") for path, _ in http.requests), 3)
            self.assertEqual(attempt.call_count, 3)
            self.assertFalse(tls.destinations)

    def test_overlapping_refreshes_share_one_interval(self):
        from .wg_upgrade import claim_attempt
        stale = Connection.objects.get()
        now = timezone.now()
        self.assertTrue(claim_attempt(self.c, now))
        self.assertFalse(claim_attempt(stale, now))
        self.c.refresh_from_db()
        self.assertFalse(claim_attempt(self.c, now + timedelta(minutes=179)))
        self.assertTrue(claim_attempt(self.c, now + timedelta(minutes=180)))

    def test_manual_check_after_pause_reports_timeout_then_accepts_direct_acme(self):
        from django.urls import reverse
        url = reverse("connection_check", args=[self.c.router_id, self.c.pk])
        previous = timezone.now()
        Connection.objects.update(wg_https_misses=3, wg_https_last_try=previous)
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, "Автопроверка HTTPS остановлена")
        self.assertContains(page, 'name="check_https"')
        with patch("panel.wg_views.enqueue_checks"), router_pair({}), patch(
                "panel.wg_upgrade.initial_tls", side_effect=TimeoutError):
            page = self.client.post(url, {"check_https": "1"}, secure=True, follow=True)
            self.assertContains(page, "Истекло время ожидания HTTPS на порту 443")
            self.assertContains(page, "Сохранён HTTP через WireGuard")
            self.assertNotContains(page, "время работы обновлены")
        self.c.refresh_from_db()
        self.assertEqual((self.c.endpoint, self.c.wg_https_misses, self.c.wg_https_last_try), (self.http, 3, previous))
        with patch("panel.wg_views.enqueue_checks"), router_pair(direct=True) as (http, tls):
            page = self.client.post(url, {"check_https": "1"}, secure=True, follow=True)
            self.assertContains(page, "переведено на HTTPS через WireGuard")
            self.assertEqual(set(tls.destinations), {(self.peer.ip, 443)})
            with patch("panel.urls.refresh_connection") as probe:
                self.client.post(url, {"check_https": "1"}, secure=True)
                probe.assert_not_called()
        self.c.refresh_from_db()
        self.assertEqual((self.c.endpoint, self.c.wg_https_misses, self.c.wg_https_last_try),
                         (f"https://{NAME}:443", 0, None))

    def test_login_refusal_and_offline_do_not_count_as_missing_certificates(self):
        with router_pair(direct=True) as (http, tls):
            tls.expected_login = {"invalid": True}
            refresh_connection(self.c)
            self.c.refresh_from_db()
            self.assertEqual((self.c.endpoint, self.c.wg_https_misses), (self.http, 0))
            http.expected_login = {"invalid": True}
            refresh_connection(self.c)
            self.c.refresh_from_db()
            self.assertEqual((self.c.status, self.c.wg_https_misses), ("offline", 0))
