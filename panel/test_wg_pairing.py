"""Loopback HTTP/TLS tests for server-only discovery with strict SNI."""
import base64
import io
import json
import ssl
from datetime import timedelta
from email.message import Message
from urllib.error import HTTPError
from unittest.mock import Mock, patch

from django.test import TestCase, override_settings
from django.utils import timezone

from .management.commands.check_status import refresh_connection
from .management.commands.wg_onboard import tick
from .models import Connection, Router, User, WireGuardLease, WireGuardPeer
from .secrets import encrypt_secret
from .test_wg_https import Keenetic, tls_router
from .test_wg_upgrade import NAME, router_pair
from .test_wireguard import CONFIG, KEY
from .wg_onboarding import login_lock
from .wg_pairing import finish, match
from .wg_transport import SNI_HTTP_DENIED, auto_endpoint, redirect_name


@override_settings(**CONFIG, WG_LAN_SLOTS=2, WG_LAN_IP="192.168.1.1")
class DiscoveryTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="owner")
        self.target = self.profile("10.77.0.2", KEY)
        self.ip = self.target.wg_peer.ip
        self.row = {"id": "Wireguard2", "address": self.ip, "wireguard": {"public-key": KEY}}
        self.origin = f"https://{NAME}:443"

    def profile(self, address, key, *, working=False):
        router = Router.objects.create(owner=self.owner, name=address)
        WireGuardLease.objects.create(router=router, ip=address)
        now = timezone.now()
        peer = WireGuardPeer.objects.create(router=router, public=key, registered=True,
                                             handshake=now, checked_at=now)
        return Connection.objects.create(
            router=router, wg_peer=peer, method="vpn", username="admin", auth_method="digest",
            password="fernet$" + encrypt_secret("test-" + address), wg_quick_login=True,
            wg_tls_pin="" if working else "pending", wg_auto_http=not working,
            endpoint=f"https://{NAME}:443" if working else auto_endpoint(peer),
            status="online" if working else "offline", checked_at=now - timedelta(minutes=5),
            diagnostic_message="" if working else SNI_HTTP_DENIED)

    def source(self):
        return self.profile("10.77.0.3", base64.b64encode(b"c"*32).decode(), working=True)

    def first_contact(self):
        Connection.objects.filter(pk=self.target.pk).update(
            status="unknown", diagnostic_message="", checked_at=None, wg_setup_started=timezone.now())

    def redirect_server(self, redirect_path, location):
        get = Keenetic.do_GET
        self.anonymous = []

        def redirected(handler):
            if not handler.server.plain:
                return get(handler)
            self.anonymous.append((handler.path, handler.headers))
            if handler.path == redirect_path:
                handler.send_response(302)
                handler.send_header("Location", location)
            else:
                handler.send_response(403)
                handler.send_header("X-Detail", "0x1210, insufficient security level")
            handler.end_headers()

        return patch.object(Keenetic, "do_GET", redirected)

    def test_sni_with_http_denied_uses_only_the_name_from_root(self):
        self.first_contact()
        with router_pair() as (http, tls), self.redirect_server("/", self.origin + "/never-follow?token=private"):
            tick()
            self.assertEqual([p for p, _ in self.anonymous], ["/auth", "/"])
            for _, headers in self.anonymous:
                self.assertEqual(headers["Host"], self.ip + ":80")
                for name in ("Cookie", "Authorization", "X-NDMA-TKN"):
                    self.assertNotIn(name, headers)
            self.assertEqual(set(http.destinations), {(self.ip, 80)})
            self.assertEqual(set(tls.destinations), {(self.ip, 443)})
            self.assertEqual([p for p, _ in tls.requests], [
                "/auth", "/auth", "/rci/show/version", "/rci/show/system", "/rci/show/interface"])
            self.target.refresh_from_db()
            self.assertEqual((self.target.status, self.target.endpoint), ("online", self.origin))
            self.assertFalse(self.target.wg_peer.firewall_http)

    def test_auth_redirect_can_complete_first_contact(self):
        self.first_contact()
        with router_pair() as (_, tls), self.redirect_server("/auth", f"https://{NAME}/dashboard"):
            tick()
            self.assertEqual([p for p, _ in self.anonymous], ["/auth"])
            self.assertEqual(set(tls.destinations), {(self.ip, 443)})
            self.assertNotIn("/dashboard", [p for p, _ in tls.requests])
        self.target.refresh_from_db()
        self.assertEqual((self.target.status, self.target.endpoint), ("online", self.origin))

    def test_strict_router_without_a_hint_stays_pending(self):
        self.first_contact()
        with router_pair() as (_, tls), self.redirect_server(None, None):
            tick()
            self.assertEqual([p for p, _ in self.anonymous], ["/auth", "/"])
            self.assertFalse(tls.requests)
        self.target.refresh_from_db()
        self.assertEqual(self.target.diagnostic_message, SNI_HTTP_DENIED)
        self.assertEqual((self.target.status, self.target.wg_tls_pin), ("offline", "pending"))

    def test_auth_redirect_no_follow_and_untrusted_certificate_no_login(self):
        self.first_contact()
        with router_pair() as (_, tls), self.redirect_server("/auth", f"https://{NAME}/dashboard"), patch(
                "panel.wg_transport.ssl.create_default_context", return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)):
            tick()
            self.assertEqual([p for p, _ in self.anonymous], ["/auth"])
            self.assertEqual(tls.names[-1], NAME)
            self.assertFalse(tls.requests)
        self.target.refresh_from_db()
        self.assertEqual(self.target.wg_tls_pin, "pending")

    def test_http_opt_out_never_probes_root_or_auth(self):
        self.first_contact()
        Connection.objects.update(wg_auto_http=False)
        with router_pair() as (http, tls):
            tick()
            self.assertFalse(http.destinations or tls.requests)

    def test_unsafe_or_ambiguous_locations(self):
        def read(*locations):
            headers = Message()
            for location in locations:
                headers["Location"] = location
            return redirect_name(HTTPError("http://router/auth", 302, "", headers, None))
        self.assertEqual(read("https://Home.Keenetic.link/"), "home.keenetic.link")
        self.assertIsNone(read(self.origin, self.origin))
        for value in ("//" + NAME, "http://" + NAME, "https://evil@" + NAME,
                      self.origin + "@other.test", self.origin + "/bad\\path",
                      "https://" + NAME + ".outside.invalid", "https://" + NAME + ":444",
                      "https://192.168.1.1", "https://a.b.keenetic.link", "https://ho\nme.keenetic.link"):
            self.assertIsNone(read(value), value)

    def test_known_router_auto_pairs_with_no_http_or_second_source_login(self):
        source = self.source()
        original = Keenetic.do_GET

        def get(handler):
            if handler.path != "/rci/show/interface":
                return original(handler)
            handler.server.requests.append((handler.path, handler.headers["Host"]))
            handler.send_response(200)
            handler.end_headers()
            handler.wfile.write(json.dumps([self.row]).encode())

        with tls_router(require_sni=True, hostname=NAME) as server, patch.object(Keenetic, "do_GET", get):
            refresh_connection(source)
            self.assertEqual(server.destinations, [(source.wg_peer.ip, 443)]*5 + [(self.ip, 443)]*5)
            self.assertEqual(server.slots, [source.wg_peer.ip]*5 + [self.ip]*5)
            self.assertEqual(set(server.names), {NAME})
        stored = Connection.objects.get(pk=self.target.pk)
        self.assertEqual((stored.status, stored.endpoint, stored.password),
                         ("online", self.origin, self.target.password))
        self.assertNotIn(KEY, json.dumps(source.interfaces_data))
        self.assertNotIn(KEY, json.dumps(stored.interfaces_data))

    def test_ip_alone_does_not_match_and_detail_must_confirm_interface(self):
        source = self.source()
        opener = Mock()
        item = {"id": "Wireguard2", "address": self.ip}
        for detail in ({}, dict(self.row, address="10.77.0.4"), dict(self.row, id="Wireguard0"),
                       dict(self.row, wireguard={"public-key": source.wg_peer.public})):
            opener.open.return_value = io.BytesIO(json.dumps(detail).encode())
            self.assertIsNone(match(source, [item], opener))
        opener.open.return_value = io.BytesIO(json.dumps(self.row).encode())
        self.assertEqual(match(source, [item], opener), self.target)
        opener.open.assert_called_with(self.origin + "/rci/show/interface/Wireguard2", timeout=3)

    def test_owner_ambiguity_and_stale_state_guards(self):
        source = self.source()
        opener = Mock()
        for data in ([self.row, self.row], [self.row, dict(self.row, address="10.77.0.4")],
                     [dict(self.row, address="192.168.1.1")], [dict(self.row, address="garbage")], [dict(self.row, id="Wireguard0/other")],
                     [dict(self.row, wireguard={"public-key": source.wg_peer.public})]):
            self.assertIsNone(match(source, data, opener))
        opener.open.assert_not_called()
        target = match(source, [self.row], opener)
        self.assertEqual(target, self.target)
        refresh = Mock()
        with login_lock(target.wg_peer_id):
            finish(source, target, refresh)
        Connection.objects.filter(pk=target.pk).update(diagnostic_message="401")
        finish(source, target, refresh)
        refresh.assert_not_called()
        Connection.objects.filter(pk=target.pk).update(diagnostic_message=SNI_HTTP_DENIED)
        Router.objects.filter(pk=target.router_id).update(owner=User.objects.create_user(username="other"))
        self.assertIsNone(match(source, [self.row], opener))
        finish(source, target, refresh)
        refresh.assert_not_called()
