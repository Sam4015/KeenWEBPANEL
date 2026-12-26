"""A stateful router double behind the real TLS, authentication and RCI layers."""
from contextlib import redirect_stdout
from io import StringIO
from datetime import timedelta
import socket
from http.server import ThreadingHTTPServer
from threading import Thread
from django.utils import timezone
from .models import ProxyGrant
import json
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase, override_settings

from .models import Connection, LocalApp, Router, User, WireGuardLease, WireGuardPeer
from .secrets import encrypt_secret
from .test_acl_survey import GROUP, LAN, RULE, VPN, WG
from .test_wg_https import HOST, Keenetic, tls_router
from .test_wireguard import CONFIG, KEY
from .wg_firewall import peer_lock, sync_firewalls
from .wireguard import change, HubError


@override_settings(**CONFIG, WG_LAN_SLOTS=2)
class FirewallTests(TestCase):
    def setUp(self):
        owner = User.objects.create_user(username="owner")
        self.client.force_login(owner)
        router = Router.objects.create(owner=owner, name="Lab")
        WireGuardLease.objects.create(router=router, ip=VPN)
        self.peer = WireGuardPeer.objects.create(router=router, public=KEY, registered=True)
        self.rci = Connection.objects.create(
            router=router, wg_peer=self.peer, endpoint=f"https://{HOST}:443", method="vpn",
            auth_method="token", password="fernet$" + encrypt_secret("private-token"))
        self.path = f"/routers/{router.pk}/wg/"
        self.rows, self.groups = [RULE.copy()], [GROUP.copy()]
        self.empty_acl = []
        self.config = {"Wireguard1": {"ip": {"access-group": self.groups}}, "Bridge0": {}}
        self.devices = [WG, {"id": "Bridge0", "address": LAN}]
        self.ip_config = {"http": {"port": 80, "ssl": {"port": 443}}}
        self.redirects = []
        self.commands = []
        self.failure = ""
        self.server = self.enterContext(tls_router())
        from .wg_transport import device_socket
        self.enterContext(patch("panel.wg_transport.device_socket", lambda peer_ip: device_socket()))

        def reply(handler, result):
            handler.send_response(200)
            handler.end_headers()
            handler.wfile.write(json.dumps(result).encode())

        def get(handler):
            if handler.headers.get("X-NDMA-TKN") != "private-token" or self.failure == "offline":
                return handler.send_error(403)
            reply(handler, {"/rci/show/rc/ip": self.ip_config, "/rci/show/upnp/redirect": self.redirects,
                            "/rci/show/interface": self.devices, "/rci/show/rc/interface": self.config,
                            "/rci/show/rc/interface/Wireguard1/ip": self.config["Wireguard1"].get("ip", {}),
                            "/rci/show/rc/access-list": self.rows or self.empty_acl}[handler.path])

        def post(handler):
            if handler.path != "/rci/" or handler.headers.get("X-NDMA-TKN") != "private-token":
                return handler.send_error(403)
            command = json.loads(handler.rfile.read(int(handler.headers["Content-Length"])))["parse"]
            self.commands.append(command)
            if self.failure == "denied":
                return reply(handler, [{"status": [{"status": "error", "message": "private-token"}]}])
            match command.split():
                case ["access-list", acl, "permit" | "deny" as action, "tcp", src, sm, dst, dm, "port", "eq", port]:
                    self.rows.append(dict(RULE, acl=acl, action=action, description="", source=src, destination=dst,
                                          **{"source-mask": sm, "destination-mask": dm, "destination-port": port}))
                case ["interface", "Wireguard1", "ip", "access-group", acl, "in"]:
                    self.groups.append(dict(GROUP, acl=acl))
                case ["no", "interface", "Wireguard1", "ip", "access-group", acl, "in"]:
                    self.groups.remove(dict(GROUP, acl=acl))
                case ["interface", name, "ip", "access-group", acl, "in"]:
                    self.config[name]["ip"]["access-group"].append(dict(GROUP, acl=acl))
                case ["no", "interface", name, "ip", "access-group", acl, "in"]:
                    self.config[name]["ip"]["access-group"].remove(dict(GROUP, acl=acl))
                case ["no", "access-list", acl]:
                    self.rows[:] = [row for row in self.rows if row["acl"] != acl]
                case _:
                    return handler.send_error(400)
            if self.failure == "renew":
                self.devices[-1]["address"] = "203.0.113.42"
                self.failure = ""
            if self.failure == "lost":
                handler.close_connection = True
                return
            if self.failure == "disconnect":
                self.failure = "offline"
            reply(handler, [{"status": "ok"}])

        self.enterContext(patch.object(Keenetic, "do_GET", get))
        self.enterContext(patch.object(Keenetic, "do_POST", post))

    def toggle(self, on=True):
        action = "firewall-on" if on else "firewall-off"
        response = self.client.post(self.path + action + "/", {"confirm": action}, secure=True)
        self.assertEqual(response.status_code, 302)
        self.peer.refresh_from_db()

    def app(self, port=2000, scheme="http", address=LAN):
        return LocalApp.objects.create(peer=self.peer, name="Example", scheme=scheme, port=port, lan_ip=address)

    def sync(self):
        sync_firewalls()
        self.peer.refresh_from_db()
        self.assertNotIn("private-token", self.peer.firewall_message)
        return self.peer.firewall_message

    def test_saved_https_then_confirm_link_and_revoke_only_owned_rule(self):
        self.rci.delete()
        router = self.peer.router
        router.connections.create(name="Home", method="direct", endpoint=f"https://{HOST}",
                                  auth_method="token", password="private-token")
        link = router.owner.panels.create(router=router, kind="extra", name="HydraRoute", domain="go.example.org")
        page = self.client.get(f"/routers/{router.pk}/", secure=True)
        self.assertNotContains(page, "private-token")
        selection = page.context["rci_sources"][0]["value"]
        self.client.post(self.path + "reuse-rci/", {"rci_source": selection, "allow_rules": "yes"}, secure=True)
        self.sync()
        self.assertTrue(self.peer.firewall_enabled)
        self.assertFalse(self.commands)
        self.assertFalse(self.server.destinations)
        url = self.path + f"apps/add/?from_link={link.pk}"
        form = self.client.get(url, secure=True).context["form"]
        self.assertEqual(form.initial["port"], 2000)
        data = dict(name="HydraRoute", lan_ip=LAN, scheme="http", port="2000", login_mode="manual")
        response = self.client.post(url, data, secure=True)
        self.assertContains(response, "Подтвердите адрес")
        self.assertFalse(self.peer.apps.exists())
        response = self.client.post(url, dict(data, confirm_target="yes"), secure=True)
        self.assertEqual(response.status_code, 302)
        self.sync()
        permit = self.peer.permits.get()
        self.assertEqual((permit.source, permit.destination, permit.port), ("10.77.0.1", LAN, 2000))
        self.assertEqual(len(self.commands), 2)
        self.assertEqual(set(self.server.destinations), {(VPN, 443)})
        app = self.peer.apps.get()
        self.client.post(f"{self.path}apps/{app.pk}/delete/", {"confirm": "delete"}, secure=True)
        self.sync()
        self.assertFalse(self.peer.permits.exists())
        self.assertEqual((self.rows, self.groups), ([RULE], [GROUP]))
        link.refresh_from_db()
        link.router = Router.objects.create(owner=router.owner, name="Another")
        link.save()
        self.assertEqual(self.client.get(url, secure=True).status_code, 404)

    def test_discovered_home_application_needs_current_rci_confirmation(self):
        from .management.commands.check_status import normalize_interfaces
        home = "192.168.42.254"
        self.devices[1]["address"] = home + "/24"
        self.rci.interfaces_data = normalize_interfaces(self.devices)
        self.rci.save(update_fields=["interfaces_data"])
        self.app(2222, address=home)
        self.toggle()
        self.sync()
        self.assertEqual(self.peer.permits.get().destination, home)
        self.devices[1]["address"] = "192.168.42.253"
        self.sync()
        self.assertFalse(self.peer.permits.exists())

    def test_read_only_app_diagnostic_does_not_disclose_config_or_modify_rules(self):
        from scripts.diagnose_wg_app import diagnose
        from .wg_proxy import ProbeResult

        self.config["Other"] = {"ip": False, "password": "do-not-print"}
        self.app(2222)
        out = StringIO()
        with redirect_stdout(out), patch("panel.wg_proxy.probe", return_value=ProbeResult(True)):
            diagnose("Lab", 2222)
        self.assertIn("ip/bool", out.getvalue())
        self.assertIn("Wireguard1", out.getvalue())
        for secret in ("do-not-print", "private", GROUP["acl"], LAN, VPN):
            self.assertNotIn(secret, out.getvalue())
        self.assertFalse(self.commands)
        self.assertFalse(self.peer.permits.exists())

    def test_client_removal_handles_offline_router_and_does_not_remove_manual_rules(self):
        self.config["PPPoE0"] = {"ip": {"access-group": [dict(GROUP, acl="isp")]},
                                 "ipv6": {"access-group": [dict(GROUP, acl="isp6")]}}
        self.config["Bridge1"] = {"ip": {"access-group": [dict(GROUP, acl="guest")]}}
        self.rows.extend([dict(RULE, acl="isp", action="deny"), dict(RULE, acl="guest")])
        original = json.dumps([self.config, self.rows], sort_keys=True)
        self.toggle()
        app = self.app(2222)  # manual
        self.app(2000)
        self.app(9980)
        self.sync()
        router = self.peer.router
        self.assertEqual(self.peer.permits.count(), 2)
        ProxyGrant.objects.create(app=app, session_id=self.client.session.session_key,
                                  host_id="a"*32, digest="b"*64, expires=timezone.now()+timedelta(minutes=1))
        self.failure = "offline"
        path = f"/routers/{router.pk}/"
        def immediate(task, *args):
            task(*args)

        with patch("panel.wg_health.enqueue", side_effect=immediate) as enqueue, self.captureOnCommitCallbacks(execute=True):
            self.client.post(path + "delete/", {"confirm": "delete-client"}, secure=True)
        enqueue.assert_called_once()
        self.peer.refresh_from_db()
        self.assertTrue(self.peer.deleting)
        self.assertFalse(self.peer.firewall_enabled)
        self.assertFalse(ProxyGrant.objects.exists())
        self.assertFalse(self.peer.apps.exists())
        self.assertTrue(Connection.objects.filter(wg_peer=self.peer).exists())
        self.assertEqual(self.peer.permits.count(), 2)
        self.assertContains(self.client.get(path, secure=True), "Удаляем клиента")
        self.toggle()
        self.assertFalse(self.peer.firewall_enabled)
        self.failure = ""
        with patch("panel.wireguard.reconcile", return_value={"public":KEY, "stats":{}}) as hub:
            sync_firewalls()
            hub.assert_called_once_with([])
        self.assertEqual(json.dumps([self.config, self.rows], sort_keys=True), original)
        self.assertFalse(any("security-level" in cmd or "ipv6" in cmd for cmd in self.commands))
        self.assertFalse(Router.objects.exists())
        self.assertFalse(WireGuardPeer.objects.exists())
        self.assertFalse(Connection.objects.exists())
        self.assertTrue(User.objects.filter(pk=router.owner_id).exists())

    def test_delete_stops_on_modified_rule(self):
        self.toggle()
        self.app()
        self.sync()
        self.rows[-1]["description"] = "manual edit"
        self.client.post(f"/routers/{self.peer.router_id}/delete/", {"confirm":"delete-client"}, secure=True)
        self.assertIn("изменены", self.sync())
        self.assertTrue(self.peer.deleting)
        self.assertEqual(len(self.commands), 2)
        self.assertTrue(self.peer.permits.exists())

    def test_auto_https_create_and_revoke_with_empty_router_and_isolated_slot(self):
        from .wg_transport import auto_endpoint, read_peer_pin

        self.peer.checked_at = self.peer.handshake = timezone.now()
        self.peer.save()
        self.rci.endpoint = auto_endpoint(self.peer)
        self.rci.wg_tls_pin = read_peer_pin(self.peer)
        self.rci.save()
        self.rows.clear()
        self.groups.clear()
        self.empty_acl = {}
        self.app(2222)
        self.toggle()
        self.sync()
        self.assertTrue(self.peer.permits.get().attached)
        self.assertEqual(len(self.commands), 2)
        pin = self.rci.wg_tls_pin
        self.rci.wg_tls_pin = "0"*64
        self.rci.save()
        self.toggle(False)
        self.sync()
        self.assertEqual(len(self.commands), 2)
        self.assertTrue(self.peer.permits.exists())
        self.rci.wg_tls_pin = pin
        self.rci.save()
        self.sync()
        self.assertFalse(self.peer.permits.exists())
        self.assertEqual(len(self.commands), 4)
        self.assertEqual(set(self.server.destinations), {(VPN, 443)})
        self.assertEqual(set(self.server.names), {None})

    def test_local_https_rci_manages_only_selected_peer(self):
        from .wg_transport import read_peer_pin
        self.peer.checked_at = self.peer.handshake = timezone.now()
        self.peer.save()
        self.rci.endpoint = f"https://{LAN}:443"
        self.rci.wg_tls_pin = read_peer_pin(self.peer, LAN)
        self.rci.save()
        self.toggle()
        self.app(2000)
        self.sync()
        permit = self.peer.permits.get()
        self.assertTrue(permit.attached)
        self.assertEqual(permit.device, "Wireguard1")
        self.toggle(False)
        self.sync()
        self.assertFalse(self.peer.permits.exists())
        self.assertEqual(set(self.server.destinations), {(LAN, 443)})
        self.assertEqual(set(self.server.names), {None})

    def test_explicit_internal_http_is_pinned_and_can_manage_rules(self):
        self.toggle()
        self.app(2000)
        data = {"scheme":"http", "port":80, "auth_method":"token", "password":"private-token"}
        rejected = self.client.post(self.path + "rci/", data, secure=True)
        self.assertIn("internal", rejected.context["form"].errors)
        self.assertEqual(self.client.post(self.path + "rci/", {**data,"internal":"on"}, secure=True).status_code, 302)
        self.peer.refresh_from_db()
        self.assertTrue(self.peer.firewall_http)
        self.assertEqual(self.peer.rci.endpoint, f"http://{VPN}:80")
        self.rci.refresh_from_db()
        self.guarded(http_only=True)
        # No proxy, hostname lookup or TLS fallback. Replace only the final dial.
        with patch("socket.getfqdn", return_value="localhost"), ThreadingHTTPServer(("127.0.0.1",0), Keenetic) as server:
            seen = []
            class Dial(socket.socket):
                def connect(sock, address):
                    seen.append(address)
                    super().connect(server.server_address)
            thread = Thread(target=server.serve_forever,args=(0.02,),daemon=True)
            thread.start()
            try:
                with patch("panel.wg_transport.device_socket",return_value=None) as dial:
                    dial.side_effect = lambda ip: Dial()
                    self.assertIn("Запрет HTTP подтверждён", self.sync())
                    self.assertEqual(self.peer.wan_denies.get().port, 80)
                    self.assertTrue(self.peer.permits.get().attached)
                    self.toggle(False)
                    self.sync()
                    self.assertFalse(self.peer.permits.exists())
                    self.assertEqual(set(seen), {(VPN,80)})
            finally:
                server.shutdown()
                thread.join()

    def test_reconcile_after_post_before_probe_and_no_two_minute_rci_poll(self):
        self.toggle()
        def execute(task, peer_id, update_addresses):
            self.assertFalse(update_addresses)
            task(peer_id, update_addresses)

        with patch("panel.wg_views.enqueue", side_effect=execute), patch("panel.wg_views.refresh_apps") as health:
            with self.captureOnCommitCallbacks(execute=True):
                response = self.client.post(self.path + "apps/add/", {
                    "name": "Example", "port": "2000", "scheme": "http", "lan_ip": LAN,
                    "login_mode": "manual"}, secure=True)
                self.assertEqual(response.status_code, 302)
                health.assert_not_called()
            self.assertTrue(self.peer.permits.get().attached)
            health.assert_called_once_with(self.peer.pk)
            self.server.destinations.clear()
            with patch("panel.management.commands.wg_check.refresh_apps"):
                call_command("wg_check")
                self.assertFalse(self.server.destinations)
                WireGuardPeer.objects.update(firewall_checked_at=timezone.now() - timedelta(minutes=180))
                call_command("wg_check")
                self.assertTrue(self.server.destinations)
            self.failure = "offline"
            with self.captureOnCommitCallbacks(execute=True):
                app = self.peer.apps.get()
                self.client.post(self.path + f"apps/{app.pk}/delete/", {"confirm": "delete"}, secure=True)
            self.assertTrue(self.peer.permits.exists())
            self.failure = ""
            call_command("wg_check")
            self.assertFalse(self.peer.permits.exists())

    def guarded(self, device="PPPoE0", *, http_only=False):
        self.peer.wan_guard = True
        self.peer.wan_http_only = http_only
        self.peer.checked_at = self.peer.handshake = timezone.now()
        self.peer.save()
        self.rci.status = "online"
        self.rci.save()
        self.devices.append({"id": device, "address": "203.0.113.8", "global": True,
                             "state": "up", "security-level": "public", "connected": True})
        self.config[device] = {"ip": {"access-group": []}}
        self.toggle()

    def test_http_only_preserves_https_and_updates_wan_lease(self):
        self.guarded(http_only=True)
        self.ip_config["http"]["port"] = "8080"
        self.redirects = [{"protocol": "tcp", "port": 443}]
        self.app(443, "https", address="")
        self.assertIn("Запрет HTTP подтверждён", self.sync())
        self.assertEqual(self.peer.permits.get().port, 443)
        self.assertEqual(self.peer.wan_denies.get().port, 8080)
        self.commands.clear()
        self.assertIn("TCP 8080", self.sync())
        self.assertFalse(self.commands)
        self.devices[-1]["address"] = "203.0.113.42"
        self.assertIn("TCP 8080", self.sync())
        self.assertEqual(self.peer.wan_denies.get().destination, "203.0.113.42")
        self.assertEqual(len(self.commands), 4)
        self.toggle(False)
        self.sync()
        self.assertFalse(self.peer.permits.exists())
        self.assertEqual([r["destination-port"] for r in self.rows[1:]], ["8080"])

    def test_http_only_validates_both_ports_and_preserves_manual_rules(self):
        self.guarded(http_only=True)
        for port, tls_port in ((80, 8443), (443, 443), (8080, 0)):
            self.ip_config["http"] = {"port": port, "ssl": {"port": tls_port}}
            self.assertIn("не подтверждена", self.sync())
        self.ip_config["http"] = {"port": 80, "ssl": {"port": 443}}
        self.redirects = [{"protocol": "tcp", "port": 80}]
        self.assertIn("переадресации", self.sync())
        self.redirects = []
        self.config["PPPoE0"]["ip"]["access-group"].append(dict(GROUP))
        self.assertIn("другие входящие", self.sync())
        self.assertFalse(self.commands)

    def test_legacy_managed_tunnel_can_opt_in_once_without_reissue(self):
        self.guarded()
        self.peer.wan_guard = False
        self.peer.save()
        self.sync()
        self.assertFalse(self.commands)
        card = self.path.split("wg/")[0] + "?setup=wg"
        self.assertContains(self.client.get(card, secure=True), "Закрыть HTTP из интернета")
        url = self.path + "guard-http/"
        self.assertEqual(self.client.post(url, secure=True).status_code, 400)
        response = self.client.post(url, {"confirm": "guard-http"}, secure=True)
        self.assertEqual(response.status_code, 302)
        self.assertIn("Запрет HTTP подтверждён", self.sync())
        self.assertEqual(self.peer.public, KEY)
        self.assertEqual(self.peer.wan_denies.get().port, 80)
        self.assertNotContains(self.client.get(card, secure=True), "Закрыть HTTP из интернета")
        self.assertEqual(self.client.post(url, {"confirm": "guard-http"}, secure=True).status_code, 400)

    def test_opt_in_cannot_weaken_dual_guard_or_enable_firewall(self):
        self.guarded()
        url = self.path + "guard-http/"
        self.assertEqual(self.client.post(url, {"confirm": "guard-http"}, secure=True).status_code, 400)
        self.assertIn("TCP 80, 443", self.sync())
        self.assertFalse(self.peer.wan_http_only)
        self.toggle(False)
        self.assertEqual(self.client.post(url, {"confirm": "guard-http"}, secure=True).status_code, 400)
        self.peer.refresh_from_db()
        self.assertFalse(self.peer.firewall_enabled)

    def test_wan_without_apps_and_rerun_after_disconnect(self):
        self.guarded()
        self.redirects = {"entry": [{"protocol": "tcp", "port": 33941, "to-port": 33941},
                                    {"protocol": "udp", "port": 80}]}
        self.failure = "disconnect"
        self.assertIn("не подтверждена", self.sync())
        self.assertEqual(len(self.commands), 1)
        self.failure = "lost"
        self.assertIn("Правила запрета подтверждены", self.sync())
        self.assertEqual(len(self.commands), 4)
        self.assertEqual(self.peer.wan_denies.filter(attached=True).count(), 2)
        for rule in self.peer.wan_denies.all():
            self.assertIn(f"access-list {rule.label} deny tcp 0.0.0.0 0.0.0.0 203.0.113.8 255.255.255.255 port eq {rule.port}", self.commands)
            self.assertIn(f"interface PPPoE0 ip access-group {rule.label} in", self.commands)
        self.assertFalse(self.peer.permits.exists())
        self.assertIn("TCP 80, 443", self.sync())
        self.assertEqual(len(self.commands), 4)
        self.assertEqual(self.groups, [GROUP])
        self.assertEqual(set(self.server.destinations), {(VPN, 443)})
        self.assertContains(self.client.get(self.path.split("wg/")[0] + "?setup=wg", secure=True), "WAN IPv4")

    def test_wan_dhcp_new_address_and_custom_ports(self):
        self.guarded("GigabitEthernet0/Vlan2")
        self.ip_config["http"] = {"port": "8080", "ssl": {"port": 443}}
        self.assertIn("TCP 443, 8080", self.sync())
        self.commands.clear()
        self.devices[-1]["address"] = "203.0.113.42"
        self.assertIn("Правила запрета подтверждены", self.sync())
        self.assertEqual(len(self.commands), 8)
        self.assertTrue(all(cmd.startswith("no ") for cmd in self.commands[4:]))
        self.assertEqual({row["destination"] for row in self.rows[1:]}, {"203.0.113.42"})
        self.assertEqual(self.peer.wan_denies.count(), 2)
        self.assertEqual(self.rows[0], RULE)

    def test_wan_conflict_or_unknown_data_never_guessed(self):
        self.guarded()
        original = self.devices[-1]
        for extra in ({"id": "Bridge0"}, {"id": "Wireguard2"}, {"id": "PPPoE0\nno interface Home"},
                      {"security-level": "private"}, {"address": LAN}, {"connected": False},
                      {"global": False}, {"address": "10.77.0.7"}):
            self.devices[-1] = {**original, **extra}
            self.assertIn("не подтверждена", self.sync())
        self.devices[-1] = original
        for cfg in ({}, {"http": {"port": 0}}, {"http": {"ssl": {"port": 8443}}},
                    {"http": {"port": 80}, "static": [{"protocol": "tcp", "port": "443"}]}):
            self.ip_config = cfg
            self.assertIn("не подтверждена", self.sync())
        self.ip_config = {"http": {"port": 80}}
        for redirects in ({"unknown": True}, [{"protocol": "tcp", "port": 5000, "to-port": 80}]):
            self.redirects = redirects
            self.assertIn("переадресации", self.sync())
        self.redirects = []
        self.config["PPPoE0"]["ip"]["access-group"].append(dict(GROUP))
        self.assertIn("другие входящие", self.sync())
        self.assertFalse(self.commands)
        self.assertFalse(self.peer.wan_denies.exists())

    def test_wan_rule_drift_and_deletion_preserve_denies(self):
        self.guarded()
        self.app(2000)
        self.sync()
        self.assertEqual(len(self.commands), 6)
        self.assertEqual(self.peer.permits.count(), 1)
        self.rows[-1]["description"] = "manual edit"
        self.assertIn("не подтверждена", self.sync())
        self.assertEqual(len(self.commands), 6)
        self.toggle(False)
        self.sync()
        self.assertEqual(len(self.commands), 8)
        self.assertFalse(self.peer.permits.exists())
        self.assertEqual(len(self.config["PPPoE0"]["ip"]["access-group"]), 2)
        self.peer.deleting = True
        self.peer.save()
        with patch("panel.wireguard.reconcile", return_value={"public": KEY, "stats": {}}):
            sync_firewalls()
        self.assertFalse(WireGuardPeer.objects.exists())
        self.assertEqual(len(self.commands), 8)
        self.assertEqual([r["action"] for r in self.rows], ["permit", "deny", "deny"])

    def test_wan_lease_changes_before_binding(self):
        self.guarded()
        self.failure = "renew"
        self.assertIn("не подтверждена", self.sync())
        self.assertEqual(len(self.commands), 1)
        self.assertFalse(self.config["PPPoE0"]["ip"]["access-group"])
        self.assertIn("Правила запрета подтверждены", self.sync())
        self.assertEqual(self.peer.wan_denies.filter(attached=True).count(), 2)
        self.assertEqual({row["destination"] for row in self.rows[1:]}, {"203.0.113.42"})

    def test_wan_two_providers_manual_refresh_and_periodic_check(self):
        self.guarded()
        self.devices.append(dict(self.devices[-1], id="GigabitEthernet1", address="198.51.100.11"))
        self.config["GigabitEthernet1"] = {"ip": {"access-group": []}}
        path = f"/routers/{self.peer.router_id}/connections/{self.rci.pk}/check/"
        with (patch("panel.urls.refresh_connection", return_value=self.rci),
              patch("panel.wg_views.enqueue_checks"), patch("panel.wg_health.enqueue") as queued,
              self.captureOnCommitCallbacks(execute=True)):
            self.client.post(path, secure=True)
        queued.assert_called_once_with(sync_firewalls, self.peer.pk)
        self.assertIn("Правила запрета подтверждены", self.sync())
        self.assertEqual(self.peer.wan_denies.filter(attached=True).count(), 4)
        self.assertEqual(len(self.commands), 8)
        self.server.destinations.clear()
        sync_firewalls(due_before=timezone.now() - timedelta(minutes=180))
        self.assertFalse(self.server.destinations)
        self.sync()
        self.assertEqual(len(self.commands), 8)
        for group in ("GigabitEthernet1", "PPPoE0"):
            self.assertEqual(len(self.config[group]["ip"]["access-group"]), 2)

    def test_wan_requires_permission_online_tunnel_and_rci(self):
        self.guarded()
        self.rci.status = "offline"
        self.rci.save()
        self.sync()
        self.rci.status = "online"
        self.rci.save()
        self.peer.handshake = None
        self.peer.save()
        self.sync()
        self.peer.handshake = timezone.now()
        self.peer.save()
        self.toggle(False)
        self.sync()
        self.assertFalse(self.commands)
        self.assertFalse(self.server.destinations)

    def test_wg_management_permit_does_not_restrict_wan_or_modify_home(self):
        wan = {"ip": {"access-group": [{"direction": "in", "acl": "isp"}]}}
        self.config["PPPoE0"] = wan
        self.devices.append({"id": "PPPoE0", "address": "203.0.113.9"})
        self.rows.append(dict(RULE, acl="isp", destination="203.0.113.9", **{"destination-port": "80"}))
        original = json.dumps([self.config, self.rows], sort_keys=True)
        self.toggle()
        self.assertIn("Нет приложений", self.sync())
        self.assertFalse(self.commands)
        shortcut = self.app(port=80, address="")
        self.sync()
        permit = self.peer.permits.get()
        self.assertEqual(self.commands, [
            f"access-list {permit.label} permit tcp 10.77.0.1 255.255.255.255 {VPN} 255.255.255.255 port eq 80",
            f"interface Wireguard1 ip access-group {permit.label} in"])
        self.assertEqual(self.config["PPPoE0"]["ip"]["access-group"], [{"direction": "in", "acl": "isp"}])
        shortcut.delete()
        self.sync()
        self.assertEqual(json.dumps([self.config, self.rows], sort_keys=True), original)

    def test_manual_wg_management_denies_block_permits_even_with_wan_allow(self):
        self.config["GigabitEthernet0/Vlan2"] = {"ip": {"access-group": dict(GROUP, acl="wan")}}
        for port in (80, 443):
            self.app(port=port, scheme="https" if port == 443 else "http", address="")
            rule = dict(RULE, destination=VPN, **{"destination-port": str(port)})
            self.rows.extend([dict(rule, acl="wan"), dict(rule, action="deny")])
        self.toggle()
        self.assertIn("конфликт", self.sync())
        self.assertFalse(self.commands)
        self.assertFalse(self.peer.permits.exists())

    def test_existing_future_ports_shared_permissions_and_revoke(self):
        manual = self.app(2222)
        first = self.app()
        self.sync()
        self.assertFalse(self.server.destinations)
        self.toggle()
        with patch("panel.management.commands.wg_check.refresh_connection"), patch(
                "panel.management.commands.wg_check.refresh_apps"):
            call_command("wg_check")
        permit = self.peer.permits.get()
        self.assertTrue(permit.fingerprint)
        name = permit.label
        self.assertEqual(self.commands, [
            f"access-list {name} permit tcp 10.77.0.1 255.255.255.255 {LAN} 255.255.255.255 port eq 2000",
            f"interface Wireguard1 ip access-group {name} in"])
        self.assertIn("ручное правило", self.sync())
        self.assertTrue(self.server.destinations)
        self.assertEqual(set(self.server.destinations), {(VPN, 443)})
        other = self.app(2000, "https")
        manual.delete()
        first.delete()
        self.sync()
        self.assertEqual(len(self.commands), 2)
        self.app(65535, address="")
        self.sync()
        self.assertIn(f"{VPN} 255.255.255.255 port eq 65535", self.commands[2])
        self.client.post(f"{self.path}apps/{other.pk}/delete/", {"confirm": "delete"}, secure=True)
        self.sync()
        self.assertEqual(self.commands[4:], [f"no interface Wireguard1 ip access-group {name} in",
                                             f"no access-list {name}"])
        self.toggle(False)
        self.assertIn("Отзыв подтверждён", self.sync())
        self.assertFalse(self.peer.permits.exists())
        self.assertEqual((self.rows, self.groups), ([RULE], [GROUP]))

    def test_first_and_last_permission_with_keenetic_empty_object(self):
        # KeeneticOS 5.1.10 returns {} before the first and after the last rule.
        self.empty_acl = {}
        self.rows.clear()
        self.groups.clear()
        self.toggle()
        awg = self.app(2222)
        self.assertIn("Привязано правил панели — 1", self.sync())
        rule = self.peer.permits.get()
        self.assertTrue(rule.attached)
        self.assertEqual(self.commands, [
            f"access-list {rule.label} permit tcp 10.77.0.1 255.255.255.255 {LAN} 255.255.255.255 port eq 2222",
            f"interface Wireguard1 ip access-group {rule.label} in"])
        self.sync()
        self.assertEqual(len(self.commands), 2)
        awg.delete()
        self.sync()
        self.assertEqual(self.commands[2:], [
            f"no interface Wireguard1 ip access-group {rule.label} in", f"no access-list {rule.label}"])
        self.assertFalse(self.peer.permits.exists())
        self.assertFalse(self.groups or self.rows)

    def test_reject_ambiguous_acl_snapshot_even_on_other_interface(self):
        self.rows.clear()
        self.toggle()
        self.app(2222)
        self.empty_acl = {}
        self.sync()  # Active group but no ACL entries
        self.groups.clear()
        self.config["Bridge0"] = {"ip": {"access-group": [dict(GROUP, direction="out")]}}
        self.sync()
        self.config["Bridge0"] = {}
        for malformed in ({"acl": []}, {"status": "error"}, None, [None]):
            self.empty_acl = malformed
            self.sync()
        self.assertFalse(self.commands)
        self.assertFalse(self.peer.permits.exists())

    def test_empty_configuration_reboot_and_port_change(self):
        self.rows.clear()
        self.groups.clear()
        self.toggle()
        app = self.app(4444)
        self.sync()
        self.rows.clear()
        self.groups.clear()
        self.sync()
        self.assertEqual(len(self.commands), 4)
        self.assertEqual(self.commands[0:2], self.commands[2:4])
        self.client.post(f"{self.path}apps/{app.pk}/", dict(
            name="Other", port=8080, scheme="http", lan_ip=LAN), secure=True)
        self.sync()
        self.assertTrue(self.commands[4].startswith("no interface "))
        self.assertEqual(self.peer.permits.get().port, 8080)
        self.assertEqual(len(self.rows), 1)

    def test_conflicts_and_unrelated_traffic(self):
        self.toggle()
        self.app()
        self.app(2001)
        self.rows.extend([dict(RULE, action="deny", **{"destination-port": "2000"}),
                          dict(RULE, action="deny", protocol="udp")])
        self.assertIn("конфликт", self.sync())
        self.assertEqual(self.peer.permits.get().port, 2001)
        self.rows.append(dict(RULE, action="deny", source="0.0.0.0",
                              **{"source-mask": "0.0.0.0", "dst-port-operator": "range"}))
        self.assertIn("конфликт", self.sync())
        self.assertFalse(self.peer.permits.exists())

    def test_unrelated_app_and_explicit_unbind(self):
        self.toggle()
        self.app(1050, address="192.168.10.1")
        self.app(5555)
        self.assertIn("не подтверждён", self.sync())
        self.assertEqual(self.peer.permits.get().port, 5555)
        self.groups.pop()
        self.assertIn("Привязка снята", self.sync())
        self.assertEqual(len(self.commands), 2)
        self.toggle(False)
        self.sync()
        self.assertEqual(self.rows, [RULE])

    def test_protect_modified_and_rebound_lists(self):
        self.toggle()
        self.app()
        self.sync()
        permit = self.peer.permits.get()
        self.toggle(False)
        self.config["Bridge0"]["ip"] = {"access-group": dict(GROUP, acl=permit.label)}
        self.assertIn("изменены", self.sync())
        self.config["Bridge0"].clear()
        self.rows.append(self.rows[1].copy())
        self.assertIn("изменены", self.sync())
        self.rows.pop()
        self.rows[1]["description"] = "manual"
        self.assertIn("изменены", self.sync())
        self.assertEqual(len(self.commands), 2)
        self.assertTrue(self.peer.permits.exists())

    def test_recover_after_dropped_response_and_outage(self):
        self.toggle()
        app = self.app()
        self.failure = "disconnect"
        self.sync()
        self.assertEqual(len(self.commands), 1)
        self.failure = "lost"
        self.sync()
        self.assertEqual(len(self.commands), 2)
        self.failure = "offline"
        app.delete()
        self.toggle(False)
        self.sync()
        self.assertTrue(self.peer.permits.exists())
        for operation in ("delete", "rotate"):
            with self.assertRaises(HubError):
                change(self.peer.router, operation)
        self.failure = "lost"
        self.sync()
        self.assertEqual(len(self.commands), 4)
        self.assertFalse(self.peer.permits.exists())

    def test_malformed_data_access_denial_and_lock(self):
        self.toggle()
        self.app()
        with peer_lock(VPN):
            self.sync()
        self.assertFalse(self.server.destinations)
        self.devices[0] = dict(WG, id="Wireguard0 extra")
        self.sync()
        self.devices[0] = WG
        self.devices.pop()
        self.sync()
        self.assertFalse(self.commands)
        self.app(4321, address="127.0.0.1")
        self.sync()
        self.assertFalse(self.commands)
        self.peer.apps.filter(port=4321).delete()
        self.devices.append({"id": "Bridge0", "address": LAN})
        self.failure = "denied"
        self.assertIn("не подтверждено", self.sync())
        self.assertEqual(len(self.commands), 1)
        self.assertEqual(self.groups, [GROUP])

    def test_opt_in_only_owner_https_and_confirmation(self):
        path = self.path + "firewall-on/"
        self.assertEqual(self.client.get(path, secure=True).status_code, 405)
        self.assertEqual(self.client.post(path, secure=True).status_code, 400)
        self.rci.endpoint = f"http://{VPN}:80"
        self.rci.save()
        self.toggle()
        self.assertFalse(self.peer.firewall_enabled)
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.post(path, {"confirm": "firewall-on"}, secure=True).status_code, 404)
        self.assertFalse(self.server.destinations)
