"""Loopback-only checks of the standalone, read-only RCI survey."""
from contextlib import redirect_stdout
from io import StringIO
import json
from unittest.mock import patch

from django.test import TestCase, override_settings

from scripts.check_wg_acl import SurveyError, survey
from .models import Connection, Router, User, WireGuardLease, WireGuardPeer
from .secrets import encrypt_secret
from .test_wireguard import CONFIG, KEY
from .test_wg_https import HOST, Keenetic, tls_router

VPN = "10.77.0.2"
LAN = "192.168.1.1"
BASE = "/rci/"
WG = {"id": "Wireguard1", "address": VPN, "description": "private"}
IP = "show/rc/interface/Wireguard1/ip"
GROUP = {"direction": "in", "acl": "custom-list"}
RULE = {"acl": GROUP["acl"], "action": "permit", "protocol": "tcp", "source": "10.77.0.1",
        "source-mask": "255.255.255.255", "destination": LAN, "destination-mask": "255.255.255.255",
        "dst-port-operator": "eq", "destination-port": "2222", "description": "private", "index": "private"}


@override_settings(**CONFIG)
class SurveyTests(TestCase):
    def setUp(self):
        router = Router.objects.create(owner=User.objects.create_user(username="owner"), name="Роман")
        WireGuardLease.objects.create(router=router, ip=VPN)
        peer = WireGuardPeer.objects.create(router=router, public=KEY, registered=True)
        self.connection = Connection.objects.create(
            router=router, wg_peer=peer, endpoint=f"https://{HOST}:443", method="vpn",
            auth_method="token", password="fernet$" + encrypt_secret("private-token"))
        self.routes = {"show/version": {"release": "5.1.9 private"},
                       "show/interface": {"wg": WG, "other": dict(WG, id="Wireguard0", address="10.2.0.2")},
                       IP: {"access-group": [GROUP, dict(GROUP, acl="other", direction="out")]},
                       "show/rc/access-list": [RULE, dict(RULE, acl="other"), dict(RULE, action="deny"),
                                               dict(RULE, destination="0.0.0.0"), dict(RULE, protocol="udp"),
                                               dict(RULE, source="10.77.0.5"), dict(RULE, **{"source-mask": "0.0.0.0"})]}

    def run_survey(self):
        calls = []

        def answer(handler):
            calls.append(handler.path)
            result = self.routes.get(handler.path.removeprefix(BASE))
            status = 200 if result is not None else 404
            if handler.headers.get("X-NDMA-TKN") != "private-token":
                status = 401
            handler.send_response(status)
            handler.end_headers()
            handler.wfile.write(json.dumps(result).encode())

        output = StringIO()
        with tls_router() as server, patch.object(Keenetic, "do_GET", answer), redirect_stdout(output):
            survey("Роман", VPN, LAN, 2222)
            self.assertEqual(server.destinations, [(VPN, 443)] * len(calls))
            self.assertFalse(server.requests)  # No POST with token authentication.
        self.assertNotIn("private", output.getvalue())
        self.assertNotIn("custom-list", output.getvalue())
        return output.getvalue(), calls

    def test_scoped_queries_and_redaction(self):
        output, calls = self.run_survey()
        self.assertIn("5.1.9", output)
        self.assertIn("Wireguard1", output)
        self.assertIn(":2222 — 1", output)
        self.assertEqual(calls, [BASE + path for path in self.routes])

    def test_unknown_binding_is_not_assumed(self):
        del self.routes[IP]
        self.routes["access-list"] = [dict(RULE, disable=True, **{"destination-port": 2222})]
        del self.routes["show/rc/access-list"]
        output, calls = self.run_survey()
        self.assertIn("Привязка не подтверждена", output)
        self.assertIn("выключено", output)
        self.assertEqual(calls[-1], "/rci/access-list")

    def test_invalid_or_ambiguous_interface_and_rci_error(self):
        for result in ([WG, dict(WG, id="Wireguard0")], [dict(WG, id="Wireguard1/other")], []):
            self.routes["show/interface"] = result
            with self.assertRaises(SurveyError):
                self.run_survey()
        self.routes["show/interface"] = [WG]
        self.routes["show/rc/access-list"] = [{"status": "error"}]
        with self.assertRaises(SurveyError):
            self.run_survey()

    def test_http_and_wrong_peer_fail_before_auth(self):
        with patch("panel.management.commands.check_status.connection_opener") as opener:
            with self.assertRaises(SurveyError):
                survey("Роман", "10.77.0.3", LAN, 2222)
            self.connection.endpoint = f"http://{VPN}:80"
            self.connection.save()
            with self.assertRaises(SurveyError):
                survey("Роман", VPN, LAN, 2222)
            opener.assert_not_called()


class DetachedListTests(TestCase):
    def run_probe(self, scenario="normal", expected="Wireguard1"):
        # All traffic terminates on a local HTTPS test double.
        router = Router.objects.create(owner=User.objects.create_user(username="probe"), name="Lab")
        WireGuardLease.objects.create(router=router, ip=VPN)
        peer = WireGuardPeer.objects.create(router=router, public=KEY, registered=True)
        Connection.objects.create(router=router, wg_peer=peer, endpoint=f"https://{HOST}:443",
                                  method="vpn", auth_method="token", password="fernet$" + encrypt_secret("private"))
        self.commands = []
        self.rows = [RULE.copy()]
        groups = [GROUP.copy()]
        if scenario == "existing":
            self.rows.append(dict(RULE, acl="KPT0123456789AB"))
        if scenario == "disabled":
            self.rows[0]["disable"] = True
        label = "KPTABCDEF012345"
        self.add = f"access-list {label} deny tcp 192.0.2.1 255.255.255.255 198.51.100.1 255.255.255.255 port eq 65534"
        self.remove = f"no access-list {label}"
        routes = {"show/version": {"release": "5.01"}, "show/interface": [WG],
                  IP: {"access-group": groups}, "show/rc/access-list": self.rows}

        def reply(handler, result):
            handler.send_response(200)
            handler.end_headers()
            handler.wfile.write(json.dumps(result).encode())

        def read(handler):
            if scenario == "unreachable" and self.commands:
                handler.send_error(503)
            else:
                reply(handler, routes.get(handler.path.removeprefix(BASE)))

        def write(handler):
            data = json.loads(handler.rfile.read(int(handler.headers["Content-Length"])))
            command = data.get("parse")
            self.commands.append((handler.path, data))
            if scenario == "refused":
                return reply(handler, [{"status": [{"status": "error", "message": "private"}]}])
            if command == self.add:
                row = dict(RULE, acl=label, description="", action="deny", source="192.0.2.1", destination="198.51.100.1",
                           **{"destination-port": 65534})
                self.rows.append(row)
                if scenario == "mixed":
                    self.rows.append(dict(RULE, acl=label))
                if scenario == "changed":
                    row["destination"] = LAN
                if scenario == "bound":
                    groups.append({"acl": label, "direction": "out"})
                if scenario == "lost":
                    handler.close_connection = True
                    return
            elif command == self.remove and scenario != "stuck":
                self.rows.pop()
                if scenario == "drift":
                    self.rows[0]["disable"] = True
            return reply(handler, {"status": [{"status": "message"}]})

        output = StringIO()
        with (override_settings(**CONFIG), tls_router() as server, patch.object(Keenetic, "do_GET", read),
              patch.object(Keenetic, "do_POST", write), patch("scripts.check_wg_acl.time.sleep"),
              patch("scripts.check_wg_acl.secrets.token_hex", return_value="abcdef012345"), redirect_stdout(output)):
            survey("Lab", VPN, LAN, 2222, expected)
            self.assertTrue(all(dest == (VPN, 443) for dest in server.destinations))
        self.assertNotIn("private", output.getvalue())
        return output.getvalue()

    def test_round_trip(self):
        self.assertIn("создан", self.run_probe())
        self.assertEqual(self.commands, [(BASE, {"parse": self.add}), (BASE, {"parse": self.remove})])
        self.assertEqual(self.rows, [RULE])

    def test_disconnect_after_creation_is_reconciled_without_reposting(self):
        self.assertIn("неизвестно", self.run_probe("lost"))
        self.assertEqual(self.commands, [(BASE, {"parse": self.add}), (BASE, {"parse": self.remove})])
        self.assertEqual(self.rows, [RULE])

    def test_only_owned_unbound_rule_and_confirmed_peer(self):
        from django.db import transaction
        for mode, count, reason in [
            ("existing", 0, "отменена"), ("wrong", 0, "отменена"), ("disabled", 0, "отменена"),
            ("mixed", 1, "Автоудаление"), ("changed", 1, "Автоудаление"), ("bound", 1, "Автоудаление"),
            ("refused", 1, "ошибка RCI"), ("unreachable", 1, "Не повторяйте"),
            ("stuck", 2, "остался"), ("drift", 2, "изменились исходные"),
        ]:
            with self.subTest(mode=mode), transaction.atomic():
                with self.assertRaisesRegex(SurveyError, reason):
                    self.run_probe(mode, "Wireguard0" if mode == "wrong" else "Wireguard1")
                self.assertEqual(len(self.commands), count)
                transaction.set_rollback(True)
