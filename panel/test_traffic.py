import io
import json
from time import time
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from django.test import TestCase, override_settings
from django.utils import timezone

from . import traffic
from .management.commands.check_status import normalize_interfaces
from .management.commands.collect_traffic import Session, collect
from .models import Connection, Router, TrafficFrame, TrafficWatch, User, WireGuardLease, WireGuardPeer
from .secrets import encrypt_secret
from .test_wg_https import HOST, Keenetic, tls_router
from .test_wireguard import CONFIG, KEY

HOME = "Bridge::Home"
SOURCE = [{"id": "Bridge0", "name": "Home", "type": "Bridge", "state": "up", "speed": 1000}]
COMMAND = "panel.management.commands.collect_traffic"


@override_settings(**CONFIG)
class TrafficTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.router = Router.objects.create(owner=self.owner, name="Office")
        self.c = Connection.objects.create(
            router=self.router, name="Office", method="direct", endpoint=f"https://{HOST}:443",
            username="admin", password="fernet$" + encrypt_secret("test-password"), status="online",
            checked_at=timezone.now(), interfaces_data=normalize_interfaces(SOURCE))
        self.path = f"/routers/{self.router.pk}/connections/{self.c.pk}/interfaces/traffic/"

    def test_owner_only_and_period_validation(self):
        self.assertEqual(self.client.get(self.path, secure=True).status_code, 405)
        for data in ({"period": 500}, {"period": "bogus"}, {"period": 3600}, {"interface": "../bad"}):
            self.assertEqual(self.client.post(self.path, data, secure=True).status_code, 400)
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.post(self.path, secure=True).status_code, 404)
        self.assertFalse(TrafficWatch.objects.exists())

    def test_sample_scoped_by_connection_with_shared_lease_and_cascade(self):
        ts = int(time())
        other = Connection.objects.create(router=self.router, endpoint=self.c.endpoint)
        traffic.record(other, {"foreign": [45, 50]}, ts)
        traffic.record(self.c, {HOME: [100, 200]}, ts - 5)
        traffic.record(self.c, {HOME: [200, 200]}, ts)
        for period in traffic.PERIODS:
            page = self.client.post(self.path, {"period": period, "interface": HOME}, secure=True)
            self.assertEqual(page.status_code, 200)
            self.assertIn("no-store", page.headers["Cache-Control"])
            self.assertEqual(page.json()["live"], {HOME: [[ts, 100, 0, 5]]})
            self.assertNotContains(page, self.c.password)
            if period != 300:
                self.assertEqual(page.json()["history"]["peaks"], [160, 0])
        self.assertEqual(TrafficWatch.objects.count(), 1)
        self.c.delete()
        self.assertFalse(TrafficWatch.objects.exists())
        self.assertEqual(TrafficFrame.objects.get().connection, other)

    def test_endpoint_inactivity_never_causes_live_requests(self):
        self.c.status = "offline"
        self.c.save()
        self.assertFalse(self.client.post(self.path, secure=True).json()["online"])
        self.assertFalse(TrafficWatch.objects.exists())

    def test_missing_reset_and_long_gap_are_not_zero_or_spikes(self):
        frames = [(1, {HOME:[23, 45]}), (6, {HOME:[2, 55]}), (11, {}),
                  (16, {HOME:[52, 200]}), (600, {HOME:[300, 300]})]
        self.assertEqual(traffic.recent(frames, 600), {})
        self.assertFalse(any(traffic.history(frames, 600, 3600, HOME)["rows"]))
        for bad in (None, {}, {"rxbytes": 1}, {"txbytes": -1, "rxbytes": 9},
                    {"txbytes": False, "rxbytes": 8}, {"rxbytes": 2**64, "txbytes": 0}):
            self.assertIsNone(traffic.counters(bad))

    def test_intervals_split_across_bins_without_rounding_loss(self):
        frames = [(299, {HOME:[20, 10]}), (303, {HOME:[121, 61]})]
        result = traffic.history(frames, 3600, 3600, HOME)
        self.assertEqual(result["rows"][:2], [[25, 12, 1], [76, 39, 3]])
        self.assertEqual(result["peaks"], [202, 102])
        self.assertIsNone(result["rows"][2])

    def test_three_retention_tiers(self):
        for ts in [3600, 3605, 3900, 7200]:
            traffic.record(self.c, {HOME: [1, 2]}, ts)
        self.assertEqual([f.expires-f.stamp for f in self.c.traffic_frames.order_by("stamp")],
                         [30*86400+3600, 360, 86400+300, 30*86400+3600])

    def test_batch_is_bounded_and_never_uses_user_supplied_commands(self):
        self.c.interfaces_data += [{"name": "bad;name"}, {"name": "Home 2", "rci_id":"Port0"}]
        opener = Mock()
        opener.open.return_value = io.BytesIO(b'[{"stat":{"rxbytes":"3","txbytes":0}},{}]')
        self.assertEqual(traffic.sample(self.c, opener), {HOME: [3,0]})
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, self.c.endpoint+"/rci/")
        self.assertEqual(json.loads(req.data), [
            {"show": {"interface": {"name": key, "stat": {}}}} for key in ["Bridge0","Port0"]])
        opener.open.return_value = io.BytesIO(b'[{"rxbytes":1,"txbytes":2}]')
        self.assertEqual(traffic.sample(self.c, opener), {})
        opener.open.return_value = io.BytesIO(b"x" * (traffic.LIMIT + 1))
        with self.assertRaises(ValueError):
            traffic.sample(self.c, opener)

    def test_wireguard_tls_reuses_authenticated_session_and_leaves_diagnostics_alone(self):
        WireGuardLease.objects.create(router=self.router, ip="10.77.0.2")
        self.c.wg_peer = WireGuardPeer.objects.create(router=self.router, public=KEY, registered=True,
                                                        handshake=timezone.now(), checked_at=timezone.now())
        self.c.save()
        login = Keenetic.do_POST
        requests = []

        def post(handler):
            if handler.path == "/auth":
                return login(handler)
            requests.append((handler.path, handler.headers.get("Cookie")))
            handler.rfile.read(int(handler.headers["Content-Length"]))
            handler.send_response(200)
            handler.end_headers()
            handler.wfile.write(b'[{"show":{"interface":{"stat":{"rxbytes":234,"txbytes":123}}}}]')

        with tls_router(require_sni=True) as server, patch.object(Keenetic, "do_POST", post):
            session = Session()
            collect(self.c.pk, session)
            collect(self.c.pk, session)
            self.assertEqual(requests, [("/rci/", "sid=ok")]*2)
            self.assertEqual(set(server.destinations), {("10.77.0.2",443)})
            self.assertEqual(len([s for s in server.requests if s[0] == "/auth"]), 2)
            WireGuardPeer.objects.update(deleting=True)
            collect(self.c.pk, session)
            self.assertEqual(len(requests), 2)
        self.assertEqual(self.c.traffic_frames.first().counters, {HOME:[234,123]})
        current = Connection.objects.get()
        self.assertEqual((current.checked_at, current.wg_https_misses, current.interfaces_data),
                         (self.c.checked_at, 0, self.c.interfaces_data))

    def test_rejected_login_backs_off_until_profile_changes(self):
        with patch(COMMAND+".connection_opener", side_effect=HTTPError("",401,"",{},None)) as opener:
            session = Session()
            collect(self.c.pk, session)
            collect(self.c.pk, session)
            self.assertEqual(opener.call_count, 1)
            Connection.objects.update(username="changed")
            collect(self.c.pk, session)
            self.assertEqual(opener.call_count, 2)

    def test_stale_profile_discarded(self):
        def changed(*args):
            Connection.objects.update(endpoint="https://other.example.com")
            return {HOME:[1, 2]}
        with patch(COMMAND+".connection_opener"), patch(COMMAND+".sample", side_effect=changed):
            collect(self.c.pk, Session())
        self.assertFalse(TrafficFrame.objects.exists())
