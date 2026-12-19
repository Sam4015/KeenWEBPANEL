import asyncio
import errno
import socket
import ssl
from datetime import timedelta
from threading import Event
from unittest.mock import patch

from aiohttp import web
from aiohttp.test_utils import TestServer
from django.core.management import call_command
from django.test import TestCase, TransactionTestCase, override_settings
from django.utils import timezone

from .models import Connection, LocalApp, Router, User, WireGuardLease, WireGuardPeer
from .test_wireguard import CONFIG, KEY
from .wg_health import refresh_apps
from .wg_proxy import ProbeResult, probe


def create_peer(owner, ip="10.77.0.2", public=KEY):
    router = Router.objects.create(owner=owner, name="Lab")
    WireGuardLease.objects.create(router=router, ip=ip)
    return WireGuardPeer.objects.create(router=router, public=public, registered=True, encrypted_key="secret-key")


@override_settings(**CONFIG, WG_LAN_SLOTS=4)
class HealthTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.peer = create_peer(self.owner)
        self.app = LocalApp.objects.create(peer=self.peer, scheme="http", name="AWG Manager", port=2222,
                                           lan_ip="192.168.1.1", encrypted_credentials="secret-login")
        self.path = f"/routers/{self.peer.router_id}/"
        self.status_url = self.path + "wg/apps/status/"

    def test_owner_scoped_read_only_poll(self):
        other = create_peer(User.objects.create_user(username="other"), "10.77.0.3", "other")
        other.apps.create(name="foreign", scheme="http", port=2000)
        self.app.status, self.app.checked_at = "offline", timezone.now()
        self.app.check_message = "HTTP 503"
        self.app.save()
        with patch("panel.wg_views.enqueue_checks") as enqueue:
            for path in (self.status_url, "/panels/apps/status/"):
                response = self.client.get(path, secure=True)
                self.assertIn("no-store", response.headers["Cache-Control"])
                rows = response.json()["apps"]
                self.assertEqual(len(rows), 1)
                self.assertEqual(set(rows[0]), {"id", "status", "label", "checked", "message"})
                self.assertEqual(rows[0]["label"], "Недоступно")
                self.assertEqual(rows[0]["message"], "HTTP 503")
                self.assertEqual(rows[0]["checked"], timezone.localtime(self.app.checked_at).strftime("%d.%m.%Y %H:%M:%S"))
                self.assertNotContains(response, "secret")
                self.assertEqual(self.client.post(path, secure=True).status_code, 405)
            self.assertEqual(self.client.get(f"/routers/{other.router_id}/wg/apps/status/", secure=True).status_code, 404)
            for path in (self.path, "/panels/"):
                response = self.client.get(path, secure=True)
                self.assertContains(response, "data-app-status-url")
                self.assertContains(response, "HTTP 503")
            self.client.logout()
            self.assertEqual(self.client.get(self.status_url, secure=True).status_code, 302)
            enqueue.assert_not_called()

    def test_wireguard_check_even_on_rci_failure_and_no_cross_router_access(self):
        rci = Connection.objects.create(wg_peer=self.peer, router=self.peer.router, method="vpn", name="WG")
        direct = Connection.objects.create(router=self.peer.router, method="direct", name="Direct")
        url = lambda c: self.path + f"connections/{c.pk}/check/"
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, "Проверить сейчас", count=1)
        self.assertContains(page, "data-check-url=", count=2)
        with patch("panel.wg_views.enqueue_checks") as enqueue, patch(
                "panel.urls.refresh_connection", side_effect=OSError()) as refresh:
            self.assertEqual(self.client.post(url(rci), secure=True).status_code, 302)
            enqueue.assert_called_once_with(self.peer.pk)
            self.assertEqual(self.client.post(url(direct), secure=True).status_code, 302)
            self.assertEqual(refresh.call_count, 2)
            self.client.force_login(User.objects.create_user(username="other"))
            self.assertEqual(self.client.post(url(rci), secure=True).status_code, 404)
            self.assertEqual(enqueue.call_count, 1)

    def test_save_queues_only_after_commit_and_resets_error(self):
        self.app.check_message = "old error"
        self.app.save()
        with patch("panel.wg_views.enqueue_checks") as enqueue:
            with self.captureOnCommitCallbacks(execute=True):
                response = self.client.post(self.path + f"wg/apps/{self.app.pk}/",
                                            dict(name="App", scheme="http", port=4040), secure=True)
                self.assertEqual(response.status_code, 302)
                enqueue.assert_not_called()
            enqueue.assert_called_once_with(self.peer.pk, self.app.pk)
            self.app.refresh_from_db()
            self.assertFalse(self.app.check_message)
            with self.captureOnCommitCallbacks(execute=True):
                self.client.post(self.path + "wg/apps/add/", dict(name="Bad", scheme="http", port=99999), secure=True)
            self.assertEqual(enqueue.call_count, 1)

    def test_timer_and_retry_clear_error_without_rechecking_other_peer(self):
        second = self.peer.apps.create(name="Second", scheme="https", port=5000)
        unrelated = create_peer(self.owner, "10.77.0.3", "other").apps.create(name="Third", scheme="http", port=2000)
        with patch("panel.wg_proxy.probe", return_value=ProbeResult(False, "HTTP 502")) as fake:
            call_command("wg_check")
            self.assertEqual(fake.await_count, 3)
            fake.return_value = ProbeResult(True)
            refresh_apps(self.peer.pk)
            self.assertEqual(fake.await_count, 5)
        for app in (second, self.app):
            app.refresh_from_db()
            self.assertEqual((app.status, app.check_message, app.check_started_at), ("online", "", None))
            self.assertIsNotNone(app.checked_at)
        unrelated.refresh_from_db()
        self.assertEqual((unrelated.status, unrelated.check_message), ("offline", "HTTP 502"))

    def test_stale_result_cannot_replace_newer_check(self):
        def changed_before_result(apps):
            self.peer.apps.update(check_started_at=None, checked_at=timezone.now(), status="online")
            async def done():
                return [(ProbeResult(False, "stale"), timezone.now())]
            return done()

        with patch("panel.wg_health.check_apps", new=changed_before_result):
            refresh_apps(self.peer.pk)
        self.app.refresh_from_db()
        self.assertEqual(self.app.status, "online")
        self.assertFalse(self.app.check_message)

    def test_status_while_check_running_and_after_interrupted_worker(self):
        self.peer.apps.update(check_started_at=timezone.now())
        self.assertContains(self.client.get(self.path, secure=True), "Проверяем…")
        self.peer.apps.update(check_started_at=timezone.now() - timedelta(minutes=5))
        self.assertContains(self.client.get(self.path, secure=True), "Ожидает проверки")

    async def test_safe_timeout_connection_and_tls_errors(self):
        for exc, message in [(asyncio.TimeoutError(), "6 секунд"), (ConnectionRefusedError(errno.ECONNREFUSED, "secret"), "отклонено"),
                             (ssl.SSLCertVerificationError("secret"), "сертификат"), (ssl.SSLError("secret"), "TLS"),
                             (OSError(errno.ENETUNREACH, "secret"), "маршрут")]:
            with patch("panel.wg_proxy.client", side_effect=exc):
                result = await probe(self.app)
                self.assertFalse(result.online)
                self.assertIn(message, result.message)
                self.assertNotIn("secret", result.message)
        with patch("panel.wg_proxy.client") as client:
            self.app.peer.enabled = False
            self.assertIn("отключён", (await probe(self.app)).message)
            client.assert_not_called()

    async def test_real_http_codes_no_password_and_no_redirects(self):
        received = []
        async def service(req):
            received.append((req.path, req.headers.get("Authorization"), req.headers.get("Cookie")))
            return web.Response(status=code, headers={"Location": "/other"}, text="secret")

        server = web.Application()
        server.router.add_route("*", "/{path:.*}", service)
        async with TestServer(server) as local:
            class Dial(socket.socket):
                def connect(inner, dest):
                    self.assertEqual(dest, ("192.168.1.1", 2222))
                    super().connect((local.host, local.port))

            with patch("panel.wg_proxy.device_socket", side_effect=lambda ip: Dial()):
                for code in (200, 302, 401, 403, 404, 503):
                    result = await probe(self.app)
                    self.assertEqual(result.online, code in (200, 302, 401, 403))
                    if code >= 400:
                        self.assertIn(str(code), result.message)
                    self.assertNotIn("secret", result.message)
        self.assertEqual(received, [("/", None, None)] * 6)


@override_settings(**CONFIG)
class BackgroundTests(TransactionTestCase):
    def test_background_save_does_not_wait_for_socket(self):
        owner = User.objects.create_user(username="worker")
        self.client.force_login(owner)
        peer = create_peer(owner)
        started, release = Event(), Event()
        async def slow(app):
            started.set()
            release.wait(4)
            return ProbeResult(True)

        from .wg_health import _workers
        submit = _workers.submit
        futures = []

        def capture(fn, *args):
            futures.append(submit(fn, *args))
            return futures[-1]

        with patch("panel.wg_proxy.probe", side_effect=slow), patch.object(_workers, "submit", new=capture):
            try:
                response = self.client.post(f"/routers/{peer.router_id}/wg/apps/add/",
                                            dict(name="App", port=2200, scheme="http"), secure=True)
                self.assertEqual(response.status_code, 302)
                self.assertTrue(started.wait(2))
                self.assertFalse(futures[0].done())
            finally:
                release.set()
                for future in futures:
                    future.result(timeout=5)
        app = peer.apps.get()
        self.assertEqual(app.status, "online")
        self.assertIsNotNone(app.checked_at)
