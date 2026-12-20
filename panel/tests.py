from datetime import timedelta
from pathlib import Path
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone
from urllib.error import HTTPError
from unittest.mock import ANY, Mock
from unittest.mock import patch
import hashlib
import json

from .models import Connection, PanelLink, Router
from .management.commands.check_status import (
    https_opener,
    password_opener,
    probe_connection,
    probe_firmware_update,
    probe_panel,
    probe_system,
    request_firmware_update,
    request_router_reboot,
    refresh_connection,
    normalize_interfaces,
    probe_interfaces,
    update_system_diagnostics,
)


class PanelFlowTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("admin", password="Long-safe-example-234!")
        self.client.force_login(self.user)

    @patch("panel.management.commands.check_status.build_opener")
    def test_digest_auth_opener_builds_with_password_manager(self, build_opener_mock):
        https_opener("https://router.example.com", "monitor", "example-secret")
        build_opener_mock.assert_called_once()
        handlers = build_opener_mock.call_args.args
        self.assertTrue(any(handler.__class__.__name__ == "HTTPDigestAuthHandler" for handler in handlers))

    def test_token_auth_uses_header_instead_of_url_credentials(self):
        opener = https_opener("https://router.example.com", password="example-token", auth_method="token")
        self.assertIn(("X-NDMA-TKN", "example-token"), opener.addheaders)
        self.assertFalse(any("example-token" in header for header, _ in opener.addheaders if header.lower() == "authorization"))

    @patch("panel.management.commands.check_status.build_opener")
    def test_password_auth_uses_keenetic_challenge_response(self, build_opener_mock):
        challenge_error = HTTPError(
            "https://router.example.com/auth", 401, "Unauthorized",
            {"X-NDM-Realm": "Keenetic Test", "X-NDM-Challenge": "challenge-value"}, None,
        )
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        opener = build_opener_mock.return_value
        opener.open.side_effect = [challenge_error, response]

        result = password_opener("https://router.example.com", "admin", "example-password")

        self.assertIs(result, opener)
        first_call, second_call = opener.open.call_args_list
        self.assertEqual(first_call.args, ("https://router.example.com/auth",))
        request = second_call.args[0]
        password_md5 = hashlib.md5(b"admin:Keenetic Test:example-password", usedforsecurity=False).hexdigest()
        expected_hash = hashlib.sha256(f"challenge-value{password_md5}".encode()).hexdigest()
        self.assertEqual(json.loads(request.data), {"login": "admin", "password": expected_hash})

    def test_domain_fields_save_change_and_delete_independently(self):
        cases = [
            ("example.com", "awg.example.com"),
            ("router.example.com", "awg.example.com"),
            ("router.example.com", ""),
            ("", "awg.example.com"),
            ("", ""),
        ]
        for router, extra in cases:
            response = self.client.post("/panels/edit/", {"router": router, "extra": extra}, secure=True)
            self.assertEqual(response.status_code, 302)
            self.assertEqual(response["Location"], "/panels/")
            expected = {key: value for key, value in {"router": router, "extra": extra}.items() if value}
            self.assertEqual(dict(PanelLink.objects.values_list("kind", "domain")), expected)

    def test_domain_validation_rejects_url_components(self):
        for invalid in ("https://example.com", "example.com/path", "example.com:443", "user@example.com", "-bad.example"):
            response = self.client.post("/panels/edit/", {"router": invalid, "extra": ""}, secure=True)
            self.assertEqual(response.status_code, 200)
            self.assertFalse(PanelLink.objects.exists())

    def test_router_connections_show_independent_status_and_cached_firmware(self):
        router = Router.objects.create(owner=self.user, name="Test router", model="Keenetic")
        Connection.objects.create(router=router, name="VPN", method="vpn", endpoint="https://router.example.com", status="online", firmware="4.3.10", firmware_at="2026-01-01T10:00:00Z")
        Connection.objects.create(router=router, name="Tunnel", method="tunnel", endpoint="https://router.example.com:8443", status="offline", firmware="4.3.9", firmware_at="2026-01-01T10:00:00Z")
        response = self.client.get(f"/routers/{router.pk}/", secure=True)
        for text in ("Онлайн", "Офлайн", "4.3.10", "4.3.9", "Последняя известная"):
            self.assertContains(response, text)

    def test_login_is_required(self):
        self.client.logout()
        self.assertRedirects(self.client.get("/", secure=True), "/login/?next=/", fetch_redirect_response=False)

    def test_add_object_navigation_opens_client_creation_dialog(self):
        router = Router.objects.create(owner=self.user, name="Роутер клиента")
        Connection.objects.create(
            router=router,
            name="Основной канал",
            method="direct",
            endpoint="https://router.example.com",
            status=Connection.Status.ONLINE,
            firmware="5.1.10",
        )

        overview = self.client.get("/", secure=True)
        self.assertContains(overview, 'data-open-client-dialog')
        self.assertContains(overview, 'id="client-create-dialog"')
        self.assertContains(overview, 'data-return-to-overview="/"')
        self.assertNotContains(overview, "Авторизация RCI")
        self.assertNotContains(overview, "HTTPS-адрес именно веб-интерфейса")
        self.assertNotContains(overview, "У каждого подключения свой адрес")
        self.assertNotContains(overview, "Роутер клиента")
        self.assertNotContains(overview, "Открыть список роутеров")
        self.assertNotContains(overview, "Перейти к роутерам")

        routers = self.client.get("/routers/", secure=True)
        self.assertEqual(routers.status_code, 200)
        self.assertContains(routers, "Создать клиента")
        self.assertContains(routers, 'data-auto-open="true"')
        self.assertNotContains(routers, "Подключение клиента")
        self.assertContains(routers, "data-open-client-dialog")
        self.assertNotContains(routers, "Роутер клиента")
        self.assertNotContains(routers, "5.1.10")

        dialog = self.client.get("/routers/?open=1", secure=True)
        self.assertContains(dialog, 'data-auto-open="true"')

    @patch("panel.urls.refresh_connection")
    def test_add_object_creates_client_and_first_connection(self, refresh_mock):
        def fill_router_data(connection):
            connection.status = Connection.Status.ONLINE
            connection.firmware = "5.1.10"
            connection.device_model = "Keenetic Hopper (KN-3811)"
            connection.uptime_seconds = 3600
            connection.diagnostics_at = timezone.now()
            connection.interfaces_data = [{
                "type": "Ethernet",
                "name": "GigabitEthernet0",
                "status": "Подключён",
            }]
            connection.interfaces_at = timezone.now()
            connection.save(update_fields=[
                "status", "firmware", "device_model", "uptime_seconds",
                "diagnostics_at", "interfaces_data", "interfaces_at",
            ])
            return connection

        refresh_mock.side_effect = fill_router_data
        response = self.client.post("/routers/add/", {
            "name": "Тестовый клиент",
            "endpoint": "https://router.example.com",
            "auth_method": Connection.AuthMethod.DIGEST,
            "username": "admin",
            "password": "example-only-password",
        }, secure=True)

        self.assertRedirects(response, "/clients/", fetch_redirect_response=False)
        router = Router.objects.get(owner=self.user, name="Тестовый клиент")
        connection = router.connections.get()
        self.assertEqual(connection.name, "Тестовый клиент")
        self.assertEqual(connection.endpoint, "https://router.example.com")
        self.assertEqual(connection.method, Connection.Method.DIRECT)
        self.assertEqual(connection.auth_method, Connection.AuthMethod.DIGEST)
        panel = PanelLink.objects.get(router=router)
        self.assertEqual(panel.kind, PanelLink.Kind.ROUTER)
        self.assertEqual(panel.name, "KeenUI")
        self.assertEqual(panel.domain, "router.example.com")
        self.assertEqual(connection.status, Connection.Status.ONLINE)
        self.assertEqual(connection.firmware, "5.1.10")
        self.assertEqual(connection.device_model, "Keenetic Hopper (KN-3811)")
        self.assertEqual(connection.uptime_seconds, 3600)
        self.assertEqual(connection.interfaces_data[0]["name"], "GigabitEthernet0")
        refresh_mock.assert_called_once_with(connection)
        clients_page = self.client.get("/clients/", secure=True)
        self.assertContains(clients_page, "Тестовый клиент")
        self.assertContains(clients_page, "Клиент добавлен, проверка роутера завершена")
        self.assertContains(clients_page, "KeeneticOS 5.1.10")
        self.assertContains(clients_page, "интерфейсов: 1")

    @patch("panel.urls.refresh_connection", side_effect=RuntimeError("internal probe failure"))
    def test_client_creation_is_preserved_if_initial_router_check_fails(self, refresh_mock):
        response = self.client.post("/routers/add/", {
            "name": "Проверка позже",
            "method": Connection.Method.DIRECT,
            "endpoint": "https://router.example.com",
            "auth_method": Connection.AuthMethod.DIGEST,
            "username": "admin",
            "password": "example-only-password",
        }, secure=True, follow=True)

        self.assertEqual(response.status_code, 200)
        connection = Connection.objects.get(router__owner=self.user, router__name="Проверка позже")
        self.assertEqual(connection.status, Connection.Status.UNKNOWN)
        self.assertIn("Первичная проверка не завершилась", connection.diagnostic_message)
        panel = PanelLink.objects.get(router=connection.router)
        self.assertEqual((panel.name, panel.domain), ("KeenUI", "router.example.com"))
        self.assertContains(response, "Клиент добавлен, но автоматическая проверка не завершилась")
        refresh_mock.assert_called_once_with(connection)

    def test_overview_distributes_router_status_firmware_uptime_and_model(self):
        now = timezone.now()
        online_router = Router.objects.create(owner=self.user, name="Онлайн", model="Keenetic Giga")
        Connection.objects.create(
            router=online_router,
            name="VPN",
            method="vpn",
            endpoint="https://one.example.com",
            status=Connection.Status.ONLINE,
            firmware="5.1.10",
            firmware_at=now,
            device_model="Giga (KN-1012)",
            uptime_seconds=3 * 86400,
            diagnostics_at=now,
        )
        Connection.objects.create(
            router=online_router,
            name="Резерв",
            method="tunnel",
            endpoint="https://backup.example.com",
            status=Connection.Status.OFFLINE,
            firmware="5.1.9",
            firmware_at=now - timedelta(days=2),
        )

        offline_router = Router.objects.create(owner=self.user, name="Офлайн")
        Connection.objects.create(
            router=offline_router,
            name="Туннель",
            method="tunnel",
            endpoint="https://two.example.com",
            status=Connection.Status.OFFLINE,
            firmware="5.0.2",
            firmware_at=now,
            device_model="Viva (KN-1912)",
            uptime_seconds=40 * 86400,
            diagnostics_at=now,
        )

        Router.objects.create(owner=self.user, name="Без подключения")

        response = self.client.get("/", secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["active_count"], 1)
        for label in ("Статус клиентов", "Версии KeeneticOS", "Время работы", "Модели роутеров", "Активны", "Офлайн", "Неизвестно", "5.1.10", "5.0.2", "1–7 дней", "Больше 30 дней", "Giga (KN-1012)", "Viva (KN-1912)"):
            self.assertContains(response, label)
        self.assertEqual(response.content.count(b"class=\"donut-chart\""), 4)

    def test_password_change_clears_forced_change_flag(self):
        self.user.must_change_password = True
        self.user.save()
        response = self.client.get("/", secure=True)
        self.assertRedirects(response, "/password/", fetch_redirect_response=False)

    @patch("panel.management.commands.check_status.connection_opener")
    def test_connection_probe_reads_documented_rci_version(self, opener_factory):
        router = Router.objects.create(owner=self.user, name="Test router")
        connection = Connection.objects.create(
            router=router, name="CrazeDNS", method="direct",
            endpoint="https://router.example.keenetic.pro",
            username="monitor", password="router-secret",
        )

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, size):
                return b'{"title":"5.1.9","release":"5.01.C.1.0-0"}'

        opener_factory.return_value.open.return_value = Response()
        self.assertEqual(probe_connection(connection), (True, "5.1.9"))
        opener_factory.assert_called_once()

    def test_connection_refresh_stores_model_and_hardware_code_from_rci_version(self):
        router = Router.objects.create(owner=self.user, name="Auto model router")
        connection = Connection.objects.create(
            router=router, name="Primary", method="direct", endpoint="https://router.example.com",
        )
        version_response = Mock()
        version_response.__enter__ = Mock(return_value=version_response)
        version_response.__exit__ = Mock(return_value=False)
        version_response.read.return_value = b'{"title":"5.1.10","model":"Keenetic Hopper","device":"KN-3811"}'
        opener = Mock()
        opener.open.return_value = version_response
        with (
            patch("panel.management.commands.check_status.probe_firmware_update", return_value=None),
            patch("panel.management.commands.check_status.connection_opener", return_value=opener),
            patch("panel.management.commands.check_status.probe_system", return_value={"_error": "unsupported"}),
            patch("panel.management.commands.check_status.probe_interfaces", return_value={"_error": "endpoint"}),
        ):
            refresh_connection(connection)

        connection.refresh_from_db()
        opener.open.assert_called_once()
        self.assertEqual(connection.firmware, "5.1.10")
        self.assertEqual(connection.device_model, "Keenetic Hopper (KN-3811)")

    def test_router_card_title_tracks_the_connection_name(self):
        router = Router.objects.create(owner=self.user, name="Old router label")
        connection = Connection.objects.create(
            router=router, name="Customer connection", method="direct", endpoint="https://router.example.com",
        )
        response = self.client.get(f"/routers/{router.pk}/", secure=True)
        self.assertContains(response, "<h1>Customer connection</h1>")
        self.assertNotContains(response, "<h1>Old router label</h1>")

        connection.name = "Renamed connection"
        connection.save(update_fields=["name"])
        response = self.client.get(f"/routers/{router.pk}/", secure=True)
        self.assertContains(response, "<h1>Renamed connection</h1>")

    def test_client_can_be_deleted_from_diagnostics_with_post_confirmation_flow(self):
        router = Router.objects.create(owner=self.user, name="Delete me")
        connection = Connection.objects.create(
            router=router, name="Primary", method="direct", endpoint="https://router.example.com",
        )
        panel = PanelLink.objects.create(
            owner=self.user, router=router, kind=PanelLink.Kind.ROUTER, domain="router.example.com",
        )
        detail = self.client.get(f"/routers/{router.pk}/", secure=True)
        self.assertContains(detail, "Удалить клиента")
        self.assertContains(detail, "Это действие нельзя отменить")
        self.assertContains(detail, "Изменить название")
        self.assertNotContains(detail, "＋ Добавить подключение")
        self.assertGreater(detail.content.find(b"router-delete-footer"), detail.content.find(b"router-panels"))

        response = self.client.post(f"/routers/{router.pk}/delete/", secure=True)
        self.assertRedirects(response, "/clients/", fetch_redirect_response=False)
        self.assertFalse(Router.objects.filter(pk=router.pk).exists())
        self.assertFalse(Connection.objects.filter(pk=connection.pk).exists())
        self.assertFalse(PanelLink.objects.filter(pk=panel.pk).exists())

        other_user = get_user_model().objects.create_user("other-admin", password="Long-safe-example-234!")
        foreign_router = Router.objects.create(owner=other_user, name="Not mine")
        denied = self.client.post(f"/routers/{foreign_router.pk}/delete/", secure=True)
        self.assertEqual(denied.status_code, 404)
        self.assertTrue(Router.objects.filter(pk=foreign_router.pk).exists())

    def test_client_rename_is_synchronized_to_primary_connection_and_client_list(self):
        router = Router.objects.create(owner=self.user, name="Old client name")
        primary = Connection.objects.create(
            router=router, name="Old client name", method="direct", endpoint="https://router.example.com",
        )
        backup = Connection.objects.create(
            router=router, name="Backup channel", method="vpn", endpoint="https://backup.example.com",
        )

        response = self.client.post(
            f"/routers/{router.pk}/rename/", {"name": "New client name"}, secure=True,
        )
        self.assertRedirects(response, f"/routers/{router.pk}/", fetch_redirect_response=False)
        router.refresh_from_db()
        primary.refresh_from_db()
        backup.refresh_from_db()
        self.assertEqual(router.name, "New client name")
        self.assertEqual(primary.name, "New client name")
        self.assertEqual(backup.name, "Backup channel")
        self.assertContains(self.client.get("/clients/", secure=True), "New client name")
        self.assertContains(self.client.get(f"/routers/{router.pk}/", secure=True), "New client name")

        invalid = self.client.post(f"/routers/{router.pk}/rename/", {"name": "   "}, secure=True)
        self.assertRedirects(invalid, f"/routers/{router.pk}/", fetch_redirect_response=False)
        router.refresh_from_db()
        self.assertEqual(router.name, "New client name")

    def test_interface_order_is_saved_per_authorized_connection(self):
        router = Router.objects.create(owner=self.user, name="Sortable router")
        connection = Connection.objects.create(
            router=router, name="Direct", method="direct", endpoint="https://router.example.com",
            interfaces_data=[
                {"type": "Ethernet", "name": "Port 1"},
                {"type": "Ethernet", "name": "Port 2"},
            ],
        )
        response = self.client.post(
            f"/routers/{router.pk}/connections/{connection.pk}/interfaces/order/",
            data=json.dumps({"order": ["Ethernet::Port 2", "Ethernet::Port 1"]}),
            content_type="application/json", secure=True,
        )
        self.assertEqual(response.status_code, 200)
        connection.refresh_from_db()
        self.assertEqual(connection.interface_groups[0]["interfaces"][0]["name"], "Port 2")

    def test_interface_order_endpoint_rejects_foreign_router(self):
        router = Router.objects.create(owner=self.user, name="My router")
        connection = Connection.objects.create(
            router=router, name="Direct", method="direct", endpoint="https://router.example.com",
            interfaces_data=[{"type": "Ethernet", "name": "Port 1"}],
        )
        other_user = get_user_model().objects.create_user("other-admin", password="Long-safe-example-234!")
        foreign_router = Router.objects.create(owner=other_user, name="Foreign router")
        foreign_connection = Connection.objects.create(
            router=foreign_router, name="Direct", method="direct", endpoint="https://foreign.example.com",
            interfaces_data=[{"type": "Ethernet", "name": "Port 1"}],
        )
        response = self.client.post(
            f"/routers/{router.pk}/connections/{foreign_connection.pk}/interfaces/order/",
            data=json.dumps({"order": ["Ethernet::Port 1"]}),
            content_type="application/json", secure=True,
        )
        self.assertEqual(response.status_code, 404)

    @patch("panel.management.commands.check_status.connection_opener")
    def test_firmware_update_probe_reads_available_version_without_applying_it(self, opener_factory):
        router = Router.objects.create(owner=self.user, name="Update router")
        connection = Connection.objects.create(
            router=router, name="Primary", method="direct", endpoint="https://router.example.com",
        )
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = json.dumps({
            "local": {"title": "5.1.9", "version": "5.01.C.9.0-0"},
            "firmware": {"title": "5.1.10", "version": "5.01.C.10.0-0"},
        }).encode()
        opener_factory.return_value.open.return_value = response

        self.assertEqual(
            probe_firmware_update(connection),
            {"available": True, "version": "5.1.10"},
        )
        opener_factory.return_value.open.assert_called_once_with(
            ANY,
            timeout=45,
        )
        request = opener_factory.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://router.example.com/rci/components/list")
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.data, b"{}")

    @patch("panel.management.commands.check_status.connection_opener")
    def test_firmware_update_probe_reports_no_update_and_ignores_unknown_responses(self, opener_factory):
        router = Router.objects.create(owner=self.user, name="Current router")
        connection = Connection.objects.create(
            router=router, name="Primary", method="direct", endpoint="https://router.example.com",
        )
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = b'{"local":{"title":"5.1.10"},"firmware":{"title":"5.1.10"}}'
        opener_factory.return_value.open.return_value = response
        self.assertEqual(probe_firmware_update(connection), {"available": False, "version": ""})

        response.read.return_value = b'{"local":{"title":"5.1.10"},"firmware":{"title":"5.2 Beta 4"}}'
        self.assertEqual(probe_firmware_update(connection), {"available": True, "version": "5.2 Beta 4"})

        response.read.return_value = b'{"local":{"title":"5.2 Beta 4"},"firmware":{"title":"5.2"}}'
        self.assertEqual(probe_firmware_update(connection), {"available": True, "version": "5.2"})

        response.read.return_value = b'{"version":"5.1.11"}'
        self.assertIsNone(probe_firmware_update(connection))

    @patch("panel.management.commands.check_status.time.sleep")
    @patch("panel.management.commands.check_status.connection_opener")
    def test_firmware_update_probe_polls_router_background_process(self, opener_factory, _sleep):
        router = Router.objects.create(owner=self.user, name="Background update router")
        connection = Connection.objects.create(
            router=router, name="Primary", method="direct", endpoint="https://router.example.com/base",
        )
        responses = []
        for body in (
            b'{"continued":true}',
            b'{"local":{"title":"5.1.10"},"firmware":{"title":"5.1.10"}}',
        ):
            response = Mock()
            response.__enter__ = Mock(return_value=response)
            response.__exit__ = Mock(return_value=False)
            response.read.return_value = body
            responses.append(response)
        opener_factory.return_value.open.side_effect = responses

        self.assertEqual(probe_firmware_update(connection), {"available": False, "version": ""})
        self.assertEqual(opener_factory.return_value.open.call_count, 2)
        poll_request = opener_factory.return_value.open.call_args.args[0]
        self.assertEqual(poll_request, "https://router.example.com/base/rci/components/list")

    @patch("panel.management.commands.check_status.connection_opener")
    def test_explicit_router_actions_post_only_to_rci_command_endpoints(self, opener_factory):
        router = Router.objects.create(owner=self.user, name="Action router")
        connection = Connection.objects.create(
            router=router, name="Primary", method="direct", endpoint="https://router.example.com",
        )
        response = Mock(status=200)
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        opener_factory.return_value.open.return_value = response

        self.assertTrue(request_firmware_update(connection))
        firmware_request = opener_factory.return_value.open.call_args.args[0]
        self.assertEqual(firmware_request.full_url, "https://router.example.com/rci/system/update")
        self.assertEqual(firmware_request.get_method(), "POST")
        self.assertEqual(firmware_request.data, b"{}")

        self.assertTrue(request_router_reboot(connection))
        reboot_request = opener_factory.return_value.open.call_args.args[0]
        self.assertEqual(reboot_request.full_url, "https://router.example.com/rci/system/reboot")
        self.assertEqual(reboot_request.get_method(), "POST")
        self.assertEqual(reboot_request.data, b"{}")

    @patch("panel.management.commands.check_status.connection_opener")
    def test_clients_use_independent_router_endpoints_and_report_their_own_firmware(self, opener_factory):
        first_router = Router.objects.create(owner=self.user, name="Клиент A")
        second_router = Router.objects.create(owner=self.user, name="Клиент B")
        first = Connection.objects.create(
            router=first_router, name="Основной", method="direct",
            endpoint="https://first.example.com", auth_method=Connection.AuthMethod.DIGEST,
        )
        second = Connection.objects.create(
            router=second_router, name="Основной", method="vpn",
            endpoint="https://second.example.net:8443", auth_method=Connection.AuthMethod.TOKEN,
        )

        def response(version):
            item = Mock()
            item.__enter__ = Mock(return_value=item)
            item.__exit__ = Mock(return_value=False)
            item.read.return_value = json.dumps({"title": version}).encode()
            return item

        first_opener, second_opener = Mock(), Mock()
        first_opener.open.return_value = response("5.0.2")
        second_opener.open.return_value = response("5.2 Beta 1")
        opener_factory.side_effect = [first_opener, second_opener]

        self.assertEqual(probe_connection(first), (True, "5.0.2"))
        self.assertEqual(probe_connection(second), (True, "5.2 Beta 1"))
        first_opener.open.assert_called_once_with("https://first.example.com/rci/show/version", timeout=15)
        second_opener.open.assert_called_once_with("https://second.example.net:8443/rci/show/version", timeout=15)

    def test_clients_have_independent_crazedns_links(self):
        first = self.client.post("/routers/add/", {
            "name": "Дом клиента 1",
            "model": "Keenetic",
            "craze_domain": "first.keenetic.pro",
        }, secure=True)
        second = self.client.post("/routers/add/", {
            "name": "Дом клиента 2",
            "model": "Netcraze",
            "craze_domain": "second.keenetic.pro",
        }, secure=True)
        self.assertEqual(first.status_code, 302)
        self.assertEqual(second.status_code, 302)
        response = self.client.get("/clients/", secure=True)
        self.assertContains(response, 'href="https://first.keenetic.pro/"')
        self.assertContains(response, 'href="https://second.keenetic.pro/"')
        self.assertContains(response, "Дом клиента 1")
        self.assertContains(response, "Дом клиента 2")
        router_list = self.client.get("/routers/", secure=True)
        self.assertContains(router_list, "Добавить объект")
        self.assertNotContains(router_list, "Дом клиента 1")
        self.assertNotContains(router_list, "Дом клиента 2")

    def test_client_domain_can_be_changed_or_removed(self):
        router = Router.objects.create(owner=self.user, name="Client router")
        self.client.post(f"/routers/{router.pk}/domain/", {"domain": "new.keenetic.pro"}, secure=True)
        self.assertEqual(PanelLink.objects.get(router=router).domain, "new.keenetic.pro")
        self.client.post(f"/routers/{router.pk}/domain/", {"domain": ""}, secure=True)
        self.assertFalse(PanelLink.objects.filter(router=router).exists())

    def test_router_domain_forms_reject_fourth_level_in_browser_and_server(self):
        response = self.client.post("/routers/add/", {
            "name": "Слишком глубокий домен", "model": "Keenetic",
            "craze_domain": "router.client.example.com",
        }, secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(Router.objects.filter(name="Слишком глубокий домен").exists())
        self.assertContains(response, "не глубже третьего уровня")
        self.assertIn("{1,2}", response.context["form"].fields["craze_domain"].widget.attrs["pattern"])

        router = Router.objects.create(owner=self.user, name="Existing router")
        edit_response = self.client.post(
            f"/routers/{router.pk}/domain/", {"domain": "router.client.example.com"}, secure=True,
        )
        self.assertEqual(edit_response.status_code, 200)
        self.assertFalse(PanelLink.objects.filter(router=router, kind=PanelLink.Kind.ROUTER).exists())

    def test_client_supports_multiple_router_and_extra_panel_domains(self):
        router = Router.objects.create(owner=self.user, name="Client router")
        for kind, domain in (
            ("router", "router.example.com"),
            ("router", "backup.example.com"),
            ("extra", "awg.example.com"),
        ):
            response = self.client.post(
                f"/routers/{router.pk}/panels/add/",
                {"name": f"Панель {domain}", "kind": kind, "domain": domain},
                secure=True,
            )
            self.assertRedirects(response, "/clients/", fetch_redirect_response=False)

        response = self.client.get("/clients/", secure=True)
        for domain in ("router.example.com", "backup.example.com", "awg.example.com"):
            self.assertContains(response, f'href="https://{domain}/"')
            self.assertContains(response, f"Панель {domain}")
        self.assertEqual(PanelLink.objects.filter(router=router, kind="router").count(), 2)
        self.assertEqual(PanelLink.objects.filter(router=router, kind="extra").count(), 1)

    def test_client_panels_render_as_named_buttons_with_aligned_status_actions(self):
        router = Router.objects.create(owner=self.user, name="Client router")
        PanelLink.objects.create(
            owner=self.user,
            router=router,
            kind="extra",
            name="Управление AWG",
            domain="awg.example.com",
            status=PanelLink.Status.ONLINE,
        )
        response = self.client.get("/clients/", secure=True)
        self.assertContains(response, 'class="client-panel-link"')
        self.assertNotContains(response, 'class="status-led online"')
        self.assertContains(response, "Управление AWG")
        self.assertNotContains(response, '<small class="client-cell-note">awg.example.com')
        self.assertNotContains(response, "Активна")
        self.assertContains(response, "Изменить")
        self.assertNotContains(response, "Дополнительная панель</span>")
        self.assertContains(response, "?v=firmware-status-20261212-v8")

    def test_panel_edit_form_prefills_the_current_button_label(self):
        router = Router.objects.create(owner=self.user, name="Client router")
        panel = PanelLink.objects.create(
            owner=self.user,
            router=router,
            kind="router",
            name="Домашний роутер",
            domain="router.example.com",
        )
        response = self.client.get(f"/routers/{router.pk}/panels/{panel.pk}/", secure=True)
        self.assertContains(response, 'value="Домашний роутер"')

    def test_client_panel_domains_can_be_edited_and_deleted(self):
        router = Router.objects.create(owner=self.user, name="Client router")
        panel = PanelLink.objects.create(
            owner=self.user, router=router, kind="extra", name="Старая панель", domain="old.example.com",
        )
        response = self.client.post(
            f"/routers/{router.pk}/panels/{panel.pk}/",
            {"name": "AWG дома", "kind": "extra", "domain": "new.example.com"},
            secure=True,
        )
        self.assertRedirects(response, "/clients/", fetch_redirect_response=False)
        panel.refresh_from_db()
        self.assertEqual(panel.domain, "new.example.com")
        self.assertEqual(panel.name, "AWG дома")

        client_response = self.client.get("/clients/", secure=True)
        self.assertNotContains(client_response, "Удалить " + panel.domain)

        edit_response = self.client.get(f"/routers/{router.pk}/panels/{panel.pk}/", secure=True)
        self.assertContains(edit_response, "Удалить панель")
        self.assertContains(edit_response, f"/routers/{router.pk}/panels/{panel.pk}/delete/")

        response = self.client.post(f"/routers/{router.pk}/panels/{panel.pk}/delete/", secure=True)
        self.assertRedirects(response, "/clients/", fetch_redirect_response=False)
        self.assertFalse(PanelLink.objects.filter(pk=panel.pk).exists())

    @patch("panel.urls.refresh_connection")
    def test_connection_can_switch_to_token_auth_without_exposing_or_clearing_secret(self, refresh_mock):
        router = Router.objects.create(owner=self.user, name="Token router")
        connection = Connection.objects.create(
            router=router,
            name="Management link",
            method="direct",
            endpoint="https://router.example.com",
            username="monitor",
            password="router-secret",
        )
        stored_secret = connection.password
        form_response = self.client.get(f"/routers/{router.pk}/connections/{connection.pk}/", secure=True)
        self.assertContains(form_response, "Токен доступа")
        self.assertNotContains(form_response, "router-secret")

        response = self.client.post(f"/routers/{router.pk}/connections/{connection.pk}/", {
            "name": connection.name,
            "method": connection.method,
            "endpoint": connection.endpoint,
            "auth_method": "token",
            "username": "",
            "password": "",
        }, secure=True)
        self.assertRedirects(response, f"/routers/{router.pk}/", fetch_redirect_response=False)
        connection.refresh_from_db()
        self.assertEqual(connection.auth_method, "token")
        self.assertEqual(connection.password, stored_secret)
        refresh_mock.assert_called_once()

    def test_password_inputs_load_the_shared_visibility_control(self):
        router = Router.objects.create(owner=self.user, name="Password router")
        response = self.client.get(f"/routers/{router.pk}/connections/add/", secure=True)
        self.assertContains(response, "app.js")
        self.assertContains(response, "firmware-status-20261212-v8")
        self.assertContains(response, "Пароль Keenetic (автоматически)")

    def test_client_panel_domains_reject_invalid_names_and_foreign_records(self):
        router = Router.objects.create(owner=self.user, name="Client router")
        response = self.client.post(
            f"/routers/{router.pk}/panels/add/",
            {"name": "Плохая ссылка", "kind": "extra", "domain": "https://bad.example/path"},
            secure=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(PanelLink.objects.exists())

        foreign = get_user_model().objects.create_user("other", password="Long-safe-example-234!")
        foreign_router = Router.objects.create(owner=foreign, name="Other router")
        foreign_panel = PanelLink.objects.create(
            owner=foreign, router=foreign_router, kind="extra", domain="other.example.com",
        )
        self.assertEqual(
            self.client.post(f"/routers/{router.pk}/panels/{foreign_panel.pk}/delete/", secure=True).status_code,
            404,
        )

    def test_client_diagnostics_show_each_connection_and_firmware_freshness(self):
        router = Router.objects.create(owner=self.user, name="Diagnostics router")
        now = timezone.now()
        Connection.objects.create(
            router=router,
            name="VPN",
            method="vpn",
            endpoint="https://router.example.com",
            status="online",
            checked_at=now,
            firmware="5.1.1",
            firmware_at=now,
        )
        Connection.objects.create(
            router=router,
            name="Туннель",
            method="tunnel",
            endpoint="https://router.example.com:8443",
            status="offline",
            checked_at=now,
            firmware="5.0.2",
            firmware_at=now - timedelta(minutes=5),
        )

        Connection.objects.filter(router=router, name="VPN").update(interfaces_data=[{
            "name": "GigabitEthernet0", "description": "Интернет", "status": "Подключён",
            "type": "Ethernet", "status_key": "online", "uptime_display": "2 ч 4 мин",
        }, {
            "name": "GigabitEthernet0/Vlan3", "description": "Гостевая сеть", "type": "VLAN",
            "status": "Отключён", "status_key": "offline", "uptime_display": "Неизвестно",
        }])
        response = self.client.get("/clients/", secure=True)
        for text in ("VPN", "Туннель", "5.1.1", "5.0.2", "Версия ОС", "Время работы", "Диагностика и управление", "Проверить"):
            self.assertContains(response, text)
        diagnostic_response = self.client.get(f"/routers/{router.pk}/", secure=True)
        for text in ("Диагностика подключений", "Автопроверка каждые 180 минут", "Проверить сейчас", "Сетевые интерфейсы", "Фильтр интерфейсов", "Скрыть неактивные", "Ethernet", "VLAN", "Интернет", "Гостевая сеть", "2 ч 4 мин", "aria-label=\"Состояние интерфейса: Подключён\"", "aria-label=\"Состояние интерфейса: Отключён\"", "Перетаскивайте строки"):
            self.assertContains(diagnostic_response, text)
        self.assertContains(diagnostic_response, 'class="router-interfaces-header"')
        self.assertNotContains(diagnostic_response, '<details class="router-interfaces"')
        self.assertContains(diagnostic_response, 'class="connection-card router-interface-card"')
        self.assertContains(diagnostic_response, 'class="interface-connection-label">VPN</span>')
        self.assertNotContains(diagnostic_response, '<details class="diagnostic-interface"')
        self.assertNotContains(diagnostic_response, "interface-expand-indicator")
        self.assertNotContains(diagnostic_response, "class=\"interface-state")
        self.assertNotContains(diagnostic_response, 'class="interface-uptime">Неизвестно')
        self.assertNotContains(response, "Процессор")
        self.assertNotContains(response, "Оперативная память")
        self.assertNotContains(response, "Память подкачки")

    def test_clients_page_uses_adaptive_rows_and_shows_router_data(self):
        router = Router.objects.create(owner=self.user, name="Office router", model="Manual value hidden in the clients list")
        Connection.objects.create(
            router=router, name="Основной", method="direct", endpoint="https://router.example.com",
            status=Connection.Status.ONLINE, firmware="5.1.9", firmware_at=timezone.now(),
            firmware_update_available=True, firmware_update_version="5.1.10",
            firmware_update_at=timezone.now(), uptime_seconds=187_500,
            device_model="Keenetic Viva (KN-1913)", checked_at=timezone.now(),
        )
        Connection.objects.create(
            router=router, name="Резервный", method="vpn", endpoint="https://backup.example.com",
            status=Connection.Status.OFFLINE, firmware="5.1.10", firmware_at=timezone.now(),
            firmware_update_available=False, firmware_update_at=timezone.now(),
        )
        PanelLink.objects.create(
            owner=self.user, router=router, kind=PanelLink.Kind.ROUTER, name="GUI роутера",
            domain="router.example.com", status=PanelLink.Status.ONLINE,
        )
        response = self.client.get("/clients/", secure=True)
        self.assertContains(response, 'role="table"')
        self.assertNotContains(response, "Добавить клиента")
        self.assertContains(response, "Версия ОС")
        self.assertContains(response, "Время работы")
        self.assertContains(response, "Office router")
        self.assertContains(response, 'class="client-row-avatar online"')
        self.assertNotContains(response, 'class="client-row-status')
        self.assertContains(response, "Keenetic Viva (KN-1913)")
        self.assertNotContains(response, "Manual value hidden in the clients list")
        self.assertContains(response, "5.1.9")
        self.assertContains(response, "5.1.10")
        self.assertContains(response, "Доступно обновление KeeneticOS")
        self.assertContains(response, "Доступна новая версия: 5.1.10")
        self.assertContains(response, "Установить KeeneticOS 5.1.10")
        self.assertContains(response, "Установить найденное обновление KeeneticOS")
        self.assertContains(response, "Роутер автоматически перезагрузится")
        self.assertContains(response, "Вы используете последнюю версию")
        self.assertContains(response, "2 д 4 ч 5 мин")
        self.assertContains(response, "Основной")
        self.assertContains(response, "Резервный")
        self.assertContains(response, "GUI роутера")
        self.assertContains(response, "Принудительно обновить данные и время работы Основной")
        self.assertContains(response, "Проверить обновления")
        self.assertNotContains(response, "Подключений:")
        self.assertNotContains(response, "Прямой адрес")
        self.assertContains(response, "Диагностика и управление")
        self.assertNotContains(response, "client-add-panel-link")
        client_row = response.context["clients"][0]
        self.assertEqual(client_row["status"], Connection.Status.ONLINE)
        self.assertEqual(len(client_row["connections"]), 2)

        routers_response = self.client.get("/routers/", secure=True)
        self.assertContains(routers_response, "Добавить объект")
        self.assertNotContains(routers_response, "Keenetic Viva (KN-1913)")
        self.assertNotContains(routers_response, "Manual value hidden in the clients list")
        router_detail_response = self.client.get(f"/routers/{router.pk}/", secure=True)
        self.assertContains(router_detail_response, "Keenetic Viva (KN-1913)")
        self.assertContains(router_detail_response, "interfaces/order/")
        self.assertContains(router_detail_response, "router-connections-grid")
        self.assertContains(router_detail_response, "interface-groups-list")
        self.assertContains(router_detail_response, "KeeneticOS 5.1.9")
        self.assertContains(router_detail_response, "Проверить наличие обновлений")
        self.assertContains(router_detail_response, "Доступна новая версия: 5.1.10")
        self.assertContains(router_detail_response, "Вы используете последнюю версию")
        self.assertNotContains(router_detail_response, "Модель / имя сети")
        self.assertNotContains(router_detail_response, "Модель не указана")

    def test_interface_visibility_filter_saves_hidden_groups_and_checks_group_names(self):
        router = Router.objects.create(owner=self.user, name="Filter client")
        connection = Connection.objects.create(
            router=router, name="Main line", method="direct", endpoint="https://router.example.com",
            interfaces_data=[
                {"type": "Bridge", "name": "Bridge0", "status_key": "online"},
                {"type": "PPPoE", "name": "PPPoE0", "status_key": "offline"},
            ],
        )
        endpoint = f"/routers/{router.pk}/connections/{connection.pk}/interfaces/visibility/"
        saved = self.client.post(endpoint, data=json.dumps({"hidden_groups": ["Bridge"]}), content_type="application/json", secure=True)
        self.assertEqual(saved.status_code, 200)
        connection.refresh_from_db()
        self.assertEqual(connection.hidden_interface_groups, ["Bridge"])
        page = self.client.get(f"/routers/{router.pk}/", secure=True)
        self.assertContains(page, 'value="Bridge"')
        self.assertContains(page, 'data-interface-type="Bridge"')
        self.assertContains(page, 'data-interface-id="Bridge::Bridge0" hidden')
        self.assertContains(page, 'value="PPPoE" checked')
        invalid = self.client.post(endpoint, data=json.dumps({"hidden_groups": ["Not a router group"]}), content_type="application/json", secure=True)
        self.assertEqual(invalid.status_code, 409)
        malformed = self.client.post(endpoint, data="[]", content_type="application/json", secure=True)
        self.assertEqual(malformed.status_code, 400)
        saved_toggle = self.client.post(endpoint, data=json.dumps({"hide_inactive": True}), content_type="application/json", secure=True)
        self.assertEqual(saved_toggle.status_code, 200)
        connection.refresh_from_db()
        self.assertTrue(connection.hide_inactive_interfaces)
        page = self.client.get(f"/routers/{router.pk}/", secure=True)
        self.assertContains(page, 'data-hide-inactive-toggle aria-pressed="true">Показать все')
        saved_toggle = self.client.post(endpoint, data=json.dumps({"hide_inactive": False}), content_type="application/json", secure=True)
        self.assertEqual(saved_toggle.status_code, 200)
        connection.refresh_from_db()
        self.assertFalse(connection.hide_inactive_interfaces)
        invalid_toggle = self.client.post(endpoint, data=json.dumps({"hide_inactive": "yes"}), content_type="application/json", secure=True)
        self.assertEqual(invalid_toggle.status_code, 400)

    @patch("panel.urls.probe_firmware_update", return_value={"available": True, "version": "5.1.10"})
    @patch("panel.urls.request_firmware_update")
    def test_firmware_check_only_checks_for_updates_and_does_not_install(self, update_mock, probe_mock):
        router = Router.objects.create(owner=self.user, name="Check client")
        connection = Connection.objects.create(
            router=router, name="Main line", method="direct", endpoint="https://router.example.com",
        )
        response = self.client.post(
            f"/routers/{router.pk}/connections/{connection.pk}/firmware/check/",
            {"return_to": "router"}, secure=True,
        )
        self.assertRedirects(response, f"/routers/{router.pk}/", fetch_redirect_response=False)
        probe_mock.assert_called_once_with(connection)
        update_mock.assert_not_called()
        connection.refresh_from_db()
        self.assertTrue(connection.firmware_update_available)
        self.assertEqual(connection.firmware_update_version, "5.1.10")
        self.assertIsNotNone(connection.firmware_update_at)
        diagnostics = self.client.get(f"/routers/{router.pk}/", secure=True)
        clients = self.client.get("/clients/", secure=True)
        self.assertContains(diagnostics, "Доступна новая версия: 5.1.10")
        self.assertContains(clients, "Доступна новая версия: 5.1.10")

    @patch("panel.urls.probe_firmware_update")
    def test_firmware_check_is_limited_to_router_owner(self, probe_mock):
        router = Router.objects.create(owner=self.user, name="Private check client")
        connection = Connection.objects.create(
            router=router, name="Main line", method="direct", endpoint="https://router.example.com",
        )
        other_user = get_user_model().objects.create_user("other-checker", password="Long-safe-example-234!")
        self.client.force_login(other_user)
        response = self.client.post(f"/routers/{router.pk}/connections/{connection.pk}/firmware/check/", secure=True)
        self.assertEqual(response.status_code, 404)
        probe_mock.assert_not_called()

    @patch("panel.urls.request_firmware_update", return_value=True)
    @patch("panel.urls.probe_firmware_update", return_value={"available": True, "version": "5.1.10"})
    def test_firmware_update_action_rechecks_availability_before_request(self, probe_mock, update_mock):
        router = Router.objects.create(owner=self.user, name="Update client")
        connection = Connection.objects.create(
            router=router, name="Main line", method="direct", endpoint="https://router.example.com",
            firmware_update_available=True, firmware_update_version="5.1.10",
        )
        response = self.client.post(
            f"/routers/{router.pk}/connections/{connection.pk}/update/",
            {"return_to": "router"}, secure=True,
        )
        self.assertRedirects(response, f"/routers/{router.pk}/", fetch_redirect_response=False)
        probe_mock.assert_called_once_with(connection)
        update_mock.assert_called_once_with(connection)
        connection.refresh_from_db()
        self.assertIsNone(connection.firmware_update_available)
        self.assertEqual(connection.firmware_update_version, "")

    @patch("panel.urls.request_firmware_update")
    @patch("panel.urls.probe_firmware_update", return_value={"available": False, "version": ""})
    def test_firmware_update_action_does_not_apply_when_update_disappeared(self, probe_mock, update_mock):
        router = Router.objects.create(owner=self.user, name="Updated client")
        connection = Connection.objects.create(
            router=router, name="Main line", method="direct", endpoint="https://router.example.com",
            firmware_update_available=True, firmware_update_version="5.1.10",
        )
        response = self.client.post(
            f"/routers/{router.pk}/connections/{connection.pk}/update/", secure=True,
        )
        self.assertRedirects(response, "/clients/", fetch_redirect_response=False)
        update_mock.assert_not_called()
        connection.refresh_from_db()
        self.assertFalse(connection.firmware_update_available)

    @patch("panel.urls.request_firmware_update")
    @patch("panel.urls.probe_firmware_update")
    def test_firmware_update_action_is_limited_to_router_owner(self, probe_mock, update_mock):
        router = Router.objects.create(owner=self.user, name="Private update client")
        connection = Connection.objects.create(
            router=router, name="Main line", method="direct", endpoint="https://router.example.com",
            firmware_update_available=True, firmware_update_version="5.1.10",
        )
        other_user = get_user_model().objects.create_user("other-updater", password="Long-safe-example-234!")
        self.client.force_login(other_user)
        response = self.client.post(
            f"/routers/{router.pk}/connections/{connection.pk}/update/", secure=True,
        )
        self.assertEqual(response.status_code, 404)
        probe_mock.assert_not_called()
        update_mock.assert_not_called()

    @patch("panel.urls.request_router_reboot", return_value=True)
    def test_router_reboot_is_confirmed_in_ui_and_checks_router_ownership(self, reboot_mock):
        router = Router.objects.create(owner=self.user, name="Restart client")
        connection = Connection.objects.create(
            router=router, name="Main line", method="direct", endpoint="https://router.example.com",
        )
        page = self.client.get(f"/routers/{router.pk}/", secure=True)
        self.assertContains(page, "Перезагрузить")
        self.assertContains(page, "Связь прервётся на время перезапуска")
        response = self.client.post(
            f"/routers/{router.pk}/connections/{connection.pk}/reboot/", secure=True,
        )
        self.assertRedirects(response, f"/routers/{router.pk}/", fetch_redirect_response=False)
        reboot_mock.assert_called_once_with(connection)

        other_user = get_user_model().objects.create_user("other-admin", password="Long-safe-example-234!")
        self.client.force_login(other_user)
        denied = self.client.post(
            f"/routers/{router.pk}/connections/{connection.pk}/reboot/", secure=True,
        )
        self.assertEqual(denied.status_code, 404)
        reboot_mock.assert_called_once()

    @patch("panel.urls.refresh_connection")
    def test_client_uptime_check_forces_full_refresh_and_returns_to_clients(self, refresh_mock):
        router = Router.objects.create(owner=self.user, name="Manual check router")
        connection = Connection.objects.create(
            router=router, name="Primary", method="direct", endpoint="https://router.example.com",
        )

        def mark_online(item):
            item.status = Connection.Status.ONLINE
            item.firmware = "5.1.10"
            item.device_model = "Keenetic Hopper (KN-3811)"
            item.uptime_seconds = 93784
            item.diagnostics_at = timezone.now()
            item.interfaces_data = [{"name": "GigabitEthernet0", "type": "Ethernet"}]
            item.checked_at = timezone.now()
            item.save(update_fields=[
                "status", "firmware", "device_model", "uptime_seconds",
                "diagnostics_at", "interfaces_data", "checked_at",
            ])
            return item

        refresh_mock.side_effect = mark_online
        response = self.client.post(
            f"/routers/{router.pk}/connections/{connection.pk}/check/",
            {"return_to": "clients"}, secure=True,
        )
        self.assertRedirects(response, "/clients/", fetch_redirect_response=False)
        refresh_mock.assert_called_once()
        connection.refresh_from_db()
        self.assertEqual(connection.status, Connection.Status.ONLINE)
        self.assertEqual(connection.firmware, "5.1.10")
        self.assertEqual(connection.device_model, "Keenetic Hopper (KN-3811)")
        self.assertEqual(connection.uptime_seconds, 93784)
        self.assertEqual(connection.interfaces_data[0]["name"], "GigabitEthernet0")
        self.assertIsNotNone(connection.checked_at)
        self.assertEqual(
            self.client.get(f"/routers/{router.pk}/connections/{connection.pk}/check/", secure=True).status_code,
            405,
        )

    @patch("panel.urls.refresh_connection")
    def test_manual_connection_check_cannot_access_another_users_router(self, refresh_mock):
        foreign = get_user_model().objects.create_user("foreign", password="Long-safe-example-234!")
        router = Router.objects.create(owner=foreign, name="Private router")
        connection = Connection.objects.create(
            router=router, name="Private", method="direct", endpoint="https://router.example.com",
        )
        response = self.client.post(
            f"/routers/{router.pk}/connections/{connection.pk}/check/", secure=True,
        )
        self.assertEqual(response.status_code, 404)
        refresh_mock.assert_not_called()

    @patch("panel.management.commands.check_panel_status.probe_panel", return_value=True)
    def test_panel_availability_keeps_its_separate_five_minute_command(self, probe_mock):
        router = Router.objects.create(owner=self.user, name="Panel test router")
        panel = PanelLink.objects.create(
            owner=self.user, router=router, kind=PanelLink.Kind.ROUTER, domain="router.example.com",
        )
        call_command("check_panel_status")
        probe_mock.assert_called_once()
        panel.refresh_from_db()
        self.assertEqual(panel.status, PanelLink.Status.ONLINE)
        self.assertIsNotNone(panel.checked_at)
        deploy_dir = Path(__file__).resolve().parents[1] / "deploy"
        self.assertIn("OnUnitActiveSec=180min", (deploy_dir / "keenetic-check-status.timer").read_text())
        self.assertIn("OnUnitActiveSec=5min", (deploy_dir / "keenetic-check-panels.timer").read_text())

    @patch("panel.management.commands.check_status.connection_opener")
    def test_system_probe_reads_read_only_rci_system_endpoint(self, opener_factory):
        router = Router.objects.create(owner=self.user, name="Diagnostics router")
        connection = Connection.objects.create(
            router=router,
            name="VPN",
            method="vpn",
            endpoint="https://router.example.com/base",
            username="monitor",
            password="router-secret",
        )

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, size):
                return b'{"hostname":"Keenetic-home","cpuload":17,"memory":"2048/8192","swap":"128/1024","uptime":"93784"}'

        opener_factory.return_value.open.return_value = Response()
        result = probe_system(connection)
        self.assertEqual(result["hostname"], "Keenetic-home")
        opener_factory.return_value.open.assert_called_once_with("https://router.example.com/base/rci/show/system", timeout=15)

        update_system_diagnostics(connection, result, timezone.now())
        connection.refresh_from_db()
        self.assertEqual(connection.cpu_load, 17)
        self.assertEqual((connection.memory_used_kb, connection.memory_total_kb), (2048, 8192))
        self.assertEqual((connection.swap_used_kb, connection.swap_total_kb), (128, 1024))
        self.assertEqual(connection.uptime_display, "1 д 2 ч 3 мин")

    @patch("panel.management.commands.check_status.connection_opener")
    def test_system_probe_reports_authentication_failure_without_details(self, opener_factory):
        router = Router.objects.create(owner=self.user, name="Diagnostics router")
        connection = Connection.objects.create(
            router=router,
            name="VPN",
            method="vpn",
            endpoint="https://router.example.com",
        )
        opener_factory.return_value.open.side_effect = HTTPError(
            "https://router.example.com/rci/show/system", 401, "Unauthorized", {}, None,
        )
        self.assertEqual(probe_system(connection), {"_error": "auth"})

    def test_normalize_interfaces_maps_status_and_uptime(self):
        interfaces = normalize_interfaces({"interface": {
            "GigabitEthernet0": {"name": "GigabitEthernet0", "description": "Интернет", "interface-type": "Ethernet", "link": "up", "connected": True, "uptime": 3725},
            "WifiMaster0/AccessPoint0": {"name": "WifiMaster0/AccessPoint0", "link": "down", "connected": False},
        }})
        self.assertEqual(len(interfaces), 2)
        self.assertEqual(interfaces[0]["type"], "Ethernet")
        self.assertEqual(interfaces[0]["status"], "Подключён")
        self.assertEqual(interfaces[0]["uptime_display"], "1 ч 2 мин")
        self.assertEqual(interfaces[1]["status_key"], "offline")
        self.assertEqual(interfaces[1]["uptime_display"], "Неизвестно")

    def test_interface_groups_are_sorted_and_keep_unknown_types(self):
        connection = Connection(interfaces_data=[
            {"name": "port-1", "type": "Ethernet"},
            {"name": "wifi-1", "type": "Wi-Fi"},
            {"name": "mystery", "type": ""},
            None,
        ])
        groups = connection.interface_groups
        self.assertEqual([group["name"] for group in groups], ["Ethernet", "Wi-Fi", "Другие"])
        self.assertEqual(groups[0]["interfaces"][0]["name"], "port-1")

    def test_interface_items_respect_manual_order_across_types(self):
        connection = Connection(
            interfaces_data=[
                {"name": "wan0", "type": "Ethernet"},
                {"name": "wg0", "type": "WireGuard"},
                {"name": "lan0", "type": "Ethernet"},
            ],
            interface_order=["WireGuard::wg0", "Ethernet::lan0"],
        )
        self.assertEqual(
            [item["name"] for item in connection.interface_items],
            ["wg0", "lan0", "wan0"],
        )

    @patch("panel.management.commands.check_status.connection_opener")
    def test_interface_probe_uses_read_only_rci_interface_command(self, opener_factory):
        router = Router.objects.create(owner=self.user, name="Diagnostics router")
        connection = Connection.objects.create(
            router=router, name="VPN", method="vpn", endpoint="https://router.example.com/base",
        )

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, size):
                return b'{"interface":{"Bridge0":{"name":"Bridge0","state":"up","uptime":600}}}'

        opener_factory.return_value.open.return_value = Response()
        result = probe_interfaces(connection)
        self.assertEqual(result["interfaces"][0]["name"], "Bridge0")
        opener_factory.return_value.open.assert_called_once_with(
            "https://router.example.com/base/rci/show/interface", timeout=15,
        )

    @patch("panel.management.commands.check_status.connection_opener")
    def test_interface_probe_explains_keen_dns_remote_access_block(self, opener_factory):
        router = Router.objects.create(owner=self.user, name="Diagnostics router")
        connection = Connection.objects.create(
            router=router, name="VPN", method="vpn", endpoint="https://router.example.com",
        )
        opener_factory.return_value.open.side_effect = HTTPError(
            "https://router.example.com/rci/show/interface", 403, "Forbidden",
            {"X-Detail": "Access Denied (0x14)"}, None,
        )
        self.assertEqual(probe_interfaces(connection), {"_error": "remote_access"})

    @patch("panel.management.commands.check_status.https_opener")
    def test_panel_probe_distinguishes_live_auth_challenge_from_missing_panel(self, opener_factory):
        panel = PanelLink(owner=self.user, kind="extra", name="AWG", domain="awg.example.com")
        opener_factory.return_value.open.side_effect = HTTPError(
            "https://awg.example.com/", 401, "Unauthorized", {}, None,
        )
        self.assertTrue(probe_panel(panel))

        opener_factory.return_value.open.side_effect = HTTPError(
            "https://awg.example.com/", 404, "Not found", {}, None,
        )
        self.assertFalse(probe_panel(panel))

