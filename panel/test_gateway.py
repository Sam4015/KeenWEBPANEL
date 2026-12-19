import re
import socket
from unittest.mock import patch

from aiohttp import web, ClientSession, WSServerHandshakeError
from aiohttp.test_utils import TestServer
from asgiref.sync import async_to_sync
from django.test import TransactionTestCase, override_settings
from django.utils import timezone

from .models import User, Router, WireGuardLease, WireGuardPeer, LocalApp
from .test_wireguard import CONFIG, KEY
from .wg_proxy import AUTH, ENTRY, Route, application, safe_location


@override_settings(**CONFIG)
class GatewayTests(TransactionTestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        router = Router.objects.create(owner=self.owner, name="router")
        WireGuardLease.objects.create(router=router, ip="10.77.0.2")
        peer = WireGuardPeer.objects.create(router=router, registered=True, public=KEY, checked_at=timezone.now())
        self.app = LocalApp.objects.create(peer=peer, name="Keenetic", scheme="http", port=80)
        self.path = f"/routers/{router.pk}/wg/apps/{self.app.pk}/open/"
        response = self.client.post(self.path, secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
        self.assertIn("no-store", response.headers["Cache-Control"])
        # A no-referrer navigation can send Origin: null on the cross-site POST.
        self.assertContains(response, 'name="referrer" content="strict-origin"')
        html = response.content.decode()
        self.assertIn("<noscript>", html)
        self.assertNotIn("<button", re.sub(r"<noscript>.*?</noscript>", "", html, flags=re.S))
        self.assertEqual(html.count("form.submit()"), 1)
        self.ticket = re.search('name="ticket" value="([^"]+)"', html)[1]
        self.host = re.search('action="https://([^/]+)', html)[1]

    def test_denies_foreign_owner_and_logout(self):
        self.client.logout()
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.post(self.path, secure=True).status_code, 404)
        async_to_sync(self.exchange)(False)

    @override_settings(WG_PROXY_DOMAIN=CONFIG["WG_PANEL_HOST"])
    def test_shared_zone_requires_host_only_cookies_and_restricted_origins(self):
        from .wg_views import proxy_enabled
        self.assertFalse(proxy_enabled())
        with override_settings(SESSION_COOKIE_NAME="__Host-panel", CSRF_COOKIE_NAME="__Host-csrf"):
            self.assertTrue(proxy_enabled())
            with override_settings(CSRF_TRUSTED_ORIGINS=["https://*.example.com"]):
                self.assertFalse(proxy_enabled())
            with override_settings(ALLOWED_HOSTS=[".example.com", CONFIG["WG_PANEL_HOST"]]):
                self.assertFalse(proxy_enabled())

    def test_invalid_redirects(self):
        route = Route("https://" + self.host, "http://10.77.0.2:80")
        for url in ["//evil.invalid", "http://127.0.0.1", "http://169.254.169.254/",
                    "http://10.77.0.3", "http://10.77.0.2:22", "/\\evil", "http://evil@10.77.0.2"]:
            with self.assertRaises(web.HTTPBadGateway):
                safe_location(route, "/", url)

    def test_real_http_and_websocket(self):
        async_to_sync(self.exchange)(True)

    async def exchange(self, active):
        received = []

        async def service(request):
            received.append(request)
            if request.path == "/ws":
                ws = web.WebSocketResponse()
                await ws.prepare(request)
                async for message in ws:
                    await ws.send_str("hello " + message.data)
                return ws
            if request.path == "/denied":
                return web.Response(status=403, text="Application denied access")
            if request.path == "/bad":
                raise web.HTTPFound("http://169.254.169.254/")
            if request.path == "/redirect":
                raise web.HTTPFound("/assets/index.js?v=1")
            if request.path == "/assets/index.js":
                return web.Response(text="ok", content_type="application/javascript")
            response = web.Response(text="Keenetic")
            response.set_cookie("sid", "router-only", domain="router.invalid")
            response.headers["X-Accel-Redirect"] = "/private"
            response.headers["Access-Control-Allow-Origin"] = "*"
            return response

        upstream = web.Application()
        upstream.router.add_route("*", "/{path:.*}", service)
        async with TestServer(upstream) as local, TestServer(application()) as gateway, ClientSession() as client:
            # Replace only the final dial. The proxy must always choose the registered numeric peer.
            class LocalDial(socket.socket):
                def connect(inner, destination):
                    self.assertEqual(destination, ("10.77.0.2", 80))
                    return super().connect((local.host, local.port))

            headers = {"Host": self.host, "X-Forwarded-Proto": "https"}
            auth = dict(headers, Origin="https://" + CONFIG["WG_PANEL_HOST"])
            data = {"ticket": self.ticket}
            url = gateway.make_url
            self.assertEqual((await client.get(url("/"), headers=headers)).status, 403)
            self.assertEqual((await client.post(url(ENTRY), data=data, headers=headers)).status, 403)
            self.assertEqual((await client.post(url(ENTRY), data=data, headers=dict(auth, Origin="null"))).status, 403)
            entry = await client.post(url(ENTRY), data=data, headers=auth)
            if not active:
                self.assertEqual(entry.status, 403)
                return
            self.assertEqual(entry.status, 200)
            replay = await client.post(url(ENTRY), data=data, headers=auth)
            self.assertEqual(replay.status, 403)
            self.assertIn("одноразовый вход", await replay.text())
            self.assertNotIn(self.ticket, await replay.text())
            self.assertIn("no-store", replay.headers["Cache-Control"])
            cookie = entry.cookies[AUTH]
            self.assertTrue(cookie["secure"] and cookie["httponly"])
            headers["Cookie"] = f"{AUTH}={cookie.value}; sessionid=must-not-leak; csrftoken=csrf"
            origin = "https://" + self.host
            cross = dict(headers, Origin="https://evil.invalid")
            self.assertEqual((await client.post(url("/"), headers=cross)).status, 403)
            self.assertEqual((await client.post(url("/"), headers=headers)).status, 403)
            for extra in ({"Host": "invalid"}, {"X-Forwarded-Proto": "http"}, {"Sec-Fetch-Site": "same-site"}):
                self.assertEqual((await client.get(url("/"), headers={**headers, **extra})).status, 403)
            with self.assertRaises(WSServerHandshakeError):
                await client.ws_connect(url("/ws"), headers=cross)
            self.assertFalse(received)
            with patch("panel.wg_proxy.device_socket", LocalDial):
                denied = await client.get(url("/denied"), headers=headers)
                self.assertEqual(denied.status, 403)
                self.assertEqual(await denied.text(), "Application denied access")
                received.clear()
                headers["Origin"] = origin
                first = await client.get(url("/"), headers=headers)
                self.assertEqual(first.status, 200)
                self.assertEqual(await first.text(), "Keenetic")
                self.assertNotIn("Access-Control-Allow-Origin", first.headers)
                self.assertNotIn("X-Accel-Redirect", first.headers)
                self.assertNotIn("Cookie", received[0].headers)
                self.assertEqual(received[0].headers["Origin"], "http://10.77.0.2:80")
                self.assertEqual(received[0].headers["Host"], "10.77.0.2")
                self.assertFalse(first.cookies["__Host-up-sid"]["domain"])
                headers["Cookie"] += "; __Host-up-sid=router-only"
                follow = await client.post(url("/redirect"), data=b"body", headers=headers, allow_redirects=False)
                self.assertEqual(follow.headers["Location"], origin + "/assets/index.js?v=1")
                self.assertEqual(received[-1].headers["Cookie"], "sid=router-only")
                asset = await client.get(url("/assets/index.js?v=1"), headers=headers)
                self.assertEqual(await asset.text(), "ok")
                self.assertEqual(received[-1].query["v"], "1")
                self.assertEqual((await client.get(url("/bad"), headers=headers)).status, 502)
                with self.assertRaises(WSServerHandshakeError):
                    await client.ws_connect(url("/bad"), headers=headers)
                async with client.ws_connect(url("/ws"), headers=headers) as ws:
                    await ws.send_str("world")
                    self.assertEqual(await ws.receive_str(timeout=3), "hello world")
                await self.app.adelete()
                self.assertEqual((await client.get(url("/"), headers=headers)).status, 403)
