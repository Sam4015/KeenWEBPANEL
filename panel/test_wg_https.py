"""RCI over real TLS, replacing only the final WireGuard socket with loopback."""
import json
import os
import socket
import ssl
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch
from urllib.error import HTTPError

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.test import TestCase, override_settings

from .management.commands.check_status import connection_opener, probe_connection, refresh_connection
from .models import Connection, Router, User, WireGuardLease, WireGuardPeer
from .test_wireguard import CONFIG, KEY

HOST = "router.example.test"


def certificate(path, hostname):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, hostname)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    (path / "cert.pem").write_bytes(cert.public_bytes(pem))
    (path / "key.pem").write_bytes(key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


class Keenetic(BaseHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            # A TLS-only enrollment or rejected certificate sends no HTTP request.
            if hasattr(self, "command") and self.command:
                raise

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append((self.path, self.headers["Host"]))
        token = self.headers.get("X-NDMA-TKN")
        if getattr(self.server, "legacy", False) and not self.headers.get("Authorization", "").startswith("Digest "):
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Digest realm="keen", nonce="nonce", qop="auth"')
        elif self.path == "/auth":
            self.send_response(401)
            self.send_header("X-NDM-Realm", "keen")
            self.send_header("X-NDM-Challenge", "nonce")
        elif getattr(self.server, "reject_session", False):
            self.send_response(401)
        elif token == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://10.77.0.3/forbidden")
        elif token == "allowed" or self.headers.get("Cookie") == "sid=ok" or self.headers.get("Authorization"):
            self.send_response(200)
            self.end_headers()
            data = {"/": {"title": "5.1.9"},
                    "/rci/show/version": {"title": "5.1.9", "model": "Hopper", "device": "KN-3811"},
                    "/rci/show/system": {"uptime": 3660},
                    "/rci/show/interface": [{"id": "Home", "type": "Bridge", "state": "up"}]}
            self.wfile.write(json.dumps(data.get(self.path, {})).encode())
            return
        else:
            self.send_response(403)
        self.end_headers()

    def do_POST(self):
        self.server.requests.append((self.path, self.headers["Host"]))
        body = self.rfile.read(int(self.headers["Content-Length"]))
        expected = getattr(self.server, "expected_login", None)
        if expected and json.loads(body) != expected:
            self.send_response(401)
            self.send_header("X-NDM-Challenge", "new-nonce")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Set-Cookie", "sid=ok; Path=/" if getattr(self.server, "plain", False) else "sid=ok; Secure; Path=/")
        self.end_headers()


@contextmanager
def tls_router(*, require_sni=False, hostname=HOST, plain=False):
    with tempfile.TemporaryDirectory() as folder, ThreadingHTTPServer(("127.0.0.1", 0), Keenetic) as server:
        path = Path(folder)
        certificate(path, hostname)
        server.requests, server.names, server.destinations = [], [], []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(path / "cert.pem", path / "key.pem")

        def select_certificate(sock, name, ctx):
            server.names.append(name)
            if require_sni and name != hostname and name not in getattr(server, "aliases", ()):
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME

        context.sni_callback = select_certificate
        server.plain = plain
        server.slots = []
        if not plain:
            server.socket = context.wrap_socket(server.socket, server_side=True)

        class Dial(socket.socket):
            def __init__(self, peer_ip=None):
                super().__init__()
                server.slots.append(peer_ip)

            def connect(self, address):
                server.destinations.append(address)
                if address in getattr(server, "unreachable", ()):
                    raise ConnectionRefusedError()
                super().connect(server.server_address)

        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            with (patch.dict(os.environ, SSL_CERT_FILE=str(path / "cert.pem"), https_proxy="http://proxy.test"),
                  patch("panel.wg_transport.device_socket", Dial),
                  patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS lookup"))):
                yield server
        finally:
            server.shutdown()
            thread.join()


@override_settings(**CONFIG)
class WireGuardHTTPSTests(TestCase):
    def setUp(self):
        owner = User.objects.create_user(username="owner")
        self.client.force_login(owner)
        router = Router.objects.create(owner=owner, name="Keenetic")
        WireGuardLease.objects.create(router=router, ip="10.77.0.2")
        WireGuardPeer.objects.create(router=router, public=KEY, registered=True)
        self.url = f"/routers/{router.pk}/wg/rci/"
        self.data = dict(scheme="https", hostname=HOST, port=443, auth_method="token", password="allowed")

    def save(self, **kwargs):
        response = self.client.post(self.url, {**self.data, **kwargs}, secure=True)
        self.assertEqual(response.status_code, 302)
        return Connection.objects.get()

    def test_form_defaults_and_edit(self):
        form = self.client.get(self.url, secure=True).context["form"]
        self.assertEqual((form["scheme"].value(), form["port"].value()), ("https", 443))
        for bad in ("", "10.77.0.3", "https://example.test", "x@example.test", "x.test/path", "x.test:443"):
            with self.subTest(host=bad):
                response = self.client.post(self.url, {**self.data, "hostname": bad}, secure=True)
                self.assertIn("hostname", response.context["form"].errors)
        self.assertFalse(Connection.objects.exists())
        c = self.save(scheme="http", hostname="", internal="on", port=8080)
        form = self.client.get(self.url, secure=True).context["form"]
        self.assertEqual((form["scheme"].value(), form["port"].value()), ("http", 8080))
        self.assertEqual(self.save(hostname=HOST.upper(), port=8443).pk, c.pk)
        c.refresh_from_db()
        self.assertEqual(c.endpoint, f"https://{HOST}:8443")
        response = self.client.get(self.url, secure=True)
        self.assertEqual(response.context["form"]["hostname"].value(), HOST)
        self.assertNotContains(response, 'value="allowed"')

    def test_tls_token_and_password_stay_on_peer(self):
        with tls_router() as server:
            for method, port, paths in (("token", 443, ["/rci/show/version"]),
                                        ("digest", 8443, ["/auth", "/auth", "/rci/show/version"])):
                c = self.save(auth_method=method, username="admin", port=port)
                self.assertEqual(probe_connection(c), (True, "5.1.9"))
                self.assertEqual(server.requests, [(p, f"{HOST}:{port}") for p in paths])
                self.assertEqual(server.destinations, [("10.77.0.2", port)] * len(paths))
                self.assertEqual(server.names, [HOST] * len(paths))
                server.requests.clear()
                server.destinations.clear()
                server.names.clear()

    def test_legacy_digest_fallback_preserves_tls_and_peer(self):
        with tls_router() as server:
            server.legacy = True
            c = self.save(auth_method="digest", username="admin")
            self.assertEqual(probe_connection(c), (True, "5.1.9"))
            self.assertEqual([path for path, _ in server.requests], ["/auth", "/rci/show/version", "/rci/show/version"])
            self.assertEqual(server.names, [HOST] * 3)
            self.assertEqual(server.destinations, [("10.77.0.2", 443)] * 3)

    def test_invalid_certificates_send_no_credentials(self):
        with tls_router() as server:
            c = self.save(hostname="wrong.example.test")
            refresh_connection(c)
            c.refresh_from_db()
            self.assertEqual(c.status, "offline")
            self.assertIn("Сертификат HTTPS", c.diagnostic_message)
            with patch.dict(os.environ, SSL_CERT_FILE=os.devnull):
                self.assertEqual(probe_connection(self.save()), (False, ""))
            self.assertEqual(server.requests, [])
            self.assertEqual(server.names, ["wrong.example.test", HOST])
            self.assertEqual(server.destinations, [("10.77.0.2", 443)] * 2)

    def test_no_redirect_or_change_of_origin(self):
        with tls_router() as server:
            c = self.save(password="redirect")
            self.assertEqual(probe_connection(c), (False, ""))
            self.assertIn("Перенаправление", c.diagnostic_message)
            for url in (f"http://{HOST}:443/auth", "https://other.example.test:443/auth"):
                with self.assertRaises(OSError):
                    connection_opener(c).open(url, timeout=1)
            c.wg_peer.enabled = False
            self.assertEqual(probe_connection(c), (False, ""))
            self.assertEqual(server.destinations, [("10.77.0.2", 443)])

    def test_http_insufficient_security_level(self):
        c = self.save(scheme="http", hostname="", internal="on", port=80)
        for detail, expected in (("0x1210, insufficient security level", "HTTPS"),
                                 ("0X1210", "HTTPS"), ("0x12101, unrelated", "права пользователя")):
            with self.subTest(detail=detail), patch("panel.management.commands.check_status.connection_opener") as factory:
                factory.return_value.open.side_effect = HTTPError(c.endpoint, 403, "", {"X-Detail": detail}, None)
                refresh_connection(c)
                self.assertIn(expected, c.diagnostic_message)
                self.assertEqual("0x1210" in c.diagnostic_message, expected == "HTTPS")
