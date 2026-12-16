"""Pin WireGuard RCI sockets to the router, independently of the TLS name."""
import http.client
import socket
import ssl
from ipaddress import ip_address
from urllib.parse import urlsplit
from urllib.request import HTTPHandler, HTTPRedirectHandler, HTTPSHandler, ProxyHandler

from django.conf import settings

from .models import DOMAIN_RE, LocalApp
from .wireguard import HubError, network, slot


def target(peer, scheme, port, lan_ip=""):
    net = network()
    if (not settings.WG_ENDPOINT or not peer.enabled or not peer.registered
            or not net[1] < ip_address(peer.ip) < net.broadcast_address
            or scheme not in ("http", "https") or not 1 <= port <= 65535):
        raise OSError("WireGuard target unavailable")
    if lan_ip and (not settings.WG_LAN_SLOTS or lan_ip != settings.WG_LAN_IP):
        raise OSError("Unregistered LAN target")
    try:
        slot(peer.ip)
    except HubError:
        raise OSError("Invalid WireGuard slot") from None
    return f"{scheme}://{lan_ip or peer.ip}:{port}"


ROUTER_MODES = (LocalApp.LoginMode.ROUTER, LocalApp.LoginMode.ROUTER_AUTO)


def router_endpoint(peer):
    """Only the management origin stored for this peer. Never accept a URL from a shortcut."""
    rci = getattr(peer, "rci", None)
    if not rci or rci.router_id != peer.router_id or rci.wg_peer_id != peer.pk:
        return None
    try:
        url = urlsplit(rci.endpoint)
        if url.scheme == "https" and DOMAIN_RE.fullmatch(url.hostname or ""):
            host = url.hostname
        elif url.scheme == "http":
            host = peer.ip
        else:
            return None
        if url.port and rci.endpoint == f"{url.scheme}://{host}:{url.port}":
            return url
    except ValueError:
        pass
    return None


def router_autologin(peer):
    url = router_endpoint(peer)
    return bool(url and url.scheme == "https" and peer.rci.auth_method == "digest"
                and peer.rci.username and peer.rci.password.startswith("fernet$"))


def app_target(app):
    address = target(app.peer, app.scheme, app.port, app.lan_ip)
    if app.login_mode not in ROUTER_MODES:
        return address
    url = router_endpoint(app.peer)
    if not url or app.lan_ip or (url.scheme, url.port) != (app.scheme, app.port):
        raise OSError("Router endpoint changed")
    if app.login_mode == LocalApp.LoginMode.ROUTER_AUTO and not router_autologin(app.peer):
        raise OSError("Router credentials unavailable")
    return url.geturl()


def valid_endpoint(connection, url):
    if not connection.wg_peer_id:
        return bool(url.scheme == "https" and url.hostname and url.username is None and url.password is None)
    try:
        peer = connection.wg_peer
        if connection.router_id != peer.router_id or not connection.password or not url.port:
            return False
        expected = target(peer, url.scheme, url.port)
        if url.scheme == "https":
            if not DOMAIN_RE.fullmatch(url.hostname or ""):
                return False
            expected = f"https://{url.hostname}:{url.port}"
        return connection.endpoint == expected
    except (OSError, ValueError):
        return False


def device_socket(peer_ip=None):
    device = "wg-panel"
    if settings.WG_LAN_SLOTS:
        try:
            index = slot(peer_ip)
        except (HubError, ValueError):
            raise OSError("Invalid WireGuard lease") from None
        if index:
            device = f"kwg-lan-{index}"
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\0")
        if settings.WG_LAN_SLOTS:
            sock.bind((str(network()[1]), 0))
        return sock
    except Exception:
        sock.close()
        raise


class PeerHandler(HTTPSHandler, HTTPHandler):
    """Replace both default handlers so an opener cannot leave this origin."""

    def __init__(self, endpoint, peer_ip):
        self.origin = urlsplit(endpoint)
        self.peer_ip = peer_ip
        super().__init__(context=ssl.create_default_context() if self.origin.scheme == "https" else None)

    def http_open(self, request):
        if request.type != self.origin.scheme or request.host != self.origin.netloc:
            raise OSError("Unexpected WireGuard origin")
        return self.do_open(self.connection, request)

    https_open = http_open

    def connection(self, host, **kwargs):
        # Keep the original name for Host, SNI, cookies and certificate checks.
        # Only the TCP dial changes. Never look up the name or use a proxy.
        if self.origin.scheme == "https":
            conn = http.client.HTTPSConnection(host, context=self._context, **kwargs)
        else:
            conn = http.client.HTTPConnection(host, **kwargs)
        conn._create_connection = self.connect_peer
        return conn

    def connect_peer(self, address, timeout, source_address):
        if address != (self.origin.hostname, self.origin.port) or ip_address(self.peer_ip) not in network():
            raise OSError("Unexpected WireGuard destination")
        sock = device_socket(self.peer_ip) if settings.WG_LAN_SLOTS else device_socket()
        try:
            sock.settimeout(min(timeout, 8))
            sock.connect((self.peer_ip, self.origin.port))
            return sock
        except Exception:
            sock.close()
            raise


def outside_hub(address, timeout, source_address):
    # Resolve once and connect by number. An existing HTTPS URL (including
    # PanelLink) cannot be used to reach a different tenant via DNS.
    for family, kind, proto, _, addr in socket.getaddrinfo(*address, type=socket.SOCK_STREAM):
        ip = ip_address(addr[0])
        if getattr(ip, "ipv4_mapped", None) or ip in network():
            continue
        try:
            return socket.create_connection(addr[:2], timeout, source_address)
        except OSError:
            continue
    raise OSError("No reachable address outside WireGuard")


class ExternalHTTPS(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = outside_hub


class ExternalHandler(HTTPSHandler):
    def https_open(self, request):
        return self.do_open(ExternalHTTPS, request, context=self._context)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def handlers(endpoint, peer_ip=None):
    if peer_ip is not None:
        return [ProxyHandler({}), PeerHandler(endpoint, peer_ip), NoRedirect()]
    if endpoint.startswith("http://"):
        raise OSError("HTTP requires a WireGuard peer")
    if settings.WG_ENDPOINT:
        return [ProxyHandler({}), ExternalHandler(context=ssl.create_default_context()), NoRedirect()]
    return [HTTPSHandler(context=ssl.create_default_context())]
