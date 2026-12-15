"""Restrict cleartext HTTP to a peer's numeric address on the dedicated device."""
import http.client
import socket
import ssl
from ipaddress import ip_address
from urllib.request import HTTPHandler, HTTPRedirectHandler, HTTPSHandler, ProxyHandler

from django.conf import settings

from .wireguard import network


def target(peer, scheme, port):
    net = network()
    if (not settings.WG_ENDPOINT or not peer.enabled or not peer.registered
            or not net[1] < ip_address(peer.ip) < net.broadcast_address
            or scheme not in ("http", "https") or not 1 <= port <= 65535):
        raise OSError("WireGuard target unavailable")
    return f"{scheme}://{peer.ip}:{port}"


def valid_endpoint(connection, url):
    if not connection.wg_peer_id:
        return bool(url.scheme == "https" and url.hostname and url.username is None and url.password is None)
    try:
        peer = connection.wg_peer
        return (connection.router_id == peer.router_id and connection.password
                and connection.endpoint == target(peer, "http", url.port or 80))
    except (OSError, ValueError):
        return False


def device_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"wg-panel\0")
        return sock
    except Exception:
        sock.close()
        raise


def bound_connect(address, timeout, source_address):
    host, port = address
    if ip_address(host) not in network():
        raise OSError("Outside WireGuard")
    sock = device_socket()
    try:
        sock.settimeout(min(timeout, 8))
        sock.connect((host, port))
        return sock
    except Exception:
        sock.close()
        raise


class BoundHTTP(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = bound_connect


class PeerHandler(HTTPHandler):
    def http_open(self, request):
        return self.do_open(BoundHTTP, request)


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


def handlers(endpoint):
    if endpoint.startswith("http://"):
        return [ProxyHandler({}), PeerHandler(), NoRedirect()]
    if settings.WG_ENDPOINT:
        return [ProxyHandler({}), ExternalHandler(context=ssl.create_default_context()), NoRedirect()]
    return [HTTPSHandler(context=ssl.create_default_context())]
