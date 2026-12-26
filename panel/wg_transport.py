"""Pin WireGuard RCI sockets to the router, independently of the TLS name."""
import hashlib
import http.client
import json
import re
import secrets
import socket
import ssl
from contextlib import closing
from ipaddress import ip_address
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPHandler, HTTPRedirectHandler, HTTPSHandler, ProxyHandler, build_opener

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from django.conf import settings
from django.utils import timezone

from .models import Connection, DOMAIN_RE, LocalApp
from .wireguard import HubError, application_lan, network, slot


def target(peer, scheme, port, lan_ip="", *, application=False):
    net = network()
    if (not settings.WG_ENDPOINT or not peer.enabled or not peer.registered
            or not net[1] < ip_address(peer.ip) < net.broadcast_address
            or scheme not in ("http", "https") or not 1 <= port <= 65535):
        raise OSError("WireGuard target unavailable")
    try:
        slot(peer.ip)
        if lan_ip and (not settings.WG_LAN_SLOTS or
                       lan_ip != (application_lan(peer) if application else settings.WG_LAN_IP)):
            raise OSError("Unregistered LAN target")
    except HubError:
        raise OSError("Invalid WireGuard slot") from None
    return f"{scheme}://{lan_ip or peer.ip}:{port}"


ROUTER_MODES = (LocalApp.LoginMode.ROUTER, LocalApp.LoginMode.ROUTER_AUTO)


def lan_address(peer_ip=None):
    """Only the single router LAN address in the hub's isolated slot layout."""
    if settings.WG_LAN_SLOTS:
        try:
            slot(peer_ip or str(network()[2]))
            return settings.WG_LAN_IP
        except (HubError, ValueError):
            pass
    return ""


def router_lan(peer, url):
    return url.hostname if url.hostname == lan_address(peer.ip) else ""


def router_endpoint(peer):
    """Only the management origin stored for this peer. Never accept a URL from a shortcut."""
    rci = getattr(peer, "rci", None)
    if not rci or rci.router_id != peer.router_id or rci.wg_peer_id != peer.pk:
        return None
    try:
        url = urlsplit(rci.endpoint)
        lan = router_lan(peer, url)
        if rci.wg_tls_pin:
            if valid_pin(rci.wg_tls_pin) and rci.endpoint == auto_endpoint(peer, lan):
                return url
            return None
        if url.scheme == "https" and DOMAIN_RE.fullmatch(url.hostname or ""):
            host = url.hostname
        elif url.scheme == "http":
            if lan and (not peer.firewall_http or url.port != 80):
                return None
            host = lan or peer.ip
        else:
            return None
        if url.port and rci.endpoint == f"{url.scheme}://{host}:{url.port}":
            return url
    except ValueError:
        pass
    return None


def router_autologin(peer):
    url = router_endpoint(peer)
    return bool(url and (url.scheme == "https" or (peer.firewall_http and peer.rci.status == "online"))
                and peer.rci.auth_method == "digest"
                and peer.rci.username and peer.rci.password.startswith("fernet$"))


def app_target(app):
    address = target(app.peer, app.scheme, app.port, app.lan_ip, application=app.login_mode not in ROUTER_MODES)
    if app.login_mode not in ROUTER_MODES:
        return address
    url = router_endpoint(app.peer)
    if not url or app.lan_ip != router_lan(app.peer, url) or (url.scheme, url.port) != (app.scheme, app.port):
        raise OSError("Router endpoint changed")
    if app.login_mode == LocalApp.LoginMode.ROUTER_AUTO and not router_autologin(app.peer):
        raise OSError("Router credentials unavailable")
    return url.geturl()


def valid_endpoint(connection, url):
    if not connection.wg_peer_id:
        return not connection.wg_tls_pin and bool(
            url.scheme == "https" and url.hostname and url.username is None and url.password is None)
    try:
        peer = connection.wg_peer
        if connection.router_id != peer.router_id or not connection.password or not url.port:
            return False
        lan = router_lan(peer, url)
        expected = target(peer, url.scheme, url.port, lan)
        if connection.wg_tls_pin:
            return valid_pin(connection.wg_tls_pin) and connection.endpoint == auto_endpoint(peer, lan)
        if lan and (url.scheme != "http" or url.port != 80 or not peer.firewall_http):
            return False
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


def auto_endpoint(peer, lan=""):
    return f"https://{lan or peer.ip}:443"


def valid_pin(value):
    return bool(re.fullmatch(r"[a-f0-9]{64}", value))


def pin_context():
    # Trust is derived from the authenticated WireGuard peer and exact leaf
    # fingerprint, not public DNS. No HTTP bytes until connect() checks the pin.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def fingerprint(der):
    cert = x509.load_der_x509_certificate(der)
    if not cert.not_valid_before_utc <= timezone.now() <= cert.not_valid_after_utc:
        raise ssl.SSLCertVerificationError("Certificate outside validity period")
    return hashlib.sha256(der).hexdigest()


SNI_REQUIRED = "Keenetic требует имя сертификата (SNI). В настройках доступа проверьте другой IP или укажите имя сертификата."
SNI_HTTP_DENIED = "Роутер не сообщил имя сертификата (SNI) и запретил HTTP через WireGuard (403/0x1210)."
LEGACY_SNI_HTTP_DENIED = "HTTPS требует имя сертификата (SNI). Роутер запретил HTTP через WireGuard (403/0x1210). Укажите имя сертификата."
REJOIN_FAILED = "Не удалось подтвердить прежний сертификат. Проверьте, тот ли это роутер."
SNI_DENIALS = (SNI_HTTP_DENIED, LEGACY_SNI_HTTP_DENIED)
SNI_MESSAGES = (SNI_REQUIRED, *SNI_DENIALS, "Keenetic требует имя сертификата (SNI). Откройте настройки доступа и укажите домен роутера.")


TLS_REFUSED = "Роутер отклонил соединение на порту 443. Проверьте порт HTTPS в службах управления."
TLS_TIMEOUT = "Истекло время ожидания HTTPS на порту 443. Проверьте маршрут и правила WireGuard."
HTTP_DENIED = "Роутер запретил HTTP через WireGuard (403/0x1210). Проверьте «Пользователи и доступ» и настройки HTTPS."
HTTP_UNAVAILABLE = "HTTPS недоступен. Роутер не подтвердил возможность входа по HTTP. Проверьте доступ из туннеля."


def tls_diagnostic(error):
    # Only fixed, safe descriptions may reach the UI. Never echo a router response.
    if isinstance(error, ssl.SSLCertVerificationError):
        return "Проверьте срок действия сертификата HTTPS на роутере."
    if isinstance(error, ssl.SSLError):
        if getattr(error, "reason", "") in {"TLSV1_UNRECOGNIZED_NAME", "TLSV1_ALERT_UNRECOGNIZED_NAME"}:
            return SNI_REQUIRED
        return "Порт 443 ответил, но не удалось установить TLS. Проверьте настройки HTTPS на роутере."
    if isinstance(error, ConnectionRefusedError):
        return TLS_REFUSED
    if isinstance(error, TimeoutError):
        return TLS_TIMEOUT
    return "Не удалось получить сертификат через WireGuard. Проверьте доступ к HTTPS на порту 443."


def peer_certificate(peer, hostname, timeout, lan=""):
    """TLS handshake only. No credentials, proxy, DNS, HTTP or redirects."""
    if (peer.deleting or peer.tunnel[0] != "online"
            or target(peer, "https", 443, lan) != auto_endpoint(peer, lan)):
        raise OSError("Waiting for WireGuard")
    with (device_socket(peer.ip) if settings.WG_LAN_SLOTS else device_socket()) as sock:
        sock.settimeout(timeout)
        sock.connect((lan or peer.ip, 443))
        with pin_context().wrap_socket(sock, server_hostname=hostname) as channel:
            return channel.getpeercert(binary_form=True)


def read_peer_pin(peer, lan=""):
    return fingerprint(peer_certificate(peer, lan or peer.ip, 5, lan))


DEVICE_NAME = re.compile(r"[a-f0-9]{24}[.](?:keenetic|netcraze)[.]io")
NDNS_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.](?:keenetic|netcraze)[.]link")


def acme_name(data, *, allow_ndns=False):
    """RCI GET can return the ACME object directly, while CLI results wrap it."""
    if not isinstance(data, dict):
        return
    acme = data.get("acme", data)
    if not isinstance(acme, dict):
        return
    name = acme.get("default-domain")
    if (acme.get("default-domain-certificate-valid") is True
            and isinstance(name, str) and DEVICE_NAME.fullmatch(name.lower())):
        return name.lower()
    name = acme.get("ndns-domain")
    if (allow_ndns and acme.get("ndns-domain-acme") is True and acme.get("ndns-domain-error") is False
            and isinstance(name, str) and NDNS_NAME.fullmatch(name.lower())):
        return name.lower()


def discover_name(peer, alias):
    # A SAN is only a hint. The final origin must pass full TLS verification.
    cert = x509.load_der_x509_certificate(peer_certificate(peer, alias, 2))
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    names = {name.lower() for name in san.get_values_for_type(x509.DNSName)}
    devices = [name for name in names if DEVICE_NAME.fullmatch(name)]
    if devices:
        return devices[0] if len(devices) == 1 else None
    # Some routers expose only their KeenDNS/CrazeDNS certificate.
    # A wildcard, a shared alias or ambiguous names cannot identify a device.
    links = [name for name in names if NDNS_NAME.fullmatch(name)]
    if links:
        return links[0] if len(links) == 1 else None
    if alias not in names:
        return None

    # Only a CA-verified local alias may supply public ACME metadata.
    # Fresh opener: no credentials, cookies, proxies, DNS or redirect following.
    origin = f"https://{alias}:443"
    opener = build_opener(*handlers(origin, peer.ip))
    with opener.open(origin + "/rci/show/acme", timeout=2) as response:
        payload = response.read(16385)
    if len(payload) <= 16384:
        return acme_name(json.loads(payload), allow_ndns=True)


def saved_tls_name(peer):
    """Only an already working HTTPS connection of this router can hint at SNI."""
    from .client_summary import https_origin

    profiles = Connection.objects.filter(
        router_id=peer.router_id, wg_peer=None, method=Connection.Method.DIRECT,
        status=Connection.Status.ONLINE, checked_at__isnull=False,
    ).only("endpoint", "method", "wg_peer_id")
    names = {urlsplit(https_origin(profile)).hostname for profile in profiles}
    if len(names) == 1:
        name = names.pop()
        if name and (DEVICE_NAME.fullmatch(name) or NDNS_NAME.fullmatch(name)):
            return name


def initial_tls(peer):
    """Prefer the original VPN IP. Try local aliases only on a first-contact SNI alert."""
    try:
        return auto_endpoint(peer), read_peer_pin(peer)
    except ssl.SSLError as error:
        if tls_diagnostic(error) != SNI_REQUIRED:
            raise
        for alias in ("my.keenetic.net", "my.netcraze.net"):
            try:
                name = discover_name(peer, alias)
                if name:
                    return f"https://{name}:443", ""
            except (OSError, ValueError, RecursionError, http.client.HTTPException,
                    x509.ExtensionNotFound, x509.DuplicateExtension):
                continue
        # A previous direct connection contributes only the hostname. Check the
        # certificate on this tunnel first, so a stale name cannot block HTTP.
        name = saved_tls_name(peer)
        if name:
            try:
                origin = f"https://{name}:443"
                with closing(PeerHandler(origin, peer.ip).connection(name + ":443", timeout=2)) as conn:
                    conn.connect()
                return origin, ""
            except OSError as exc:
                if not unavailable(exc):
                    raise
        raise


def unavailable(error):
    # A bad certificate, a broken TLS handshake or a policy failure is not
    # permission to change protocols. Only an absent service or strict SNI is.
    return (isinstance(error, (TimeoutError, ConnectionRefusedError))
            or tls_diagnostic(error) == SNI_REQUIRED)


def security_level_denied(error):
    detail = (error.headers or {}).get("X-Detail", "")
    return error.code == 403 and detail.partition(",")[0].strip().lower() == "0x1210"


class HTTPUnavailable(HubError):
    """No compatible login challenge on an approved HTTP destination."""


class HTTPUnreachable(HTTPUnavailable):
    """No TCP response on any approved target. Safe to retry before login."""


def redirect_name(error):
    """Use only the HTTPS authority as a hint. Never request the Location URL."""
    if error.code not in (301, 302, 303, 307, 308) or not hasattr(error.headers, "get_all"):
        return
    locations = error.headers.get_all("Location", [])
    if len(locations) != 1:
        return
    # Match the raw authority, without normalising userinfo, control characters,
    # backslashes, encoded labels or non-standard ports.
    value = locations[0]
    if len(value) > 2048 or not value.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in value):
        return
    match = re.fullmatch(r"https://([a-z0-9.-]+)(?::443)?(?:[/?#][^\\]*)?", value.lower())
    if match and (DEVICE_NAME.fullmatch(match[1]) or NDNS_NAME.fullmatch(match[1])):
        return match[1]


def public_redirect(peer):
    """Some firmware redirects the web root even when HTTP /auth is disabled."""
    origin = target(peer, "http", 80)
    opener = build_opener(*handlers(origin, peer.ip))
    try:
        with opener.open(origin + "/", timeout=2):
            return
    except HTTPError as error:
        with error:
            return redirect_name(error)
    except (OSError, ValueError, http.client.HTTPException):
        return


class HTTPPolicyDenied(HTTPUnavailable):
    """The router answered /auth but did not permit HTTP on this interface."""


def http_challenge(peer, lan):
    """Return a recognised SNI hint, a challenge boolean, or None for a transport failure."""
    origin = target(peer, "http", 80, lan)
    opener = build_opener(*handlers(origin, peer.ip))
    try:
        with opener.open(origin + "/auth", timeout=3):
            return False
    except HTTPError as error:
        with error:
            headers = error.headers or {}
            if security_level_denied(error):
                raise HTTPPolicyDenied(HTTP_DENIED) from None
            if not lan and (name := redirect_name(error)):
                return name
            if error.code == 429:
                raise HubError("Слишком много запросов (HTTP 429). Повторите проверку позже.") from None
            return error.code == 401 and (
                bool(headers.get("X-NDM-Realm") and headers.get("X-NDM-Challenge"))
                or headers.get("WWW-Authenticate", "").lower().startswith("digest "))
    except URLError as error:
        if not isinstance(error.reason, (ConnectionRefusedError, TimeoutError)):
            raise
        return None
    except (TimeoutError, ConnectionRefusedError):
        return None
    except http.client.HTTPException:
        return False


def choose_access(peer, *, wg_auto_lan=None, wg_auto_http=False, remembered=None):
    """Select a single login destination, probing only before authentication."""
    if wg_auto_lan and wg_auto_lan != lan_address(peer.ip):
        raise HubError("Адрес LAN изменился. Подтвердите его в настройках доступа.")
    try:
        return initial_tls(peer)
    except OSError as first:
        if not unavailable(first):
            raise
        strict_vpn = tls_diagnostic(first) == SNI_REQUIRED
        if strict_vpn and remembered:
            return remembered.endpoint, ""
        if wg_auto_lan:
            try:
                return auto_endpoint(peer, wg_auto_lan), read_peer_pin(peer, wg_auto_lan)
            except OSError as error:
                if not unavailable(error):
                    raise
                if tls_diagnostic(error) == SNI_REQUIRED:
                    first = error
        if wg_auto_http:
            denied = None
            vpn_denied = False
            unreachable = True
            for address in (["", wg_auto_lan] if wg_auto_lan else [""]):
                try:
                    challenge = http_challenge(peer, address)
                    unreachable &= challenge is None
                    if strict_vpn and isinstance(challenge, str):
                        return f"https://{challenge}:443", ""
                    if challenge is True:
                        return target(peer, "http", 80, address), ""
                except HTTPPolicyDenied as error:
                    # An explicitly approved second address may still work.
                    denied = error
                    vpn_denied |= not address
            if denied:
                if strict_vpn and vpn_denied and (name := public_redirect(peer)):
                    return f"https://{name}:443", ""
                if tls_diagnostic(first) == SNI_REQUIRED:
                    raise HTTPPolicyDenied(SNI_HTTP_DENIED) from None
                raise denied
            if tls_diagnostic(first) != SNI_REQUIRED:
                if unreachable:
                    raise HTTPUnreachable(HTTP_UNAVAILABLE) from None
                raise HTTPUnavailable(HTTP_UNAVAILABLE) from None
        raise first


def pending_profile(connection):
    peer = connection.wg_peer
    return Connection.objects.filter(
        pk=connection.pk, wg_peer_id=peer.pk, wg_peer__public=peer.public, wg_peer__deleting=False,
        wg_peer__enabled=True, wg_peer__registered=True, endpoint=connection.endpoint,
        username=connection.username, auth_method=connection.auth_method,
        password=connection.password, wg_tls_pin="pending", wg_auto_lan=connection.wg_auto_lan,
        wg_auto_http=connection.wg_auto_http, wg_peer__firewall_http=peer.firewall_http)


def enroll(connection, *, paired_name=None):
    if not connection.wg_peer_id or connection.wg_tls_pin != "pending":
        return
    peer = connection.wg_peer
    lan = router_lan(peer, urlsplit(connection.endpoint))
    if (peer.deleting or peer.router_id != connection.router_id or connection.endpoint != auto_endpoint(peer, lan)
            or peer.tunnel[0] != "online"):
        raise OSError("Waiting for WireGuard")
    if not pending_profile(connection).exists():
        raise OSError("Stale enrollment")
    if paired_name:
        if lan or not (DEVICE_NAME.fullmatch(paired_name) or NDNS_NAME.fullmatch(paired_name)):
            raise OSError("Invalid pairing")
        return f"https://{paired_name}:443", "", None
    remembered = None
    # Manual LAN profiles stay on that address. No tokens on automatic HTTP.
    if lan:
        endpoint, pin = connection.endpoint, read_peer_pin(peer, lan)
    else:
        from .wg_rejoin import recall
        if connection.auth_method == "digest" and connection.password.startswith("fernet$"):
            remembered = recall(connection)
        endpoint, pin = choose_access(peer, remembered=remembered, wg_auto_lan=connection.wg_auto_lan,
                                      wg_auto_http=connection.wg_auto_http and connection.auth_method == "digest")
    if endpoint != connection.endpoint or not pin:
        # A change of address or protocol needs a successful RCI response.
        return endpoint, pin, remembered if remembered and remembered.endpoint == endpoint else None
    # Keep first-contact pinning for the original IP, even if login then fails.
    if not pending_profile(connection).update(wg_tls_pin=pin, wg_auto_http=False, wg_auto_lan=None):
        raise OSError("Stale enrollment")
    connection.wg_tls_pin = pin
    connection.wg_auto_http = False
    connection.wg_auto_lan = None


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, *args, pin, **kwargs):
        self.pin = pin
        super().__init__(*args, **kwargs)

    def connect(self):
        super().connect()
        try:
            actual = fingerprint(self.sock.getpeercert(binary_form=True))
            if not secrets.compare_digest(actual, self.pin):
                raise ssl.SSLCertVerificationError("WireGuard certificate changed")
        except Exception:
            self.close()
            raise


class VerifiedHTTPS(http.client.HTTPSConnection):
    """Normal PKI checks plus continuity of the public key for a remembered name."""

    def __init__(self, host, *, handler, **kwargs):
        self.handler = handler
        super().__init__(host, **kwargs)

    def connect(self):
        super().connect()
        try:
            cert = x509.load_der_x509_certificate(self.sock.getpeercert(binary_form=True))
            public = cert.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            key = hashlib.sha256(public).hexdigest()
            expected = self.handler.expected_key
            if expected and not secrets.compare_digest(expected, key):
                raise ssl.SSLCertVerificationError("WireGuard TLS identity changed")
            self.handler.verified_key = key
        except Exception:
            self.close()
            raise


class PeerHandler(HTTPSHandler, HTTPHandler):
    """Replace both default handlers so an opener cannot leave this origin."""

    def __init__(self, endpoint, peer_ip, pin="", expected_key=""):
        self.origin = urlsplit(endpoint)
        self.peer_ip = peer_ip
        self.pin = pin
        self.expected_key = expected_key
        self.verified_key = ""
        if expected_key and (pin or self.origin.scheme != "https" or self.origin.port != 443):
            raise OSError("Invalid WireGuard TLS recovery")
        self.destination = peer_ip
        if self.origin.hostname != peer_ip and self.origin.hostname == lan_address(peer_ip):
            self.destination = self.origin.hostname
            if endpoint not in (f"https://{self.destination}:443", f"http://{self.destination}:80"):
                raise OSError("Unexpected LAN endpoint")
        if pin:
            if not valid_pin(pin) or endpoint != f"https://{self.destination}:443":
                raise OSError("Unexpected TLS pin")
            super().__init__(context=pin_context())
        else:
            super().__init__(context=ssl.create_default_context() if self.origin.scheme == "https" else None)

    def http_open(self, request):
        if request.type != self.origin.scheme or request.host != self.origin.netloc:
            raise OSError("Unexpected WireGuard origin")
        return self.do_open(self.connection, request)

    https_open = http_open

    def connection(self, host, **kwargs):
        # Keep the original name for Host, SNI, cookies and certificate checks.
        # Only the TCP dial changes. Never look up the name or use a proxy.
        if self.pin:
            conn = PinnedHTTPS(host, context=self._context, pin=self.pin, **kwargs)
        elif self.origin.scheme == "https":
            if self.expected_key or (self.origin.port == 443 and (
                    DEVICE_NAME.fullmatch(self.origin.hostname) or NDNS_NAME.fullmatch(self.origin.hostname))):
                conn = VerifiedHTTPS(host, handler=self, context=self._context, **kwargs)
            else:
                conn = http.client.HTTPSConnection(host, context=self._context, **kwargs)
        else:
            conn = http.client.HTTPConnection(host, **kwargs)
        conn._create_connection = self.connect_peer
        return conn

    def connect_peer(self, address, timeout, source_address):
        if address != (self.origin.hostname, self.origin.port) or ip_address(self.peer_ip) not in network():
            raise OSError("Unexpected WireGuard destination")
        if self.destination != self.peer_ip and self.destination != lan_address(self.peer_ip):
            raise OSError("WireGuard LAN isolation changed")
        sock = device_socket(self.peer_ip) if settings.WG_LAN_SLOTS else device_socket()
        try:
            sock.settimeout(min(timeout, 8))
            sock.connect((self.destination, self.origin.port))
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


def handlers(endpoint, peer_ip=None, pin="", expected_key=""):
    if peer_ip is not None:
        return [ProxyHandler({}), PeerHandler(endpoint, peer_ip, pin, expected_key), NoRedirect()]
    if endpoint.startswith("http://"):
        raise OSError("HTTP requires a WireGuard peer")
    if settings.WG_ENDPOINT:
        return [ProxyHandler({}), ExternalHandler(context=ssl.create_default_context()), NoRedirect()]
    return [HTTPSHandler(context=ssl.create_default_context())]
