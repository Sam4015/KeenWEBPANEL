from copy import copy
import http.client
import json
import re
import ssl
import time
from http.cookiejar import CookieJar
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import (
    HTTPCookieProcessor,
    HTTPDigestAuthHandler,
    HTTPPasswordMgrWithDefaultRealm,
    Request,
    build_opener,
)

from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from panel.models import Connection, WireGuardPeer
from panel.wireguard import HubError
from panel.wg_onboarding import LoginBusy, login_lock, next_check
from panel.wg_transport import (HTTPUnreachable, REJOIN_FAILED, SNI_REQUIRED, enroll, handlers as transport_handlers, pending_profile,
                                security_level_denied, tls_diagnostic, valid_endpoint)
from panel.secrets import decrypt_secret
from panel.wg_auth import keenetic_response


def https_opener(endpoint="", username="", password="", auth_method="digest", *, peer_ip=None, pin="", expected_key=""):
    handlers = transport_handlers(endpoint, peer_ip, pin, expected_key)
    if auth_method == "token" and password:
        opener = build_opener(*handlers)
        opener.addheaders.append(("X-NDMA-TKN", password))
        return opener
    if username and auth_method == "digest":
        password_manager = HTTPPasswordMgrWithDefaultRealm()
        password_manager.add_password(None, endpoint, username, password)
        handlers.append(HTTPDigestAuthHandler(password_manager))
    return build_opener(*handlers)


def _endpoint_url(endpoint_url, path):
    endpoint = urlsplit(endpoint_url)
    return urlunsplit((endpoint.scheme, endpoint.netloc, endpoint.path.rstrip("/") + path, "", ""))


def _rci_url(connection, path):
    return _endpoint_url(connection.endpoint, path)


WG_LOGIN_REFUSED = "Keenetic отклонил вход (HTTP 401). Проверьте логин и пароль от веб-интерфейса роутера."


def password_opener(endpoint, username, password, *, peer_ip=None, pin="", expected_key=""):
    """Use Keenetic's interactive RCI password challenge, with legacy Digest fallback."""
    cookies = CookieJar()
    opener = build_opener(*transport_handlers(endpoint, peer_ip, pin, expected_key), HTTPCookieProcessor(cookies))
    auth_url = _endpoint_url(endpoint, "/auth")
    try:
        challenge_response = opener.open(auth_url, timeout=15)
    except HTTPError as error:
        if peer_ip and (300 <= error.code < 400 or security_level_denied(error)):
            raise
        challenge_response = error

    with challenge_response:
        headers = challenge_response.headers or {}
        realm = headers.get("X-NDM-Realm", "")
        challenge = headers.get("X-NDM-Challenge", "")
    if not realm or not challenge:
        return https_opener(endpoint, username, password, "digest", peer_ip=peer_ip, pin=pin, expected_key=expected_key)

    response_hash = keenetic_response(username, password, realm, challenge)
    request = Request(
        auth_url,
        data=json.dumps({"login": username, "password": response_hash}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with opener.open(request, timeout=15):
        # Distinguish a rejected login from a rejected session on the next RCI request.
        opener.keenetic_login_completed = True
        return opener


def connection_opener(connection, *, expected_key=""):
    if not valid_endpoint(connection, urlsplit(connection.endpoint)):
        raise OSError("Invalid RCI endpoint")
    password = decrypt_secret(connection.password.removeprefix("fernet$")) if connection.password else ""
    peer_ip = connection.wg_peer.ip if connection.wg_peer_id else None
    options = {"peer_ip": peer_ip}
    if expected_key:
        options["expected_key"] = expected_key
    if connection.wg_tls_pin:
        options["pin"] = connection.wg_tls_pin
    if connection.auth_method == "token":
        return https_opener(connection.endpoint, connection.username, password, "token", **options)
    if connection.username and password:
        return password_opener(connection.endpoint, connection.username, password, **options)
    return https_opener(connection.endpoint, **options)


def probe_connection(connection, *, session=None, paired_name=None, expected_key=""):
    if connection.wg_tls_pin == "pending":
        try:
            discovered = enroll(connection, paired_name=paired_name)
            if discovered:
                if not pending_profile(connection).exists():
                    raise OSError("Stale enrollment")
                candidate = copy(connection)
                candidate.endpoint, candidate.wg_tls_pin, remembered = discovered
                http = candidate.endpoint.startswith("http://")
                candidate.wg_peer = copy(connection.wg_peer)
                candidate.wg_peer.firewall_http = http
                ok, version = probe_connection(candidate, session=session, expected_key=remembered.key if remembered else "")
                if not ok:
                    connection.diagnostic_message = (candidate.diagnostic_message or
                                                     "Не удалось подтвердить вход в RCI через WireGuard.")
                    return False, ""
                # Save only after the router has answered RCI. No network I/O in this transaction.
                changes = dict(endpoint=candidate.endpoint, wg_tls_pin=candidate.wg_tls_pin,
                               wg_auto_lan=None, wg_auto_http=False)
                with transaction.atomic():
                    if not pending_profile(connection).update(**changes):
                        raise OSError("Stale enrollment")
                    if remembered and not remembered.consume(connection):
                        raise OSError("Stale WireGuard recovery")
                    WireGuardPeer.objects.filter(pk=connection.wg_peer_id).update(firewall_http=http)
                connection.wg_peer.firewall_http = http
                for field, value in changes.items():
                    setattr(connection, field, value)
                return True, version
        except HubError as error:
            if session is not None and isinstance(error, HTTPUnreachable):
                session["retry_setup"] = True
            connection.diagnostic_message = str(error)
            return False, ""
        except (OSError, ValueError) as error:
            if connection.wg_peer.tunnel[0] != "online":
                connection.diagnostic_message = "Ожидаем подключения WireGuard. Управление настроится автоматически."
            else:
                connection.diagnostic_message = tls_diagnostic(error)
                if session is not None and isinstance(error, (TimeoutError, ConnectionRefusedError)):
                    session["retry_setup"] = True
            return False, ""
    endpoint = urlsplit(connection.endpoint)
    if not valid_endpoint(connection, endpoint):
        return False, ""
    version_url = urlunsplit((endpoint.scheme, endpoint.netloc, endpoint.path.rstrip("/") + "/rci/show/version", "", ""))
    opener = None
    try:
        opener = connection_opener(connection, expected_key=expected_key) if expected_key else connection_opener(connection)
        with opener.open(version_url, timeout=15) as response:
            data = json.loads(response.read(65536))
        if not isinstance(data, dict):
            return not connection.wg_peer_id, ""
        if session is not None:
            session.update(opener=opener, version=data)
        version = data.get("title") or data.get("release") or ""
        return bool(version) or not connection.wg_peer_id, str(version)[:120]
    except HTTPError as error:
        if connection.wg_peer_id:
            if security_level_denied(error):
                connection.diagnostic_message = (
                    "Keenetic отклонил HTTP (403/0x1210). Выберите «Перейти на HTTPS» в разделе WireGuard."
                    if endpoint.scheme == "http" else
                    "Keenetic отклонил HTTPS (403/0x1210). Проверьте доступ к управлению через WireGuard."
                )
            elif error.code == 401:
                if connection.auth_method == Connection.AuthMethod.TOKEN:
                    connection.diagnostic_message = "RCI отклонил токен (HTTP 401). Проверьте токен и его права."
                elif opener is None:
                    connection.diagnostic_message = WG_LOGIN_REFUSED
                elif getattr(opener, "keenetic_login_completed", False) is True:
                    connection.diagnostic_message = (
                        "После входа RCI отклонил сеанс (HTTP 401). Проверьте доступ учётной записи к RCI."
                    )
                else:
                    connection.diagnostic_message = (
                        "RCI не подтвердил авторизацию (HTTP 401). Проверьте способ входа и права пользователя."
                    )
            elif error.code == 403:
                connection.diagnostic_message = "RCI недоступен (HTTP 403). Проверьте права пользователя."
            elif error.code == 429:
                connection.diagnostic_message = "Слишком много запросов (HTTP 429). Подождите перед следующей проверкой."
            elif 300 <= error.code < 400:
                connection.diagnostic_message = "Перенаправление RCI запрещено. Укажите конечный протокол и порт."
        return not connection.wg_peer_id and error.code in {401, 403, 429}, ""
    except (OSError, ValueError) as error:
        reason = getattr(error, "reason", error)
        if (session is not None and connection.wg_peer_id and endpoint.scheme == "https"
                and opener is None and isinstance(reason, (TimeoutError, ConnectionError, ssl.SSLError))):
            session["tls_unavailable"] = True
        if expected_key and (isinstance(reason, ssl.SSLCertVerificationError) or tls_diagnostic(reason) == SNI_REQUIRED):
            connection.diagnostic_message = REJOIN_FAILED
        elif connection.wg_peer_id and isinstance(reason, ssl.SSLCertVerificationError):
            connection.diagnostic_message = (
                "Сертификат HTTPS изменился или истёк. Проверьте сертификат в настройках доступа."
                if connection.wg_tls_pin else
                "Сертификат HTTPS не прошёл проверку. Проверьте домен роутера, срок и цепочку доверия."
            )
        elif (connection.wg_peer_id and endpoint.scheme == "https" and endpoint.port == 443
              and isinstance(reason, (TimeoutError, ConnectionRefusedError))):
            connection.diagnostic_message = tls_diagnostic(reason)
        elif connection.wg_peer_id and isinstance(reason, ssl.SSLError):
            if tls_diagnostic(reason) == SNI_REQUIRED:
                connection.diagnostic_message = ("Keenetic отклонил имя TLS (SNI). Сверьте домен в настройках доступа."
                                                 if not connection.wg_tls_pin else SNI_REQUIRED)
            else:
                connection.diagnostic_message = "Ошибка TLS. Проверьте, что на выбранном порту роутера включён HTTPS."
        return False, ""


def probe_firmware_update(connection):
    """Compare Keenetic's latest firmware catalog entry with its installed version."""
    endpoint = urlsplit(connection.endpoint)
    if not valid_endpoint(connection, endpoint):
        return None

    url = _rci_url(connection, "/rci/components/list")
    request = Request(
        url,
        data=b"{}",
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        opener = connection_opener(connection)
        with opener.open(request, timeout=45) as response:
            data = json.loads(response.read(1024 * 1024))
        if not isinstance(data, dict):
            return None

        # Firmware catalog discovery is a session-bound background process.
        # Keep the same opener (and its cookies) while polling the same RCI URL.
        for _ in range(45):
            if data.get("continued") is not True:
                break
            time.sleep(1)
            with opener.open(url, timeout=15) as response:
                data = json.loads(response.read(1024 * 1024))
            if not isinstance(data, dict):
                return None

        if data.get("continued") is True:
            return None
        installed = data.get("local")
        latest = data.get("firmware")
        if not isinstance(installed, dict) or not isinstance(latest, dict):
            return None

        installed_version = str(installed.get("title") or installed.get("version") or "").strip()
        latest_version = str(latest.get("title") or latest.get("version") or "").strip()
        installed_key = _firmware_version_key(installed_version)
        latest_key = _firmware_version_key(latest_version)
        if not installed_version or not latest_version or installed_key is None or latest_key is None:
            return None

        available = latest_key > installed_key
        return {
            "available": available,
            "version": latest_version[:120] if available else "",
        }
    except (HTTPError, OSError, URLError, ValueError, TimeoutError):
        return None


def _firmware_version_key(version):
    """Parse common Keenetic titles such as 5.1.10 and 5.2 Beta 4."""
    match = re.fullmatch(
        r"\s*v?(\d+(?:\.\d+)*)\s*(?:(alpha|beta|rc)\s*(\d*)?)?\s*",
        version,
        flags=re.IGNORECASE,
    )
    if not match:
        return None
    numbers = tuple(int(part) for part in match.group(1).split("."))
    numbers += (0,) * max(0, 8 - len(numbers))
    # Stable releases sort above alpha, beta, and release candidates of the same version.
    suffix = ("alpha", "beta", "rc", None).index(
        match.group(2).casefold() if match.group(2) else None,
    )
    suffix_number = int(match.group(3) or 0)
    return numbers, suffix, suffix_number


def command_accepted(response):
    if not 200 <= response.status < 300:
        return False
    body = response.read(65536)
    try:
        result = json.loads(body) if body else {}
    except ValueError:
        return False

    def denied(item):
        if isinstance(item, list):
            return any(map(denied, item))
        if isinstance(item, dict):
            return (bool(item.get("error")) or item.get("status") in ("error", "failed")
                    or any(map(denied, item.values())))
        return False

    return isinstance(result, (dict, list)) and not denied(result)


def request_firmware_update(connection):
    """Ask the router to install its already-confirmed available update."""
    endpoint = urlsplit(connection.endpoint)
    if not valid_endpoint(connection, endpoint):
        return False
    request = Request(
        _rci_url(connection, "/rci/system/update"),
        data=b"{}",
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with connection_opener(connection).open(request, timeout=30) as response:
            if connection.wg_peer_id:
                return command_accepted(response)
            return 200 <= response.status < 400
    except (HTTPError, OSError, URLError, TimeoutError):
        return False


def request_router_reboot(connection):
    """Send the explicit RCI reboot command through this saved connection."""
    endpoint = urlsplit(connection.endpoint)
    if not valid_endpoint(connection, endpoint):
        return False
    request = Request(
        _rci_url(connection, "/rci/system/reboot"),
        data=b"{}",
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with connection_opener(connection).open(request, timeout=15) as response:
            if connection.wg_peer_id:
                return command_accepted(response)
            return 200 <= response.status < 400
    except (HTTPError, OSError, URLError, TimeoutError):
        return False


def probe_system(connection, *, opener=None, timeout=15):
    endpoint = urlsplit(connection.endpoint)
    if not valid_endpoint(connection, endpoint):
        return {"_error": "configuration"}
    system_url = urlunsplit((endpoint.scheme, endpoint.netloc, endpoint.path.rstrip("/") + "/rci/show/system", "", ""))
    try:
        opener = opener or connection_opener(connection)
        with opener.open(system_url, timeout=timeout) as response:
            data = json.loads(response.read(65536))
        return data if isinstance(data, dict) else {"_error": "invalid_response"}
    except HTTPError as error:
        if error.code == 401:
            return {"_error": "auth"}
        if error.code == 403:
            detail = error.headers.get("X-Detail", "") if error.headers else ""
            if "0x14" in detail or "Access Denied" in detail:
                return {"_error": "remote_access"}
            return {"_error": "forbidden"}
        if error.code == 404:
            return {"_error": "endpoint"}
        return {"_error": "router_error" if error.code >= 500 else "http"}
    except (OSError, http.client.HTTPException):
        return {"_error": "network"}
    except (ValueError, RecursionError):
        return {"_error": "invalid_response"}


def _interface_records(data):
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if not isinstance(data, dict):
        return []

    if any(key in data for key in ("id", "interface-name", "interface_name")):
        return [data]
    for key in ("interface", "interfaces", "result"):
        nested = data.get(key)
        if isinstance(nested, list):
            return [item for item in nested if isinstance(item, dict)]
        if isinstance(nested, dict):
            if any(key in nested for key in ("id", "interface-name", "interface_name")):
                return [nested]
            if nested and all(isinstance(item, dict) for item in nested.values()):
                return [{"id": key, **item} for key, item in nested.items()]

    if data and all(isinstance(item, dict) for item in data.values()):
        return [{"id": key, **item} for key, item in data.items()]
    return []


def _interface_uptime(seconds):
    if seconds is None:
        return "Неизвестно"
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60
    parts = []
    if days:
        parts.append(f"{days} д")
    if hours or days:
        parts.append(f"{hours} ч")
    if minutes or not parts:
        parts.append(f"{minutes} мин")
    return " ".join(parts)


def normalize_interfaces(data):
    interfaces = []
    for item in _interface_records(data):
        name = str(item.get("interface-name") or item.get("interface_name") or item.get("name") or item.get("id") or "").strip()
        if not name:
            continue

        connected = item.get("connected")
        if isinstance(connected, bool):
            is_connected = connected
        elif isinstance(connected, str) and connected.lower() in {"yes", "true", "up", "connected"}:
            is_connected = True
        elif isinstance(connected, str) and connected.lower() in {"no", "false", "down", "disconnected"}:
            is_connected = False
        else:
            is_connected = None

        state = str(item.get("state") or "").lower()
        link = str(item.get("link") or "").lower()
        if is_connected is True:
            status, status_key = "Подключён", "online"
        elif is_connected is False or state == "down" or link == "down":
            status, status_key = "Отключён", "offline"
        elif state == "up" or link == "up":
            status, status_key = "Активен", "online"
        else:
            status, status_key = "Неизвестно", "unknown"

        uptime = _number(item.get("uptime"))
        interfaces.append({
            "name": name[:120],
            "description": str(item.get("description") or "")[:160],
            "type": str(item.get("type") or item.get("interface-type") or item.get("interface_type") or "")[:60],
            "status": status,
            "status_key": status_key,
            "uptime_seconds": uptime,
            "uptime_display": _interface_uptime(uptime),
            "rci_id": str(item.get("id") or name)[:120],
            **({"ipv4": item["address"]} if isinstance(item.get("address"), str)
               and len(item["address"]) <= 18 and
               {str(item.get("id", "")).casefold(), name.casefold()} & {"home", "bridge0"} else {}),
            "link_mbps": _number(item.get("speed")) if link != "down" else None,
        })
    return interfaces


def probe_interfaces(connection, *, opener=None, timeout=15, matches=None):
    endpoint = urlsplit(connection.endpoint)
    if not valid_endpoint(connection, endpoint):
        return {"_error": "configuration"}
    try:
        opener = opener or connection_opener(connection)
        with opener.open(_rci_url(connection, "/rci/show/interface"), timeout=timeout) as response:
            data = json.loads(response.read(131072))
        interfaces = normalize_interfaces(data)
        if not interfaces:
            return {"_error": "invalid_response"}
        if matches is not None:
            from panel.wg_pairing import match
            target = match(connection, _interface_records(data), opener)
            if target:
                matches.append(target)
        return {"interfaces": interfaces}
    except HTTPError as error:
        if error.code == 401:
            return {"_error": "auth"}
        if error.code == 403:
            detail = error.headers.get("X-Detail", "") if error.headers else ""
            if "0x14" in detail or "Access Denied" in detail:
                return {"_error": "remote_access"}
            return {"_error": "forbidden"}
        if error.code == 404:
            return {"_error": "endpoint"}
        return {"_error": "router_error" if error.code >= 500 else "http"}
    except (OSError, http.client.HTTPException):
        return {"_error": "network"}
    except (ValueError, RecursionError):
        return {"_error": "invalid_response"}


def _number(value):
    try:
        return max(0, int(float(value)))
    except (TypeError, ValueError, OverflowError):
        return None


def _pair(data, pair_key, total_key, free_key):
    pair = data.get(pair_key)
    if isinstance(pair, str) and "/" in pair:
        used, total = pair.split("/", 1)
        used, total = _number(used), _number(total)
        if used is not None and total is not None:
            return min(used, total), total
    total, free = _number(data.get(total_key)), _number(data.get(free_key))
    if total is not None and free is not None:
        return max(0, total - min(total, free)), total
    return None, None


def system_fields(connection, data, checked_at):
    connection.hostname = str(data.get("hostname") or "")[:120]
    connection.cpu_load = min(100, _number(data.get("cpuload"))) if _number(data.get("cpuload")) is not None else None
    connection.memory_used_kb, connection.memory_total_kb = _pair(data, "memory", "memtotal", "memfree")
    connection.swap_used_kb, connection.swap_total_kb = _pair(data, "swap", "swaptotal", "swapfree")
    connection.uptime_seconds = _number(data.get("uptime"))
    connection.diagnostics_at = checked_at
    connection.diagnostic_message = "Данные получены от роутера"
    return ["hostname", "cpu_load", "memory_used_kb", "memory_total_kb", "swap_used_kb",
            "swap_total_kb", "uptime_seconds", "diagnostics_at", "diagnostic_message"]


def update_system_diagnostics(connection, data, checked_at):
    connection.save(update_fields=system_fields(connection, data, checked_at))


def read_status(connection, *, timeout=15, upgrade=False, manual_https=False, paired_name=None,
                matches=None, expected_key=""):
    """Read diagnostics with the same login, also for an unsaved access profile."""
    now = timezone.now()
    session = {}
    connection.diagnostic_message = ""
    connection.https_issue = ""
    enrolling = connection.wg_tls_pin == "pending"
    online, version = probe_connection(connection, session=session, paired_name=paired_name,
                                       expected_key=expected_key)
    # An explicitly selected HTTP address gets its first check as requested.
    # Automatic enrollment can use the authenticated session straight away.
    if (online and upgrade and connection.wg_peer_id and connection.endpoint.startswith("http://")
            and (manual_https or enrolling or connection.checked_at or not connection.pk)
            and (manual_https or not connection.wg_https_paused)):
        from panel.wg_upgrade import promote, verified_https
        result = verified_https(connection, session, just_tried_tls=enrolling or not connection.pk,
                                automatic_at=None if manual_https else now)
        if result:
            candidate, secure = result
            # The access form validates an unsaved profile and commits it itself.
            if not connection.pk or promote(connection, candidate):
                connection.endpoint, connection.wg_tls_pin = candidate.endpoint, candidate.wg_tls_pin
                connection.wg_auto_http, connection.wg_auto_lan = False, None
                connection.wg_peer.firewall_http = False
                connection.wg_https_misses, connection.wg_https_last_try = 0, None
                session = secure
    connection.status = Connection.Status.ONLINE if online else Connection.Status.OFFLINE
    if connection.wg_tls_pin == "pending" and connection.wg_peer_id and not connection.wg_peer.handshake:
        connection.status = Connection.Status.UNKNOWN
    connection.checked_at = now
    update_fields = ["status", "checked_at"]
    if not manual_https and session.get("https_missing"):
        connection.wg_https_misses += 1
        update_fields.extend(["wg_https_misses", "wg_https_last_try"])
    if version:
        connection.firmware = version
        connection.firmware_at = now
        update_fields.extend(["firmware", "firmware_at"])

    if online:
        if connection.wg_peer_id:
            from panel.wg_rejoin import identity
            connection.wg_tls_identity = identity(connection, session.get("opener"))
            update_fields.append("wg_tls_identity")
        data = session.get("version", {})
        model = str(data.get("model") or "").strip()
        code = str(data.get("device") or "").strip()
        if model or code:
            if model and code and code.casefold() not in model.casefold():
                model = f"{model} ({code})"
            connection.device_model = (model or code)[:120]
            update_fields.append("device_model")
        opener = session.get("opener")
        system = probe_system(connection, opener=opener, timeout=timeout)
        if "_error" not in system:
            update_fields.extend(system_fields(connection, system, now))

        interfaces = probe_interfaces(connection, opener=opener, timeout=timeout, matches=matches)
        if "interfaces" in interfaces:
            connection.interfaces_data = interfaces["interfaces"]
            connection.interfaces_at = now
            connection.diagnostic_message = f"Получено интерфейсов: {len(connection.interfaces_data)}"
            update_fields.extend(["interfaces_data", "interfaces_at"])
        else:
            connection.diagnostic_message = {
                "auth": "RCI отклонил доступ. Проверьте логин и права; на KeeneticOS 5.1.9+ может потребоваться токен.",
                "remote_access": "Удалённый доступ к GUI запрещён (403/0x14). Разрешите его в настройках роутера («Пользователи и доступ»).",
                "forbidden": "RCI вернул 403: проверьте адрес интерфейса роутера и права доступа.",
                "endpoint": "Команда интерфейсов не найдена по этому адресу RCI",
                "configuration": "Проверьте HTTPS-адрес подключения",
                "network": "Нет ответа от интерфейса RCI",
                "router_error": "Роутер вернул ошибку при чтении интерфейсов",
                "http": "Не удалось прочитать интерфейсы роутера",
                "invalid_response": "Роутер вернул интерфейсы в неизвестном формате",
            }.get(interfaces["_error"], "Интерфейсы роутера не получены")
    else:
        connection.diagnostic_message = connection.diagnostic_message or (
            "RCI недоступен. Проверьте туннель, порт и права доступа."
            if connection.wg_peer_id else "Роутер не ответил на проверку"
        )

    fields = {field: getattr(connection, field) for field in update_fields + ["diagnostic_message"]}
    fields.update(next_check(connection, session.get("retry_setup")))
    return fields


def refresh_connection(connection, *, manual_https=False):
    if not connection.wg_peer_id:
        return _refresh(connection, manual_https)
    try:
        with login_lock(connection.wg_peer_id):
            # A queued job may outlive its profile, a password change or a rekey.
            if not Connection.objects.filter(
                    pk=connection.pk, wg_peer_id=connection.wg_peer_id,
                    wg_peer__public=connection.wg_peer.public, wg_peer__deleting=False,
                    wg_peer__enabled=True, wg_setup_started=connection.wg_setup_started,
                    wg_retry_at=connection.wg_retry_at,
                    endpoint=connection.endpoint, wg_tls_pin=connection.wg_tls_pin,
                    username=connection.username, password=connection.password,
                    auth_method=connection.auth_method).exists():
                return connection
            return _refresh(connection, manual_https)
    except LoginBusy:
        return connection


def _refresh(connection, manual_https, paired_name=None):
    was_online = connection.status == Connection.Status.ONLINE
    # Match only during an ordinary refresh of an already working HTTPS
    # tunnel. A first login must never recursively trigger another pairing.
    matches = [] if (was_online and connection.wg_peer_id and not manual_https
                     and connection.endpoint.startswith("https://") and not connection.wg_tls_pin) else None
    fields = read_status(connection, upgrade=True, manual_https=manual_https,
                         paired_name=paired_name, matches=matches)
    if connection.wg_peer_id:
        # Never overwrite a concurrent change of credentials, endpoint or peer.
        if connection.wg_tls_pin == "pending" and connection.status == "unknown":
            fields["checked_at"] = connection.checked_at = None
        current = Connection.objects.filter(
            pk=connection.pk, wg_peer_id=connection.wg_peer_id, wg_peer__public=connection.wg_peer.public,
            wg_peer__deleting=False, wg_tls_pin=connection.wg_tls_pin, endpoint=connection.endpoint,
            wg_auto_lan=connection.wg_auto_lan, wg_auto_http=connection.wg_auto_http,
            username=connection.username, auth_method=connection.auth_method, password=connection.password,
        )
        if "wg_https_misses" in fields:
            current = current.filter(wg_https_last_try=connection.wg_https_last_try)
        updated = current.update(**fields)
        if updated:
            for field in ("wg_setup_started", "wg_retry_at", "wg_retries"):
                if field in fields:
                    setattr(connection, field, fields[field])
        if updated and matches:
            from panel.wg_pairing import finish
            finish(connection, matches[0], _refresh)
        if updated and not was_online and connection.status == Connection.Status.ONLINE:
            # Also cover a first login via the manual check button.
            from panel.wg_firewall import pending
            pending(connection.wg_peer)
    else:
        connection.save(update_fields=list(fields))
    return connection


def probe_panel(panel):
    opener = https_opener(f"https://{panel.domain}/")
    try:
        with opener.open(f"https://{panel.domain}/", timeout=12) as response:
            return 200 <= response.status < 400
    except HTTPError as error:
        return error.code in {401, 403, 429}
    except (OSError, URLError, TimeoutError):
        return False


class Command(BaseCommand):
    help = "Check Keenetic router RCI connections and diagnostics."

    def handle(self, *args, **options):
        # wg_check owns the WireGuard schedule, including initial enrollment.
        for connection in Connection.objects.filter(wg_peer__isnull=True).select_related("router").iterator():
            refresh_connection(connection)
