"""Login protocols for registered local web apps. No redirects or discovery."""
import hashlib
import json
from http.cookies import SimpleCookie

from aiohttp import BasicAuth
from cryptography.fernet import InvalidToken
from django.views.decorators.debug import sensitive_variables
from yarl import URL

from .models import LocalApp
from .secrets import decrypt_secret, encrypt_secret

Mode = LocalApp.LoginMode
SESSION_MODES = {Mode.AWG, Mode.AWG_ENTWARE, Mode.HYDRA, Mode.ROUTER_AUTO}


class LoginError(Exception):
    """Only allow panel-generated, non-sensitive diagnostics in the browser."""
    hint = ""

    @classmethod
    def awg(cls, method, status, code=""):
        error = cls()
        account = "Entware" if method == Mode.AWG_ENTWARE else "Keenetic"
        if status == 429:
            error.hint = "AWG Manager временно ограничил вход. Подождите несколько минут."
        elif status == 401:
            error.hint = f"AWG Manager отклонил логин или пароль {account}. Проверьте данные в настройках приложения."
        elif status == 503:
            error.hint = f"AWG Manager не может проверить учётную запись {account}. Проверьте доступность службы."
        elif status == 403 and method == Mode.AWG_ENTWARE and code == "WEAK_PASSWORD":
            error.hint = "AWG Manager отклонил слабый пароль Entware. Смените его в Entware и обновите данные приложения."
        else:
            error.hint = f"AWG Manager не подтвердил вход через {account}. Проверьте поддержку этого способа в приложении."
        return error


def binding(app):
    scope = ["local-app", app.peer_id, app.scheme, app.port, app.login_mode]
    return scope + [app.lan_ip] if app.lan_ip else scope


@sensitive_variables()
def seal_credentials(app, login, password):
    return encrypt_secret(json.dumps([binding(app), login, password]))


@sensitive_variables()
def credentials(app):
    try:
        if app.login_mode == Mode.ROUTER_AUTO:
            from .wg_transport import app_target
            app_target(app)
            rci = app.peer.rci
            return rci.username, decrypt_secret(rci.password.removeprefix("fernet$"))
        scope, login, password = json.loads(decrypt_secret(app.encrypted_credentials))
        if scope == binding(app) and login and password:
            return login, password
    except (InvalidToken, ValueError, TypeError):
        pass
    raise LoginError()


def session_cookies(host_id, ciphertext):
    try:
        key, values = json.loads(decrypt_secret(ciphertext))
        if key == host_id and isinstance(values, dict):
            return values
    except (InvalidToken, ValueError, TypeError):
        pass
    raise LoginError()


def update_cookies(result, values, response, mode):
    for line in result.headers.getall("Set-Cookie", []):
        parsed = SimpleCookie()
        parsed.load(line)
        for key, morsel in parsed.items():
            expired = morsel["max-age"] == "0" or not morsel.value
            if expired:
                values.pop(key, None)
            else:
                values[key] = morsel.value
            # HRweb reads this non-session cookie for X-CSRF, EventSource and WS.
            # Its authenticated session stays on the server.
            if mode == Mode.HYDRA and key == "csrf" and not morsel["httponly"]:
                response.set_cookie("csrf", morsel.value, secure=True, samesite="Strict",
                                    max_age=0 if expired else 900, path="/")
    if len(values) > 32 or len(json.dumps(values)) > 16384:
        raise LoginError()


@sensitive_variables()
def upstream_headers(mode, auth, headers):
    for name in ("Authorization", "X-NDMA-TKN"):
        headers.pop(name, None)
    if mode == Mode.BASIC:
        headers["Authorization"] = BasicAuth(*auth, encoding="utf-8").encode()
    elif mode in SESSION_MODES:
        jar = SimpleCookie()
        for key, value in auth.items():
            jar[key] = value
        if jar:
            headers["Cookie"] = jar.output(header="", sep=";").strip()
    else:
        raise LoginError()


@sensitive_variables()
def keenetic_response(username, password, realm, challenge):
    digest = hashlib.md5(f"{username}:{realm}:{password}".encode(), usedforsecurity=False).hexdigest()
    return hashlib.sha256(f"{challenge}{digest}".encode()).hexdigest()


async def login_data(result):
    body = bytearray()
    async for part in result.content.iter_chunked(4096):
        body.extend(part)
        if len(body) > 16384:
            raise LoginError()
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise LoginError() from None


@sensitive_variables()
async def router_login(client, route, response):
    username, password = route.auth
    origin = route.upstream
    values = {}
    headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
    options = dict(allow_redirects=False, timeout=12, headers=headers)
    async with client.get(origin + "/auth", **options) as challenge:
        realm = challenge.headers.get("X-NDM-Realm")
        nonce = challenge.headers.get("X-NDM-Challenge")
        if challenge.status != 401 or not realm or not nonce:
            raise LoginError()
        update_cookies(challenge, values, response, route.mode)
    headers.update(Origin=str(URL(origin).origin()), Referer=origin + "/")
    upstream_headers(route.mode, values, headers)
    payload = {"login": username, "password": keenetic_response(username, password, realm, nonce)}
    async with client.post(origin + "/auth", json=payload, **options) as result:
        if result.status != 200:
            raise LoginError()
        update_cookies(result, values, response, route.mode)
    if not values:
        raise LoginError()
    # A 200 from /auth alone does not guarantee an authenticated session.
    headers.pop("Cookie", None)
    upstream_headers(route.mode, values, headers)
    async with client.get(origin + "/rci/show/version", **options) as version:
        if version.status != 200:
            raise LoginError()
        data = await login_data(version)
        if not isinstance(data, dict) or not (data.get("title") or data.get("release")):
            raise LoginError()
        update_cookies(version, values, response, route.mode)
        if not values:
            raise LoginError()
    return values


@sensitive_variables()
async def login(client, route, response):
    if route.mode == Mode.ROUTER_AUTO:
        return await router_login(client, route, response)
    username, password = route.auth
    fields = {"login": username, "password": password}
    if route.mode == Mode.HYDRA:
        path, payload = "/login", {"data": fields}
    elif route.mode in (Mode.AWG, Mode.AWG_ENTWARE):
        fields["method"] = "entware" if route.mode == Mode.AWG_ENTWARE else "router"
        path, payload = "/api/auth/login", {"json": fields}
    else:
        raise LoginError()
    headers = {"Accept": "application/json", "Accept-Encoding": "identity",
               "Origin": route.upstream, "Referer": route.upstream + "/"}
    async with client.post(route.upstream + path, headers=headers, allow_redirects=False,
                           timeout=12, **payload) as result:
        if result.status != 200:
            if route.mode in (Mode.AWG, Mode.AWG_ENTWARE):
                detail = {}
                if result.status == 403 and result.content_type == "application/json":
                    try:
                        detail = await login_data(result)
                    except LoginError:
                        pass
                code = detail.get("code") if isinstance(detail, dict) else ""
                raise LoginError.awg(route.mode, result.status, code)
            raise LoginError()
        data = await login_data(result)
        if not isinstance(data, dict) or data.get("success") is not True:
            raise LoginError()
        values = {}
        update_cookies(result, values, response, route.mode)
        if route.mode == Mode.HYDRA:
            if not (values.keys() - {"csrf", "theme"}):
                raise LoginError()
        elif not values.get("awg_session"):
            raise LoginError()
        return values
