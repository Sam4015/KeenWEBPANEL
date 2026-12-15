"""Login protocols for registered local web apps. No redirects or discovery."""
import json
from http.cookies import SimpleCookie

from aiohttp import BasicAuth
from cryptography.fernet import InvalidToken
from django.views.decorators.debug import sensitive_variables

from .models import LocalApp
from .secrets import decrypt_secret, encrypt_secret

Mode = LocalApp.LoginMode
SESSION_MODES = {Mode.AWG, Mode.AWG_ENTWARE, Mode.HYDRA}


class LoginError(Exception):
    """Do not propagate upstream messages, cookies or credentials to the browser."""


def binding(app):
    scope = ["local-app", app.peer_id, app.scheme, app.port, app.login_mode]
    return scope + [app.lan_ip] if app.lan_ip else scope


@sensitive_variables()
def seal_credentials(app, login, password):
    return encrypt_secret(json.dumps([binding(app), login, password]))


@sensitive_variables()
def credentials(app):
    try:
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
async def login(client, route, response):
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
            raise LoginError()
        body = bytearray()
        async for part in result.content.iter_chunked(4096):
            body.extend(part)
            if len(body) > 16384:
                raise LoginError()
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            raise LoginError() from None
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
