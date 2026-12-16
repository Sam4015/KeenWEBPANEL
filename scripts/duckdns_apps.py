#!/usr/bin/python3
"""Root-only Certbot DNS-01 hooks and activation for an existing DuckDNS hub."""
import argparse
import fcntl
import getpass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import time
from urllib.parse import urlencode

CONF = Path("/etc/keen-wg")
LIB = Path("/usr/local/lib/keen-wg")
TOKEN = CONF / "duckdns.token"
HOOK = LIB / "duckdns_apps.py"
ACTIVATE = LIB / "activate-hub.py"
ACTIVATE_SHA = "a7de2658cb7576ab6e615c655075ce284d30f64fe626a76495898c3538b8a121"
CERT = "keen-wg-apps"
CERT_ROOT = Path("/etc/letsencrypt")
RESOLVERS = (("dns.google", "/resolve"), ("cloudflare-dns.com", "/dns-query"))


class SetupError(Exception):
    pass


def require(ok, message):
    if not ok:
        raise SetupError(message)


def private(path, directory=False):
    st = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077,
            f"Проверьте владельца root и закрытые права на {path}.")


def domain():
    path = CONF / "panel.env"
    private(path)
    names = re.findall(r"^WG_ENDPOINT=(.+)$", path.read_text(), re.M)
    require(len(names) == 1 and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.duckdns\.org", names[0]),
            "Нужен адрес хаба вида имя.duckdns.org.")
    return names[0]


def valid_token(value):
    require(re.fullmatch(r"[a-zA-Z0-9-]{20,128}", value), "Проверьте формат токена DuckDNS.")
    return value


def token():
    private(TOKEN)
    return valid_token(TOKEN.read_text().strip())


def https(host, path):
    # No forwarding, redirects, environment proxies or subprocess arguments.
    conn = http.client.HTTPSConnection(host, timeout=9)
    try:
        conn.request("GET", path, headers={"Accept": "application/dns-json" if host != "www.duckdns.org" else "*/*"})
        response = conn.getresponse()
        data = response.read(65537)
        require(response.status == 200 and len(data) <= 65536, "Ошибка ответа DNS API.")
        return data
    finally:
        conn.close()


def txt(name):
    for resolver, path in RESOLVERS:
        try:
            data = json.loads(https(resolver, path + "?" + urlencode({"name": name, "type": "TXT"})))
            if data["Status"] != 0 or data.get("TC"):
                continue
            rows = data.get("Answer", [])
            if not rows or any(row["type"] != 16 or row["name"].rstrip(".").lower() != name for row in rows):
                continue
            return {row["data"].strip('"') for row in rows if row["data"].strip('"')}
        except (OSError, http.client.HTTPException, SetupError, KeyError, TypeError, ValueError):
            continue
    raise SetupError("Не удалось проверить TXT DuckDNS. Проверьте DNS и доступ по HTTPS.")


def fresh_txt(host):
    # DuckDNS shares one TXT across every subdomain. Avoid stale recursive cache.
    return txt(secrets.token_hex(12) + "." + host)


def update(host, value, clear=False):
    params = {"domains": host.split(".")[0], "token": token(), "txt": value}
    if clear:
        params["clear"] = "true"
    try:
        result = https("www.duckdns.org", "/update?" + urlencode(params))
    except Exception:
        raise SetupError("Нет подтверждения от DuckDNS. Проверьте TXT перед повтором.") from None
    require(result.strip() == b"OK", "DuckDNS отклонил обновление TXT. Проверьте токен и домен.")


def challenge(host, cleanup):
    identifier = os.environ.get("CERTBOT_IDENTIFIER") or os.environ.get("CERTBOT_DOMAIN")
    value = os.environ.get("CERTBOT_VALIDATION", "")
    require(identifier in (host, "*." + host) and re.fullmatch(r"[A-Za-z0-9_-]{43}", value),
            "Неверные параметры проверки DNS-01.")
    if cleanup:
        if fresh_txt(host) == {value}:
            update(host, value, clear=True)
        return
    require(not fresh_txt(host), "Общая TXT-запись DuckDNS занята. Не перезаписываю её.")
    update(host, value)
    deadline = time.monotonic() + 210
    while time.monotonic() < deadline:
        time.sleep(10)
        try:
            if txt("_acme-challenge." + host) == {value}:
                time.sleep(15)
                return
        except SetupError:
            continue
    raise SetupError("DNS не подтвердил TXT за отведённое время.")


def install():
    source = Path(__file__).resolve()
    files = [(source, HOOK), (source.with_name("activate-hub.py"), ACTIVATE)]
    require(hashlib.sha256(files[1][0].read_bytes()).hexdigest() == ACTIVATE_SHA,
            "Неверная версия установщика хаба.")
    for src, dest in files:
        if os.path.lexists(dest):
            private(dest)
            require(dest.read_bytes() == src.read_bytes(), f"Уже существует другая версия {dest}.")
        else:
            with dest.open("xb") as out:
                out.write(src.read_bytes())
            dest.chmod(0o700)


def run(*args):
    subprocess.run(args, check=True)


def check_certbot():
    tool = shutil.which("certbot")
    require(tool, "Нужен установленный Certbot.")
    require(subprocess.run(["systemctl", "is-active", "--quiet", "certbot.timer"]).returncode == 0,
            "Проверьте таймер автоматического продления certbot.timer.")
    return tool


def certificate(host):
    tool = check_certbot()
    live = CERT_ROOT / "live" / CERT
    renewal = CERT_ROOT / "renewal" / (CERT + ".conf")

    def configured():
        return renewal.is_file() and all(f"{HOOK} {mode}" in renewal.read_text()
                                         for mode in ("auth", "cleanup", "reload"))

    if os.path.lexists(live) or renewal.exists():
        require(configured(), "Имя сертификата занято другой конфигурацией.")
    else:
        require(not fresh_txt(host), "Общая TXT-запись DuckDNS занята.")
    cmd = f"/usr/bin/python3 -I {HOOK}"
    # A separate wildcard-only lineage avoids simultaneous challenges on the single shared TXT.
    run(tool, "certonly", "--manual", "--preferred-challenges", "dns", "--non-interactive",
        "--cert-name", CERT, "--keep-until-expiring", "-d", "*." + host,
        "--manual-auth-hook", cmd + " auth", "--manual-cleanup-hook", cmd + " cleanup",
        "--deploy-hook", cmd + " reload")
    require((live / "fullchain.pem").is_file() and (live / "privkey.pem").is_file(),
            "Сертификат не найден.")
    require(configured(), "Проверьте сохранение обработчиков продления Certbot.")
    print("Сертификат и настройки продления проверены.", flush=True)


def activate(host, slots):
    private(ACTIVATE)
    private(HOOK)
    require(hashlib.sha256(ACTIVATE.read_bytes()).hexdigest() == ACTIVATE_SHA, "Проверьте установщик хаба.")
    require("WG_LAN_SLOTS=" not in (CONF / "panel.env").read_text(), "Режим LAN уже настроен.")
    require(1 <= slots <= 128, "Неверное количество подключений.")
    require(set(socket.gethostbyname_ex(host)[2]) == set(socket.gethostbyname_ex(secrets.token_hex(16) + "." + host)[2]),
            "Адреса панели и поддоменов не совпадают.")
    run("nginx", "-t")
    if not os.path.lexists(TOKEN):
        require(sys.stdin.isatty() and sys.stderr.isatty(), "Введите токен на VPS в интерактивном терминале.")
        value = valid_token(getpass.getpass("DuckDNS token: ").strip())
        with TOKEN.open("x") as f:
            f.write(value)
    token()
    certificate(host)
    cmd = ["/usr/bin/python3", "-I", ACTIVATE, host, "--apps-domain", host,
           "--cert-name", CERT, "--lan-slots", str(slots)]
    run(*cmd, "--check")
    run(*cmd)
    run("systemctl", "is-active", "--quiet", "keen-wg-proxy.service")
    print("Приложения включены. Войдите в основную панель заново.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "activate", "auth", "cleanup", "reload"))
    parser.add_argument("--slots", type=int, default=8)
    args = parser.parse_args()
    require(os.geteuid() == 0, "Запуск только от root.")
    private(CONF, directory=True)
    private(LIB, directory=True)
    host = domain()
    if args.action == "reload":
        require(os.environ.get("RENEWED_LINEAGE") == str(CERT_ROOT / "live" / CERT), "Другая линия сертификата.")
        run("nginx", "-t")
        run("systemctl", "reload", "nginx")
    elif args.action in ("auth", "cleanup"):
        challenge(host, args.action == "cleanup")
    else:
        with (CONF / "apps.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.action == "install":
                check_certbot()
                require(not fresh_txt(host), "Общая TXT-запись DuckDNS занята.")
                run("nginx", "-t")
                install()
                print("Установщик и обработчики продления готовы.", flush=True)
            else:
                activate(host, args.slots)


if __name__ == "__main__":
    os.umask(0o077)
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C.UTF-8")
    try:
        main()
    except SetupError as exc:
        sys.exit(str(exc))
    except subprocess.CalledProcessError:
        sys.exit("Команда не выполнена. Проверьте сообщение выше.")
    except Exception:
        sys.exit("Не удалось завершить настройку. Проверьте DNS, блокировку и права файлов.")
