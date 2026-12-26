#!/usr/bin/python3
"""Opt-in activation for an existing systemd installation of KeenWEBPANEL."""
import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import subprocess
import sys
import time
import sqlite3
import tempfile

PANEL = "keenetic-panel.service"
SERVICE_USER = "keenetic-webpanel"
DATA = Path("/var/lib/keenetic-webpanel")
LEGACY = ("keenetic-check-status", "keenetic-check-panels")
UNIT_DIR = Path("/etc/systemd/system")
CONF = Path("/etc/keen-wg")
LIB = Path("/usr/local/lib/keen-wg")
TIMER_UNITS = ("keen-wg-refresh.timer", "keen-wg-check.timer")
BOOT = ("keen-wg.service", "keen-wg-sync.socket", *TIMER_UNITS)
# Only install the reviewed helper and units. Do not execute code from the
# application's working directory with administrator privileges.
FILES = {
    "keen-wg-onboard.service": "bcd3d596af5090b35e75d8e33b3d34e863e09cd59449e4009afabf7f483a4d35",
    "hub.py": "4079a645db267f743fb815721f2a4673188dcb7e00e130962e081dcbb9e12f2f",
    "keen-wg-check.service": "fd1c8b90338d50e2bbbc8c26cb792734b74e4ad21d745fec4c5df611b507f45a",
    "keen-wg-check.timer": "f8c1584aef10d7ccadcc00fabbb538cf9e72a2432e093f2ae465467365209b6c",
    "keen-wg-refresh.service": "bd7cdcb9ce50219393797335b547c99412941c32b1c23666952b9a0ddc8c152b",
    "keen-wg-refresh.timer": "9fe6b99810ffa19e4bc9d5217327733a0c7bea95fcf3a2fbe9fc9f13b4c9135c",
    "keen-wg-sync.socket": "6834cc97341da0b12eff4772448a2cf2dcc36a9bc536bf30d1e6cc868d0636fd",
    "keen-wg-sync@.service": "f15a1cf5f1c97af8da0327a0e690db69054ec126f5946741b4db5e8b6fe5712f",
    "keen-wg.service": "5fd58746922d650ed44b6154cbe5383ec266f5d68bb177cfd25b39c673dd42f5",
}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*args, data=None, check=True):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, check=check).stdout.decode().strip()


def prop(name):
    return run("systemctl", "show", PANEL, "--property=" + name, "--value")


def installed_files(app, expected=FILES):
    files = {}
    for name, digest in expected.items():
        data = (app / "deploy/wireguard" / name).read_bytes()
        require(hashlib.sha256(data).hexdigest() == digest, f"Другая версия {name}, остановка.")
        files[name] = data.decode()
    return files


def layout(migrate_root):
    run("systemctl", "is-active", "--quiet", PANEL)
    user = prop("User") or "root"
    group = prop("Group")
    if user == "root":
        require(migrate_root, "Панель работает от root. Проверьте параметры переноса перед --migrate-root.")
        user = group = SERVICE_USER
    else:
        require(not migrate_root, "Панель уже работает без root. Уберите --migrate-root.")
    require(re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]*", user) and (migrate_root or pwd.getpwnam(user).pw_uid != 0),
            "Для панели нужен отдельный непривилегированный пользователь.")
    require(re.fullmatch(r"[a-zA-Z0-9_.-]*", group), "Проверьте Group службы.")
    app = Path(prop("WorkingDirectory"))
    env = prop("EnvironmentFiles").split(" ", 1)[0].lstrip("-")
    require(all(re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(s)) for s in (app, env)),
            "Не удалось безопасно определить каталог и EnvironmentFile.")
    require(Path(env).is_file() and (app / "manage.py").is_file(), "Проверьте пути установки.")
    venv = next((p for p in (app / ".venv", app / "venv") if (p / "bin/python").is_file()), None)
    require(venv is not None, "Не найдено окружение Python.")
    require((app / "panel/migrations/0012_wireguard.py").is_file(), "Сначала обновите панель.")
    require(not re.search(rb"(?m)^\s*(export\s+)?WG_", Path(env).read_bytes()),
            "В окружении уже есть параметры WireGuard.")
    print(f"Панель {app}, пользователь {user}, окружение {env}", flush=True)
    return app, user, group, env, venv


def network_check(network, port):
    net = ipaddress.IPv4Network(network)
    require(20 <= net.prefixlen <= 29 and any(net.subnet_of(ipaddress.IPv4Network(block))
            for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")), "Неверная подсеть.")
    require(1024 <= port <= 65535, "Неверный UDP-порт.")
    require(not Path("/sys/class/net/wg-panel").exists(), "wg-panel уже существует.")
    for route in json.loads(run("ip", "-j", "-4", "route", "show", "table", "all")):
        dst = route.get("dst", "default")
        if dst not in ("default", "0.0.0.0/0"):
            require(not net.overlaps(ipaddress.IPv4Network(dst)), f"Пересечение с маршрутом {dst}.")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", port))
    if shutil.which("nft"):
        require("table inet keen_wg_panel" not in run("nft", "list", "tables").splitlines(),
                "Таблица keen_wg_panel уже существует.")
    return run("ip", "-4", "route", "show", "default")


def units(files, user, group, env, app, venv):
    for name, template in files.items():
        if name == "hub.py":
            continue
        if name == "keen-wg-sync.socket":
            template = template.replace("SocketGroup=keenetic-webpanel\nSocketMode=0660",
                                        f"SocketUser={user}\nSocketGroup=root\nSocketMode=0600")
        if name in ("keen-wg-onboard.service", "keen-wg-refresh.service", "keen-wg-check.service", PROXY):
            template = (template.replace("User=keenetic-webpanel", f"User={user}" + (f"\nGroup={group}" if group else ""))
                        .replace("/opt/keenetic-webpanel/.venv", str(venv))
                        .replace("/opt/keenetic-webpanel", str(app))
                        .replace("/etc/keenetic-webpanel.env", env + "\nEnvironmentFile=/etc/keen-wg/panel.env"))
        yield UNIT_DIR / name, template


class Activation:
    def __init__(self, env):
        self.created = []
        self.env = env
        self.backup = None
        self.timers = []
        self.new_user = False
        self.new_data = False
        self.env_changed = False
        self.restart = False
        self.loaded = False
        self.ufw_port = None

    def write(self, path, text, mode=0o600):
        with path.open("x") as stream:
            self.created.append(path)
            stream.write(text)
        path.chmod(mode)

    def migrate(self, app, venv, source):
        # Only the dedicated service account can read the working database.
        backup_dir = Path("/var/backups/keenetic-webpanel")
        backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.backup = Path(tempfile.mkdtemp(prefix="before-hub-", dir=backup_dir))
        print(f"Резервная копия {self.backup}", flush=True)
        shutil.copy2(self.env, self.backup / "panel.env")
        run("useradd", "--system", "--user-group", "--no-create-home",
            "--home-dir", str(DATA), "--shell", "/usr/sbin/nologin", SERVICE_USER)
        self.new_user = True
        DATA.mkdir(mode=0o700)
        self.new_data = True
        # The legacy installation may have used umask 077 for pip.
        paths = [app / name for name in ("manage.py", "settings.py", "wsgi.py", "panel")] + [venv]
        acl = self.backup / "permissions.acl"
        with acl.open("xb") as stream:
            subprocess.run(["getfacl", "-p", app], check=True, stdout=stream)
            subprocess.run(["getfacl", "-R", "-P", "-p", *paths], check=True, stdout=stream)
        # Python enumerates its import directory. Grant listing on the
        # directory itself without recursively granting access to the old DB.
        run("setfacl", "-m", f"u:{SERVICE_USER}:rx", app)
        run("setfacl", "-R", "-P", "-m", f"u:{SERVICE_USER}:rX", *paths)
        for name in LEGACY:
            if run("systemctl", "is-active", name + ".timer", check=False) == "active":
                self.timers.append(name + ".timer")
                run("systemctl", "stop", name + ".timer")
            run("systemctl", "stop", name + ".service")
        self.restart = True
        run("systemctl", "stop", PANEL)
        dest = DATA / "data.sqlite3"
        with contextlib.closing(sqlite3.connect(f"file:{source}?mode=ro", uri=True)) as old, \
                contextlib.closing(sqlite3.connect(dest)) as new:
            require(old.execute("SELECT 1 FROM django_migrations WHERE app='panel' AND name='0012_wireguard'").fetchone(),
                    "Миграция 0012 не применена.")
            old.backup(new)
            require(new.execute("PRAGMA quick_check").fetchall() == [("ok",)], "Ошибка проверки базы SQLite.")
        shutil.copy2(dest, self.backup / "data.sqlite3")
        shutil.chown(dest, SERVICE_USER, SERVICE_USER)
        shutil.chown(DATA, SERVICE_USER, SERVICE_USER)
        text = self.env.read_text().rstrip() + "\n"
        text = re.sub(r"(?m)^[ \t]*(?:export[ \t]+)?KEENETIC_DATABASE=.*\n", "", text)
        self.env_changed = True
        atomic_env(self.env, (text + f"KEENETIC_DATABASE={dest}\n").encode())
        for unit in (PANEL, *(name + ".service" for name in LEGACY)):
            dropin = UNIT_DIR / (unit + ".d") / "40-panel-user.conf"
            dropin.parent.mkdir(mode=0o755, exist_ok=True)
            self.write(dropin, f"[Service]\nUser={SERVICE_USER}\nGroup={SERVICE_USER}\n"
                       "NoNewPrivileges=yes\nUMask=0077\n", 0o644)

    def rollback(self):
        print("Ошибка запуска. Возвращаю прежнее состояние панели.", file=sys.stderr)
        if self.restart:
            run("systemctl", "stop", PANEL, check=False)
        if self.loaded:
            run("systemctl", "disable", "keen-wg-onboard.service", *BOOT, check=False)
            run("systemctl", "stop", *TIMER_UNITS, "keen-wg-onboard.service", "keen-wg-refresh.service",
                "keen-wg-check.service", "keen-wg-sync.socket", "keen-wg.service", check=False)
        if self.ufw_port:
            run("ufw", "--force", "delete", "allow", self.ufw_port, check=False)
        for path in reversed(self.created):
            path.unlink(missing_ok=True)
        for directory in (CONF, LIB):
            with contextlib.suppress(OSError):
                directory.rmdir()
        if self.env_changed:
            atomic_env(self.env, (self.backup / "panel.env").read_bytes())
        if self.backup and (self.backup / "permissions.acl").exists():
            run("setfacl", "--restore=" + str(self.backup / "permissions.acl"), check=False)
        if self.new_data:
            # Keep any writes from a partially started panel for recovery.
            shutil.chown(DATA, "root", "root")
            shutil.move(DATA, self.backup / "incomplete")
        if self.new_user:
            run("userdel", SERVICE_USER, check=False)
        run("systemctl", "daemon-reload")
        if self.restart:
            run("systemctl", "restart", PANEL)
        for timer in self.timers:
            run("systemctl", "start", timer)


def atomic_env(env, contents):
    with tempfile.NamedTemporaryFile(dir=env.parent, delete=False) as tmp:
        tmp.write(contents)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, env)


def old_database(app, env):
    pid = prop("MainPID")
    raw = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
    db = next((v.split(b"=", 1)[1].decode() for v in raw if v.startswith(b"KEENETIC_DATABASE=")), "data.sqlite3")
    source = app / db
    require(source == app / "data.sqlite3" and source.is_file() and not source.is_symlink(),
            "База не совпадает с ожидаемым путём. Перенос остановлен.")
    require(app.stat().st_uid == 0 and not app.stat().st_mode & 0o022 and env.stat().st_uid == 0
            and not env.is_symlink() and not env.stat().st_mode & 0o077, "Проверьте права каталога и env.")
    require(not os.path.lexists(DATA), f"{DATA} уже существует.")
    require(not run("getent", "passwd", SERVICE_USER, check=False)
            and not run("getent", "group", SERVICE_USER, check=False), "Системный пользователь или группа уже существуют.")
    for name in LEGACY:
        require(run("systemctl", "show", name + ".service", "-p", "EnvironmentFiles", "--value").split(" ", 1)[0]
                == str(env), f"Другое окружение {name}.")
    require(shutil.disk_usage("/var").free > source.stat().st_size * 3 + 64 * 1024**2, "Недостаточно места в /var.")
    return source


def panel_ok(host):
    for _ in range(10):
        page = run("curl", "-q", "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                   "--max-time", "4", "-fs", f"https://{host}/login/", check=False)
        if "wireguard-" in page:
            return
        time.sleep(1)
    raise RuntimeError("Страница входа не прошла проверку HTTPS.")


NGINX = ["nginx"]
NGINX_SITE = Path("/etc/nginx/conf.d/keen-wg-apps.conf")
PROXY = "keen-wg-proxy.service"
APP_FILES = {
    PROXY: "ad00419e7b6c155484b327f40a53b5a7f5bdc6e069cf712105df2fd637763076",
    "gateway.nginx": "2102b1376472119fe3f1a56bd730c22cbb6596b8d3921c9191e5a8db1e9f9ef7",
}


def activate_apps(args, app, user, group, env, venv):
    """One-time extension of an existing hub. Preserve keys, leases and panel site."""
    domain = args.apps_domain
    cert = args.cert_name or domain
    require(len(domain) <= 220 and re.fullmatch(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]", domain)
        and not domain.endswith("." + args.host) and not args.host.endswith("." + domain)
        and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", cert), "Проверьте домен прокси и имя сертификата.")
    require(not args.migrate_root and prop("User") == user, "Нужен активированный хаб без root-панели.")
    require((app / "panel/migrations/0014_local_app_lan.py").is_file(), "Сначала обновите панель и примените миграции.")
    for service in BOOT:
        require(run("systemctl", "is-active", service) == "active", "Сначала запустите " + service)
    unit = UNIT_DIR / PROXY
    for new in (unit, NGINX_SITE):
        require(not os.path.lexists(new), f"Уже существует {new}.")
    require(not run("systemctl", "show", PROXY, "-p", "FragmentPath", "--value", check=False),
            "Служба прокси уже установлена.")
    with socket.socket() as test:
        test.bind(("127.0.0.1", 9187))
    hub_env, panel_env, helper = CONF / "hub.env", CONF / "panel.env", LIB / "hub.py"
    for path in (hub_env, panel_env, helper):
        require(path.is_file() and not path.is_symlink() and path.stat().st_uid == 0
                and not path.stat().st_mode & 0o077, f"Проверьте владельца и права {path}.")
    base = f"WG_NETWORK={args.network}\nWG_PORT={args.port}\n"
    require(hub_env.read_text() == base and panel_env.read_text() == base + f"WG_ENDPOINT={args.host}\n",
            "Настройки отличаются от исходной активации. Проверьте host, --network и --port.")
    net = ipaddress.IPv4Network(args.network)
    slots = args.lan_slots
    require(1 <= slots <= min(128, net.num_addresses - 3) and args.port + slots - 1 <= 65535,
            "Проверьте размер пула и диапазон UDP.")
    lan = ipaddress.IPv4Address(args.lan_ip or "192.168.1.1")
    require(lan not in net and any(lan in ipaddress.IPv4Network(block) for block in
            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")), "Неверный LAN IP.")
    for route in json.loads(run("ip", "-j", "-4", "route", "show", "table", "all")):
        dst = route.get("dst", "default")
        require(dst in ("default", "0.0.0.0/0") or lan not in ipaddress.IPv4Network(dst, strict=False),
                "LAN IP пересекается с маршрутом VPS.")
    for i in range(1, slots):
        require(not Path(f"/sys/class/net/kwg-lan-{i}").exists(), "Занято имя интерфейса.")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("0.0.0.0", args.port + i))
    for line in run("wg", "show", "wg-panel", "allowed-ips").splitlines():
        _, addr = line.split()
        require(addr == f"{net[2]}/32" or (args.move_peers and addr in
                {f"{net[i+2]}/32" for i in range(slots)}),
                "Проверьте число слотов. Для переноса действующих клиентов на другие порты нужен --move-peers.")
    files = installed_files(app, {**APP_FILES, "hub.py": FILES["hub.py"]})
    _, service = next(units({PROXY: files[PROXY]}, user, group, env, app, venv))
    live = Path("/etc/letsencrypt/live") / cert
    host = os.urandom(16).hex() + "." + domain
    run("openssl", "x509", "-in", live / "fullchain.pem", "-checkend", "86400", "-noout")
    require("does match certificate" in run("openssl", "x509", "-in", live / "fullchain.pem",
            "-noout", "-checkhost", host), "Сертификат не покрывает поддомены приложений.")
    require((live / "privkey.pem").is_file(), "Не найден ключ TLS.")
    site = files["gateway.nginx"].replace("/etc/letsencrypt/live/apps.example.net", str(live))
    site = site.replace("apps.example.net", domain)
    run(*NGINX, "-t")
    panel_ok(args.host)
    print(f"Проверки пройдены. *.{domain}, LAN {lan}, UDP {args.port}–{args.port+slots-1}.", flush=True)
    if args.check:
        return
    root = Path("/var/backups/keenetic-webpanel")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    backup = Path(tempfile.mkdtemp(prefix="before-apps-", dir=root))
    print("Копия конфигурации", backup, flush=True)
    for path in (hub_env, panel_env, helper):
        shutil.copy2(path, backup / path.name)
    options = f"WG_LAN_SLOTS={slots}\nWG_LAN_IP={lan}\n".encode()
    created = []
    restarting = False

    def stop():
        run("systemctl", "stop", *TIMER_UNITS, PANEL)
        run("systemctl", "stop", "keen-wg-refresh.service", "keen-wg-check.service",
            "keen-wg-sync.socket", "keen-wg.service")

    def start():
        run("systemctl", "daemon-reload")
        run("systemctl", "start", "keen-wg.service", "keen-wg-sync.socket")
        run("systemctl", "start", "keen-wg-refresh.service")
        run("systemctl", "start", PANEL, *TIMER_UNITS)
        panel_ok(args.host)

    try:
        for path, contents in ((unit, service), (NGINX_SITE, site)):
            with path.open("x") as stream:
                created.append(path)
                stream.write(contents)
            path.chmod(0o644)
        run(*NGINX, "-t")
        restarting = True
        stop()
        atomic_env(helper, files["hub.py"].encode())
        atomic_env(hub_env, hub_env.read_bytes() + options)
        atomic_env(panel_env, panel_env.read_bytes() + options +
                   f"WG_PANEL_HOST={args.host}\nWG_PROXY_DOMAIN={domain}\n".encode())
        start()
        run("systemctl", "start", "keen-wg-check.service", PROXY)
        run(*NGINX, "-s", "reload")
        for _ in range(12):
            code = run("curl", "-q", "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                       "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "3",
                       f"https://{host}/", check=False)
            if code == "403":
                break
            time.sleep(.5)
        else:
            raise RuntimeError("Проверка HTTPS-прокси не прошла.")
        panel_ok(args.host)
        run("systemctl", "enable", PROXY)
    except BaseException:
        if restarting:
            run("systemctl", "disable", "--now", PROXY, check=False)
        for path in created:
            path.unlink(missing_ok=True)
        if not restarting:
            raise
        run(*NGINX, "-s", "reload", check=False)
        stop()
        for path in (hub_env, panel_env, helper):
            atomic_env(path, (backup / path.name).read_bytes())
        start()
        raise
    print("HTTPS-прокси включён. Проверьте DNS, разрешённые UDP-порты и вход из карточки роутера.")


def activate(args):
    require(os.geteuid() == 0, "Запустите установку от root.")
    require(len(args.host) <= 253 and re.fullmatch(
        r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z][a-zA-Z0-9-]*[a-zA-Z0-9]", args.host
    ), "Укажите полное доменное имя панели.")
    require(shutil.which("systemd-creds"), "Нужен systemd-creds.")
    app, user, group, env, venv = layout(args.migrate_root)
    if args.apps_domain is not None:
        return activate_apps(args, app, user, group, env, venv)
    require(not any((args.lan_slots, args.cert_name, args.move_peers, args.lan_ip)), "Укажите --apps-domain.")
    source = old_database(app, Path(env)) if args.migrate_root else None
    require((app / "panel/management/commands/wg_onboard.py").is_file(), "Сначала обновите панель.")
    files = installed_files(app)
    services = list(units(files, user, group, env, app, venv))
    dropin = UNIT_DIR / (PANEL + ".d") / "50-keen-wg.conf"
    for path in (CONF, LIB, dropin, Path("/run/keen-wg-sync.sock"), *(p for p, _ in services)):
        require(not os.path.lexists(path), f"{path} уже существует. Ничего не перезаписываю.")
    default = network_check(args.network, args.port)
    panel_ok(args.host)
    print(f"Предварительные проверки пройдены. {args.host}:{args.port}/udp, сеть {args.network}", flush=True)
    if args.check:
        return
    packages = [pkg for exe, pkg in (("wg", "wireguard-tools"), ("nft", "nftables"))
                if not shutil.which(exe)]
    if source and not shutil.which("setfacl"):
        packages.append("acl")
    if packages:
        subprocess.run(["apt-get", "install", "-y", "--no-install-recommends", "--no-remove", *packages],
                       check=True, env={**os.environ, "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "l"})
    network_check(args.network, args.port)
    state = Activation(Path(env))
    try:
        CONF.mkdir(mode=0o700)
        LIB.mkdir(mode=0o700)
        state.write(LIB / "hub.py", files["hub.py"])
        hub_env = f"WG_NETWORK={args.network}\nWG_PORT={args.port}\n"
        state.write(CONF / "hub.env", hub_env)
        state.write(CONF / "panel.env", hub_env + f"WG_ENDPOINT={args.host}\n")
        credential = CONF / "hub.cred"
        state.created.append(credential)
        run("systemd-creds", "encrypt", "--with-key=host", "--name=hub.key", "-", str(credential),
            data=(run("wg", "genkey") + "\n").encode())
        for path, template in services:
            state.write(path, template, 0o644)
        run("systemctl", "daemon-reload")
        state.loaded = True
        run("systemctl", "start", "keen-wg.service")
        if source:
            state.migrate(app, venv, source)
            run("systemctl", "daemon-reload")
        run("systemctl", "start", "keen-wg-sync.socket")
        run("systemctl", "start", "keen-wg-refresh.service")
        run("systemctl", "start", "keen-wg-check.service")
        require(run("wg", "show", "wg-panel", "listen-port") == str(args.port), "Проверка порта не прошла.")
        require(run("ip", "-4", "route", "show", "default") == default, "Изменился маршрут по умолчанию.")
        run("nft", "list", "table", "inet", "keen_wg_panel")
        if shutil.which("ufw"):
            status = run("ufw", "status")
            port = f"{args.port}/udp"
            if "Status: active" in status and not re.search(rf"(?m)^\s*{args.port}(?:/udp)?\s+", status):
                reply = run("ufw", "allow", port, "comment", "keen-wg-panel")
                if "Rule added" in reply:
                    state.ufw_port = port
        dropin.parent.mkdir(mode=0o755, exist_ok=True)
        state.write(dropin, "[Service]\nEnvironmentFile=/etc/keen-wg/panel.env\n", 0o644)
        run("systemctl", "daemon-reload")
        state.restart = True
        run("systemctl", "restart", PANEL)
        panel_ok(args.host)
        run("systemctl", "is-active", "--quiet", PANEL)
        pid = prop("MainPID")
        require(f"WG_ENDPOINT={args.host}".encode() in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0"),
                "Панель не получила настройки хаба.")
        run("systemctl", "enable", *BOOT, "keen-wg-onboard.service")
        require(Path(f"/proc/{pid}").stat().st_uid == pwd.getpwnam(user).pw_uid,
                "Не удалось подтвердить смену пользователя панели.")
        run("systemctl", "start", *TIMER_UNITS, *state.timers, "keen-wg-onboard.service")
    except BaseException:
        state.rollback()
        raise
    print(f"WireGuard активирован. wg-panel, {args.host}:{args.port}/udp. HTTPS и синхронизация проверены.")
    print("Проверьте разрешение UDP у провайдера и первый handshake с роутера.")


if __name__ == "__main__":
    os.umask(0o077)
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="HTTPS domain of this panel and WireGuard endpoint")
    parser.add_argument("--network", default="10.77.0.0/24")
    parser.add_argument("--port", type=int, default=51871)
    parser.add_argument("--migrate-root", action="store_true",
                        help="Move a legacy root panel and its local SQLite database to a dedicated account")
    parser.add_argument("--check", action="store_true", help="Only run preflight checks")
    parser.add_argument("--apps-domain", help="Enable HTTPS applications on an already activated hub")
    parser.add_argument("--cert-name", help="Wildcard certificate directory name under /etc/letsencrypt/live")
    parser.add_argument("--lan-slots", type=int, default=0, help="Number of reserved UDP ports including the base port")
    parser.add_argument("--lan-ip")
    parser.add_argument("--move-peers", action="store_true", help="Acknowledge changes to existing peer endpoint ports")
    args = parser.parse_args()
    try:
        with open("/run/keen-wg-activate.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            activate(args)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(f"Установка остановлена. {error}")
