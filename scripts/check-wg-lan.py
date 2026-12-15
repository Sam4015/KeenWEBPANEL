"""Check explicitly named LAN web services of an identified WireGuard peer.

Run with python3 -I on the hub. No changes to routes, files or services.
"""
import argparse
import fcntl
import json
import os
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

DEVICE = "wg-panel"
LAN = "192.168.1.1"
STATE = Path("/run/keen-wg")
DB = Path("/var/lib/keenetic-webpanel/data.sqlite3")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=2, text=True,
                          env={"PATH": "/usr/sbin:/usr/bin"}).stdout.strip()


def identify(name, vpn):
    query = """SELECT r.name,l.ip,p.public FROM panel_router r
               JOIN panel_wireguardlease l ON l.router_id=r.id
               JOIN panel_wireguardpeer p ON p.router_id=r.id
               WHERE p.enabled=1 AND p.registered=1"""
    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=1)) as db:
        keys = [key for label, ip, key in db.execute(query)
                if ip == vpn and label.strip().casefold() == name.strip().casefold()]
    require(len(keys) == 1, "Проверьте имя, VPN IP и активность подключения в панели.")
    return keys[0]


def allowed():
    result = {}
    for line in run("wg", "show", DEVICE, "allowed-ips").splitlines():
        key, *nets = line.replace(",", " ").split()
        result[key] = set(nets)
    return result


def source_address(vpn):
    link, = json.loads(run("ip", "-j", "-4", "addr", "show", "dev", DEVICE))
    address, = link["addr_info"]
    source = address["local"]
    subnet = IPv4Network((source, address["prefixlen"]), strict=False)
    require(source == str(subnet[1]) and subnet[1] < IPv4Address(vpn) < subnet.broadcast_address
            and IPv4Address(LAN) not in subnet, "Проверьте подсеть хаба.")
    # Linux can use an explicit output device without a new routing rule.
    # Abort on conflicting routes or strict reverse-path filtering.
    for route in json.loads(run("ip", "-j", "-4", "route", "show", "table", "all")):
        dst = route.get("dst", "default")
        if dst != "default" and IPv4Address(LAN) in IPv4Network(dst, strict=False):
            raise RuntimeError("У VPS уже есть отдельный маршрут к этому адресу.")
    rp = max(int(Path(f"/proc/sys/net/ipv4/conf/{dev}/rp_filter").read_text()) for dev in ("all", DEVICE))
    require(rp != 1, "Строгий rp_filter может отбросить ответ. Настройки не изменены.")
    route, = json.loads(run("ip", "-j", "-4", "route", "get", LAN, "from", source, "oif", DEVICE))
    require(route.get("dev") == DEVICE and not route.get("gateway"), "Нельзя подтвердить маршрут через wg-panel.")
    return source


def service(value):
    scheme, _, port = value.partition(":")
    if scheme not in ("http", "https") or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise argparse.ArgumentTypeError("Укажите протокол и порт, например http:2222")
    return scheme, int(port)


def request(source, endpoint):
    scheme, port = endpoint
    with ExitStack() as stack:
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, DEVICE.encode() + b"\0")
        sock.bind((source, 0))
        sock.settimeout(4)
        try:
            sock.connect((LAN, port))
        except TimeoutError:
            return "TCP timeout"
        except ConnectionRefusedError:
            return "TCP refused"
        try:
            start = time.monotonic()
            sock.settimeout(1)
            if scheme == "https":
                context = ssl.create_default_context()
                sock = stack.enter_context(context.wrap_socket(sock, server_hostname=LAN))
            sock.sendall(f"GET / HTTP/1.1\r\nHost: {LAN}:{port}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while b"\n" not in data and len(data) < 256:
                sock.settimeout(max(0.01, 2 - (time.monotonic() - start)))
                part = sock.recv(256)
                if not part or time.monotonic() - start > 2:
                    break
                data += part
            fields = data.split()
            if len(fields) >= 2 and fields[0].startswith(b"HTTP/") and len(fields[1]) == 3 and fields[1].isdigit():
                return f"TCP OK, HTTP {int(fields[1])}"
        except ssl.SSLCertVerificationError:
            return "TCP OK, сертификат не прошёл проверку по LAN IP"
        except ssl.SSLError:
            return "TCP OK, ошибка TLS"
        except OSError:
            pass
        return "TCP OK, нет ответа HTTP"


def probe(name, vpn, services):
    with (STATE / "lock").open("r") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        key = identify(name, vpn)
        require(run("wg", "show", DEVICE, "public-key") == (STATE / "public").read_text().strip(),
                "Интерфейс принадлежит другому хабу.")
        source = source_address(vpn)
        initial = allowed()
        require(initial.get(key) == {vpn + "/32"} and all(
            len(nets) == 1 and next(iter(nets)).endswith("/32") and LAN + "/32" not in nets
            for nets in initial.values()), "Обнаружена нестандартная конфигурация AllowedIPs.")
        stamps = dict(line.split() for line in run("wg", "show", DEVICE, "latest-handshakes").splitlines())
        age = int(time.time()) - int(stamps[key])
        require(0 <= age < 180, "Нет свежего handshake. Сначала проверьте туннель.")
        print(f"{vpn} → {LAN}, handshake {age} с", flush=True)
        args = ("wg", "set", DEVICE, "peer", key, "allowed-ips")
        try:
            run(*args, f"{vpn}/32,{LAN}/32")
            require(allowed() == {**initial, key: {vpn + "/32", LAN + "/32"}}, "Ошибка AllowedIPs.")
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(lambda endpoint: request(source, endpoint), services))
        finally:
            run(*args, vpn + "/32")
            require(allowed() == initial, "ВНИМАНИЕ: проверьте AllowedIPs хаба!")
        print("Исходные AllowedIPs восстановлены и проверены.")
        return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("vpn", type=IPv4Address)
    parser.add_argument("services", nargs="+", type=service, metavar="http:2222")
    args = parser.parse_args()
    if len(args.services) > 4 or len(set(args.services)) != len(args.services):
        parser.error("Укажите до четырёх разных веб-сервисов.")
    # Finish cleanup even if the SSH session is disconnected during the probe.
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP, signal.SIGINT, signal.SIGTERM})
    try:
        require(os.geteuid() == 0, "Запустите от root на VPS.")
        statuses = probe(args.name, str(args.vpn), args.services)
        for (scheme, port), status in zip(args.services, statuses):
            print(f"{scheme}://{LAN}:{port}/ — {status}")
    except BlockingIOError:
        sys.exit("Хаб занят синхронизацией, повторите через несколько секунд.")
    except (RuntimeError, sqlite3.Error, OSError, ValueError, KeyError) as exc:
        sys.exit(str(exc) if isinstance(exc, RuntimeError) else "Проверьте установку хаба и базу панели.")
    except subprocess.SubprocessError as exc:
        sys.exit(f"Ошибка {exc.cmd[0]}. Проверьте конфигурацию хаба и AllowedIPs.")
