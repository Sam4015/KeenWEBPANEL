"""Read-only checks for a registered app on a single router. Never print raw RCI data."""
import argparse
import asyncio
from collections import Counter
import json
import os
import re
import sys
from urllib.error import HTTPError


def shape(value):
    kind = type(value).__name__
    return f"{kind}[{len(value)}]" if isinstance(value, (list, dict)) else kind


def describe(rows, config, device):
    from panel.wg_acl import bindings, FirewallError

    def acl_row(row):
        return isinstance(row, dict) and isinstance(row.get("acl"), str) and row["acl"]

    def group(g):
        return bool(acl_row(g) and g.get("direction") in ("in", "out"))

    if isinstance(rows, list):
        print("Некорректных записей ACL", sum(not acl_row(row) for row in rows))
    if not isinstance(config, dict):
        return
    selected = config.get(device)
    print("Конфигурация WireGuard", shape(selected))
    if isinstance(selected, dict):
        ip = selected.get("ip")
        print("IP", shape(ip))
        if isinstance(ip, dict):
            print("Привязки", shape(ip.get("access-group", [])))
    stats = Counter()
    for interface in config.values():
        if not isinstance(interface, dict):
            stats["interface/" + shape(interface)] += 1
            continue
        ip = interface.get("ip", {})
        if not isinstance(ip, dict):
            stats["ip/" + shape(ip)] += 1
            continue
        groups = ip.get("access-group", [])
        if isinstance(groups, dict):
            groups = [groups]
        if not isinstance(groups, list):
            stats["groups/" + shape(groups)] += 1
            continue
        for g in groups:
            if not group(g):
                stats["group/" + shape(g)] += 1
    print("Неожиданные форматы", dict(stats))
    try:
        incoming = bindings(config, device).get((device, "in"), [])
    except FirewallError:
        print("Проверка привязок не пройдена")
        return
    print("Входящих списков", len(incoming))
    if isinstance(rows, list):
        print("Из них без записей ACL", len(set(incoming) - {r["acl"] for r in rows if acl_row(r)}))


def diagnose(name, port):
    from panel.management.commands.check_status import _interface_records, connection_opener
    from panel.models import WireGuardPeer
    from panel.wg_acl import LIMIT, rejected
    from panel.wg_proxy import probe
    from panel.wg_transport import router_endpoint

    try:
        peer = WireGuardPeer.objects.select_related("router__wireguardlease", "rci").get(
            router__name=name, enabled=True, registered=True)
    except (WireGuardPeer.DoesNotExist, WireGuardPeer.MultipleObjectsReturned):
        sys.exit("Нужен один зарегистрированный роутер с таким именем.")
    url = router_endpoint(peer)
    if not url or url.scheme != "https":
        sys.exit("Требуется HTTPS RCI через WireGuard.")
    print("Автоуправление", peer.firewall_enabled, "RCI", peer.rci.status)
    print("Записей панели", peer.permits.count(), "привязано", peer.permits.filter(attached=True).count())
    apps = list(peer.apps.filter(port=port))
    if not apps:
        print("Нет зарегистрированного приложения на этом порту")
    for app in apps:
        app.peer = peer
        check = asyncio.run(probe(app))
        print("LAN" if app.lan_ip else "VPN", port, "HTTP доступен" if check else "Нет доступа", check.message)
    opener = connection_opener(peer.rci)

    def read(path):
        try:
            with opener.open(url.geturl() + "/rci/" + path, timeout=7) as response:
                raw = response.read(LIMIT + 1)
        except HTTPError as exc:
            exc.close()
            print(path, "HTTP", exc.code)
            return
        if len(raw) > LIMIT:
            print(path, "Размер превышает лимит")
            return
        try:
            data = json.loads(raw)
        except ValueError:
            print(path, "Нет JSON")
            return
        print(path, shape(data), "отклонён" if rejected(data) else "без признаков ошибки")
        return data

    records = _interface_records(read("show/interface"))
    ids = [r.get("id") or r.get("interface-name") for r in records if r.get("address") == peer.ip]
    if len(ids) != 1 or not re.fullmatch(r"Wireguard[0-9]{1,5}", ids[0] or "", re.I | re.ASCII):
        sys.exit("Не найден единственный интерфейс WireGuard.")
    device = ids[0]
    print("Интерфейс", device)
    print("Совпадений адреса приложения", [sum(r.get("address") == (a.lan_ip or peer.ip) for r in records)
                                          for a in apps])
    rows = read("show/rc/access-list")
    config = read("show/rc/interface")
    describe(rows, config, device)
    ip = read(f"show/rc/interface/{device}/ip")
    if isinstance(ip, dict):
        print("Привязки в ответе интерфейса", shape(ip.get("access-group", [])))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("port", type=int)
    args = parser.parse_args()
    if os.geteuid() == 0 or not 1 <= args.port <= 65535:
        parser.error("Запустите от пользователя панели и укажите порт от 1 до 65535.")
    import django
    sys.path.insert(0, os.getcwd())
    os.environ["DJANGO_SETTINGS_MODULE"] = "settings"
    django.setup()
    from django.db import connection
    with connection.cursor() as cursor:
        cursor.execute("PRAGMA query_only = ON")
    diagnose(args.name, args.port)


if __name__ == "__main__":
    try:
        main()
    except HTTPError as exc:
        sys.exit(f"Авторизация RCI — HTTP {exc.code}.")
    except Exception as exc:
        sys.exit("Проверка остановлена — " + type(exc).__name__)
