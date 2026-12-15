"""Read-only Keenetic ACL survey via an existing HTTPS WireGuard RCI profile.

Run as the panel account from its application directory. No raw RCI output.
"""
import argparse
import json
import os
import re
import sys
from ipaddress import IPv4Address
from urllib.error import HTTPError
from urllib.parse import urlsplit

LIMIT = 512 * 1024


class SurveyError(Exception):
    pass


def read(opener, endpoint, path):
    try:
        with opener.open(endpoint + "/rci/" + path, timeout=8) as response:
            raw = response.read(LIMIT + 1)
    except HTTPError as exc:
        exc.close()
        if exc.code == 404:
            return None
        raise SurveyError(f"RCI {path} — HTTP {exc.code}") from None
    if len(raw) > LIMIT:
        raise SurveyError(f"Слишком большой ответ RCI {path}.")
    try:
        value = json.loads(raw)
    except ValueError:
        raise SurveyError(f"Неверный формат ответа RCI {path}.") from None
    return value


def find_interface(records, vpn):
    matches = []
    for item in records:
        if item.get("address") != vpn:
            continue
        name = item.get("id") or item.get("interface-name")
        if isinstance(name, str) and re.fullmatch(r"Wireguard[0-9]{1,5}", name, re.I):
            matches.append(name)
    if len(matches) != 1:
        raise SurveyError("Не найден единственный WireGuard-интерфейс с указанным VPN IP.")
    return matches[0]


def inbound_groups(get, name):
    # Avoid reading other interfaces' settings, WireGuard keys or full running-config.
    for path in (f"show/rc/interface/{name}/ip", f"interface/{name}/ip"):
        data = get(path)
        if not isinstance(data, dict):
            continue
        groups = data.get("access-group")
        if isinstance(groups, dict):
            groups = [groups]
        if isinstance(groups, list) and all(
            isinstance(g, dict) and isinstance(g.get("acl"), str) and g["acl"]
            and g.get("direction") in ("in", "out") for g in groups
        ):
            return {g["acl"] for g in groups if g["direction"] == "in"}
    return None


def inspect_rules(get, groups, source, lan, port):
    for path in ("show/rc/access-list", "access-list"):
        rows = get(path)
        if isinstance(rows, list) and all(isinstance(row, dict) and
                                         isinstance(row.get("acl"), str) and row["acl"] for row in rows):
            break
    else:
        raise SurveyError("Не удалось прочитать список правил IPv4 в ожидаемом формате.")
    expected = {"action": "permit", "protocol": "tcp", "source": source, "destination": lan,
                "source-mask": "255.255.255.255", "destination-mask": "255.255.255.255",
                "dst-port-operator": "eq"}
    hits = [row for row in rows if (groups is None or row["acl"] in groups)
            and all(row.get(k) == v for k, v in expected.items())
            and str(row.get("destination-port")) == str(port)]
    print(f"RCI {path} — прочитан список IPv4.")
    if groups is None:
        print("Привязка не подтверждена. Поиск по всем спискам.")
    else:
        print(f"Входящих списков на выбранном интерфейсе — {len(groups)}.")
    print(f"Совпадений permit TCP {source} → {lan}:{port} — {len(hits)}.")
    for row in hits:
        disabled = row.get("disable", False)
        state = "включено" if disabled is False else "выключено" if disabled is True else "неизвестно"
        print(f"Состояние — {state}. Есть индекс — {'да' if 'index' in row else 'нет'}.")
    print("Проверены поля правил. Порядок, расписание, доступность порта и права записи не проверялись.")


def survey(name, vpn, lan, port):
    from panel.management.commands.check_status import _interface_records, connection_opener
    from panel.models import Connection
    from panel.wireguard import network

    try:
        connection = Connection.objects.select_related("wg_peer__router__wireguardlease").get(
            wg_peer__router__name=name, wg_peer__router__wireguardlease__ip=vpn,
            wg_peer__enabled=True, wg_peer__registered=True)
    except (Connection.DoesNotExist, Connection.MultipleObjectsReturned):
        raise SurveyError("Проверьте имя, VPN IP, регистрацию и наличие профиля RCI через WireGuard.") from None
    if urlsplit(connection.endpoint).scheme != "https":
        raise SurveyError("Для этой проверки нужен профиль RCI по HTTPS.")
    # connection_opener validates ownership and pins TLS to the registered VPN IP.
    opener = connection_opener(connection)

    def get(path):
        return read(opener, connection.endpoint, path)

    info = get("show/version")
    if isinstance(info, dict):
        version = re.match(r"[0-9]{1,3}(?:[.][0-9]{1,4}){1,3}", str(info.get("release") or info.get("title")))
        if version:
            print(f"Версия ОС — {version.group()}.")
    device = find_interface(_interface_records(get("show/interface")), vpn)
    print(f"Интерфейс — {device}.")
    groups = inbound_groups(get, device)
    inspect_rules(get, groups, str(network()[1]), lan, port)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("vpn", type=IPv4Address)
    parser.add_argument("port", type=int)
    parser.add_argument("--lan", type=IPv4Address, default="192.168.1.1")
    args = parser.parse_args()
    if os.geteuid() == 0 or not 1 <= args.port <= 65535:
        parser.error("Нужны непривилегированный пользователь панели и порт от 1 до 65535.")
    import django
    sys.path.insert(0, os.getcwd())
    os.environ["DJANGO_SETTINGS_MODULE"] = "settings"
    django.setup()
    from django.db import connection
    with connection.cursor() as cursor:
        cursor.execute("PRAGMA query_only = ON")
    survey(args.name, str(args.vpn), str(args.lan), args.port)


if __name__ == "__main__":
    try:
        main()
    except SurveyError as exc:
        sys.exit(str(exc))
    except HTTPError as exc:
        sys.exit(f"Авторизация RCI — HTTP {exc.code}.")
    except Exception:
        sys.exit("Проверка остановлена. Проверьте окружение панели, HTTPS и доступ к RCI.")
