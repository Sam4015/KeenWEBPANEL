"""Keenetic ACL survey (read-only by default) via an existing HTTPS WireGuard RCI profile.

Run as the panel account from its application directory. No raw RCI output.
"""
import argparse
import json
import os
import re
import secrets
import signal
import socket
import sys
import time
from ipaddress import IPv4Address
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request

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


def interface_groups(get, name):
    # Avoid reading other interfaces' settings, WireGuard keys or full running-config.
    for path in (f"show/rc/interface/{name}/ip", f"interface/{name}/ip"):
        data = get(path)
        if not isinstance(data, dict) or rejected(data):
            continue
        groups = data.get("access-group")
        if isinstance(groups, dict):
            groups = [groups]
        if isinstance(groups, list) and not rejected(groups) and all(
            isinstance(g, dict) and isinstance(g.get("acl"), str) and g["acl"]
            and g.get("direction") in ("in", "out") for g in groups
        ):
            return tuple((g["acl"], g["direction"]) for g in groups)
    return None


def inspect_rules(get, groups, source, lan, port):
    for path in ("show/rc/access-list", "access-list"):
        rows = get(path)
        if isinstance(rows, list) and all(isinstance(row, dict) and
                                         isinstance(row.get("acl"), str) and row["acl"] for row in rows):
            break
    else:
        raise SurveyError("Не удалось прочитать список правил IPv4 в ожидаемом формате.")
    hits = [row for row in rows if (groups is None or row["acl"] in groups)
            and matches(row, "permit", source, lan, port)]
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
    return path, hits


# The only two RCI mutations in this standalone test are fixed templates.
# A deny between TEST-NET hosts cannot grant access, even if misapplied.
MARKER = "deny tcp 192.0.2.1 255.255.255.255 198.51.100.1 255.255.255.255 port eq 65534"


def rejected(data):
    if isinstance(data, list):
        return any(rejected(v) for v in data)
    if isinstance(data, dict):
        return (bool(data.get("error")) or str(data.get("status", "")).lower() in {"error", "failed"}
                or any(rejected(v) for v in data.values()))
    return False


def post_probe(opener, endpoint, label, *, remove=False):
    if not re.fullmatch(r"KPT[0-9A-F]{12}", label):
        raise SurveyError("Неверное имя тестового списка.")
    command = f"no access-list {label}" if remove else f"access-list {label} {MARKER}"
    request = Request(endpoint + "/rci/", method="POST",
                      data=json.dumps({"parse": command}).encode(),
                      headers={"Content-Type": "application/json"})
    try:
        with opener.open(request, timeout=8) as response:
            raw = response.read(LIMIT + 1)
        if len(raw) > LIMIT:
            return "неизвестно"
        data = json.loads(raw)
        if not isinstance(data, (dict, list)):
            return "неизвестно"
        return "ошибка RCI" if rejected(data) else "ответ получен"
    except HTTPError as exc:
        exc.close()
        return f"HTTP {exc.code}"
    except Exception:
        # A lost response does not imply the device rolled back the operation.
        return "неизвестно"


def snapshot(get, device):
    rules = get("show/rc/access-list")
    groups = interface_groups(get, device)
    if (not isinstance(rules, list) or not rules or rejected(rules) or not groups
            or not all(isinstance(r, dict) and isinstance(r.get("acl"), str) and r["acl"] for r in rules)):
        raise SurveyError("Не удалось подтвердить текущие правила и привязки.")
    return rules, groups


def matches(rule, action, source, destination, port):
    return (rule.get("action") == action and rule.get("protocol") == "tcp"
            and rule.get("source") == source and rule.get("destination") == destination
            and rule.get("source-mask") == rule.get("destination-mask") == "255.255.255.255"
            and rule.get("dst-port-operator") == "eq" and str(rule.get("destination-port")) == str(port))


def detached_test(opener, endpoint, get, device, groups, hits):
    if (not groups or len(hits) != 1 or "index" not in hits[0]
            or hits[0].get("disable", False) is not False):
        raise SurveyError("Нет однозначного активного контрольного правила. Запись отменена.")
    before = snapshot(get, device)
    if (groups != before[1] or before[0].count(hits[0]) != 1
            or any(re.fullmatch(r"KPT[0-9A-F]{12}", r["acl"], re.I) for r in before[0])):
        raise SurveyError("Состояние изменилось или остался тестовый список. Запись отменена.")
    label = "KPT" + secrets.token_hex(6).upper()
    if any(acl.upper() == label for acl, _ in groups):
        raise SurveyError("Совпадение имени. Запись отменена.")
    print(f"Временный список {label}. Не прерывайте проверку.", flush=True)

    def verify():
        # Retry reads only. Never resend a write after an ambiguous response.
        for delay in (0.25, 1, 2):
            time.sleep(delay)
            try:
                return snapshot(get, device)
            except Exception:
                continue
        raise SurveyError(f"Нет связи с RCI. Проверьте наличие {label}. Не повторяйте тест.")

    blocked = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP, signal.SIGINT, signal.SIGTERM})
    try:
        creation = post_probe(opener, endpoint, label)
        state = verify()
        if state == before:
            # Give a delayed command time to become visible.
            time.sleep(1)
            state = verify()
        own = [r for r in state[0] if r["acl"] == label]
        if not own:
            if state != before:
                raise SurveyError(f"Правила изменились, {label} не найден. Проверьте списки вручную.")
            raise SurveyError(f"Создание {label} не подтверждено ({creation}). Исходные правила совпадают.")
        if (len(own) != 1 or own[0].get("disable", False) is not False
                or any(acl.upper() == label for acl, _ in state[1])
                or any(own[0].get(k) for k in ("description", "schedule", "source-port"))
                or not matches(own[0], "deny", "192.0.2.1", "198.51.100.1", 65534)):
            raise SurveyError(f"Содержимое или привязка {label} неожиданны. Автоудаление отменено. Проверьте список.")
        # No console I/O between creation and cleanup, even if SSH disconnected.
        removal = post_probe(opener, endpoint, label, remove=True)
        final = verify()
        if any(r["acl"] == label for r in final[0]):
            time.sleep(1)
            final = verify()
        if any(r["acl"] == label for r in final[0]):
            raise SurveyError(f"Список {label} остался ({removal}). Не повторяйте тест.")
        if final != before:
            raise SurveyError(f"Список {label} удалён, но изменились исходные правила или входящие привязки.")
        print(f"Список {label} создан ({creation}) и удалён ({removal}).")
        print("Исходные правила IPv4 и входящие привязки WireGuard совпадают. Сохранение не вызывалось.")
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, blocked)


def survey(name, vpn, lan, port, test_device=None):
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
    groups = interface_groups(get, device)
    inbound = None if groups is None else {acl for acl, direction in groups if direction == "in"}
    path, hits = inspect_rules(get, inbound, str(network()[1]), lan, port)
    if test_device is None:
        print("Проверены поля правил. Порядок, расписание, доступность порта и права записи не проверялись.")
        return
    if device != test_device or path != "show/rc/access-list":
        raise SurveyError("Интерфейс или источник правил отличается от ожидаемого. Запись отменена.")
    # A Linux abstract socket disappears on exit and needs no lock file.
    with socket.socket(socket.AF_UNIX) as lock:
        try:
            lock.bind(b"\0keen-wg-acl-probe-" + IPv4Address(vpn).packed)
        except OSError:
            raise SurveyError("Не удалось занять блокировку. Проверьте, не запущен ли уже тест.") from None
        detached_test(opener, connection.endpoint, get, device, groups, hits)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("name")
    parser.add_argument("vpn", type=IPv4Address)
    parser.add_argument("port", type=int)
    parser.add_argument("--lan", type=IPv4Address, default="192.168.1.1")
    parser.add_argument("--test-detached", metavar="EXPECTED_WG_ID",
                        help="Create, verify and remove an unbound diagnostic list. No save or interface edits.")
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
    survey(args.name, str(args.vpn), str(args.lan), args.port, args.test_detached)


if __name__ == "__main__":
    try:
        main()
    except SurveyError as exc:
        sys.exit(str(exc))
    except HTTPError as exc:
        sys.exit(f"Авторизация RCI — HTTP {exc.code}.")
    except Exception:
        sys.exit("Проверка остановлена. Проверьте окружение панели, HTTPS и доступ к RCI.")
