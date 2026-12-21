#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

SOURCE_REF="main"
while (($#)); do
    case "$1" in
        --source-ref)
            [[ $# -ge 2 ]] || { echo "Не указана версия исходников." >&2; exit 2; }
            SOURCE_REF="$2"
            shift 2
            ;;
        *)
            echo "Неизвестный параметр: $1" >&2
            exit 2
            ;;
    esac
done
if [[ "$SOURCE_REF" != "main" && ! "$SOURCE_REF" =~ ^[0-9a-f]{40}$ ]]; then
    echo "Версия исходников должна быть main или полным SHA коммита." >&2
    exit 2
fi

# One-time read-only check of the panel's HTTP management transports.
if [[ "$SOURCE_REF" != main ]]; then
    systemctl is-active --quiet keenetic-panel.service
    systemd-run --quiet --wait --pipe --collect -p User=keenetic-webpanel \
      -p WorkingDirectory=/srv/keenetic-router-manager -p ProtectSystem=strict \
      -p NoNewPrivileges=yes -p EnvironmentFile=/etc/keenetic-panel.env \
      -p EnvironmentFile=/etc/keen-wg/panel.env \
      /srv/keenetic-router-manager/.venv/bin/python -I -B - <<'PY'
from contextlib import closing
import sys,os,ssl,json,logging
from collections import Counter
from urllib.parse import urlsplit
sys.path.insert(0,"/srv/keenetic-router-manager")
os.environ["DJANGO_SETTINGS_MODULE"]="settings"
logging.disable(logging.CRITICAL)
import django
django.setup()
from django.db import connection
from panel.models import Connection
from panel.management.commands.check_status import probe_connection
from panel.wg_transport import DEVICE_NAME,auto_endpoint,initial_tls,router_lan,read_peer_pin,handlers,ROUTER_MODES
from panel.wg_upgrade import certificate_name
from urllib.request import build_opener
from urllib.error import HTTPError

with connection.cursor() as cur:
    cur.execute("PRAGMA query_only=ON")

def check(c):
    p=c.wg_peer
    if p.tunnel[0]!="online" or c.endpoint!=f"http://{p.ip}:80" or p.router_id!=c.router_id or not p.firewall_http:
        return ("skipped",)
    result=["managed" if p.firewall_enabled else "manual"]
    result.append("shortcut" if p.apps.filter(login_mode__in=ROUTER_MODES).exists() else "no-shortcut")
    result.append("443-conflict" if p.apps.filter(lan_ip="",port=443).exists() else "443-free")
    result.append("443-permit" if p.permits.filter(port=443,destination=p.ip,attached=True).exists() else "443-unmanaged")
    session={}
    if not probe_connection(c,session=session)[0]:
        return tuple(result+["HTTP-failed"])
    opener=session["opener"]
    import re
    from panel.wg_acl import Snapshot, bindings
    from panel.management.commands.check_status import _interface_records
    from panel.wireguard import network
    def read(path):
        with opener.open(c.endpoint+"/rci/"+path,timeout=4) as res:
            return json.loads(res.read(1048576))
    def detail(tag):
        result.append(tag)
    name=None
    try:
        acme = read("show/acme")
        detail("wrapped" if "acme" in acme else "direct")
        acme = acme.get("acme",acme)
        name=acme.get("default-domain") or ""
        detail("known-device" if DEVICE_NAME.fullmatch(name) else "unknown-format" if name else "empty-device")
        detail("valid" if acme.get("default-domain-certificate-valid") is True else "no-valid-flag")
        nd=acme.get("ndns-domain") or ""
        if nd and re.fullmatch(r"[a-z0-9-]{1,63}\.(?:keenetic|netcraze)\.(?:link|pro|name)", nd):
            detail("known-ndns")
        if not (DEVICE_NAME.fullmatch(name) and acme.get("default-domain-certificate-valid") is True):
            name = None
    except HTTPError as exc:
        detail("no-acme-access" if exc.code in (401,403) else "acme-endpoint-error")
    except Exception:
        detail("no-acme-data")
    try:
        data = read("show/certificate")
        rows = data.get("certificate") if isinstance(data,dict) else data
        if isinstance(rows,list):
            detail("cert-list")
            trusted = [r for r in rows if isinstance(r,dict) and r.get("is-expired") is False
                       and r.get("is-ndns") is True and DEVICE_NAME.fullmatch(r.get("domain") or "")]
            if len(trusted)==1:
                detail("device-cert")
                name=name or trusted[0]["domain"]
        else:
            detail("no-cert-list")
    except Exception:
        detail("no-cert-data")
    try:
        dev, = [r["id"] for r in _interface_records(read("show/interface")) if r.get("address")==p.ip]
        rows = read("show/rc/access-list") or []
        groups=bindings(read("show/rc/interface"),dev)
        state=Snapshot(rows,groups,dev)
        for port in (80,443):
            detail(str(port)+"-"+(state.manual(str(network()[1]),p.ip,port) or "no-rule"))
    except Exception:
        detail("unknown-acl")
    try:
        endpoint,pin=(f"https://{name}:443","") if name else initial_tls(p)
        with build_opener(*handlers(endpoint,p.ip,pin)).open(endpoint+"/auth",timeout=5) as reply:
            result.append("HTTPS-answered")
    except HTTPError as exc:
        result.append("HTTPS-challenge" if exc.code==401 else "HTTPS-refused" if exc.code==403 else "HTTPS-other")
    except Exception as exc:
        reason=getattr(exc,'reason',exc)
        if isinstance(exc,ssl.SSLError):
            reason=exc
        result.append("TLS-certificate" if isinstance(reason,ssl.SSLCertVerificationError) else
                      "TLS-name" if isinstance(reason,ssl.SSLError) and "UNRECOGNIZED_NAME" in str(reason) else
                      "TLS-error" if isinstance(reason,ssl.SSLError) else "timeout" if isinstance(reason,TimeoutError) else
                      "refused" if isinstance(reason,ConnectionRefusedError) else "unavailable")
    return tuple(result)

summary=Counter()
for c in Connection.objects.filter(endpoint__startswith="http://",endpoint__endswith=":80",wg_tls_pin="",
        status="online",wg_peer__enabled=True,wg_peer__registered=True,wg_peer__deleting=False).select_related(
        "wg_peer__router__wireguardlease"):
    try:
        summary[check(c)]+=1
    except Exception:
        summary[("check-incomplete",)]+=1
print("WG HTTP profiles checked",sum(summary.values()))
for labels,count in summary.items():
    print("WG HTTP results",count,*labels)
PY
    exit 0
fi

SERVICE_UNIT="keenetic-panel.service"
SERVICE_USER="$(systemctl show --property=User --value "$SERVICE_UNIT" 2>/dev/null || true)"
[[ -n "$SERVICE_USER" ]] || SERVICE_USER="root"
SERVICE_GROUP="$(systemctl show --property=Group --value "$SERVICE_UNIT" 2>/dev/null || true)"
[[ -n "$SERVICE_GROUP" ]] || SERVICE_GROUP="$SERVICE_USER"
SERVICE_WORKDIR="$(systemctl show --property=WorkingDirectory --value "$SERVICE_UNIT" 2>/dev/null || true)"
ENVIRONMENT_FILES="$(systemctl show --property=EnvironmentFiles --value "$SERVICE_UNIT" 2>/dev/null || true)"
APP_DIR="${KEENETIC_APP_DIR:-${SERVICE_WORKDIR:-/opt/keenetic-webpanel}}"
ENV_FILE="${KEENETIC_ENV_FILE:-${ENVIRONMENT_FILES%% *}}"
ENV_FILE="${ENV_FILE#-}"
[[ -n "$ENV_FILE" ]] || ENV_FILE="/etc/keenetic-webpanel.env"
SERVICE_EXEC_START="$(systemctl show --property=ExecStart --value "$SERVICE_UNIT" 2>/dev/null || true)"
SERVICE_EXEC_PATH="$(sed -n 's/.*path=\([^ ;]*\).*/\1/p' <<< "$SERVICE_EXEC_START")"
VENV_DIR="${KEENETIC_VENV_DIR:-}"
if [[ -z "$VENV_DIR" && "$SERVICE_EXEC_PATH" == */bin/* ]]; then
    VENV_DIR="${SERVICE_EXEC_PATH%/bin/*}"
fi
if [[ -z "$VENV_DIR" || ! -x "$VENV_DIR/bin/python" ]]; then
    VENV_DIR=""
    for candidate in "$APP_DIR/.venv" "$APP_DIR/venv"; do
        if [[ -x "$candidate/bin/python" && -x "$candidate/bin/pip" ]]; then
            VENV_DIR="$candidate"
            break
        fi
    done
fi
[[ -n "$VENV_DIR" ]] || {
    echo "Не удалось определить Python-окружение из systemd-службы или каталога приложения." >&2
    exit 1
}
BACKUP_ROOT="/var/backups/keenetic-webpanel"
DATABASE_FILE=""
BACKUP_DIR=""
TMP_DIR="$(mktemp -d)"
BACKUP_READY=0
UPDATE_STARTED=0
UNITS_STOPPED=0

stop_panel_units() {
    systemctl stop keenetic-check-status.timer keenetic-check-panels.timer 2>/dev/null || true
    systemctl stop keenetic-check-status.service keenetic-check-panels.service 2>/dev/null || true
    systemctl stop keenetic-panel.service 2>/dev/null || true
}

start_panel_units() {
    systemctl start keenetic-panel.service
    for unit in keenetic-check-status.timer keenetic-check-panels.timer; do
        if systemctl cat "$unit" >/dev/null 2>&1; then
            systemctl start "$unit"
        fi
    done
}

run_as_app() {
    runuser -u "$SERVICE_USER" -- env \
        KEENETIC_SECRET_KEY="$KEENETIC_SECRET_KEY" \
        KEENETIC_HOSTS="${KEENETIC_HOSTS:-localhost,127.0.0.1}" \
        KEENETIC_DATABASE="$DATABASE_FILE" "$@"
}

restore_backup() {
    echo "Восстанавливаю предыдущую версию из $BACKUP_DIR"
    stop_panel_units

    tar -xzf "$BACKUP_DIR/app-source.tar.gz" -C "$APP_DIR"

    rm -f "${DATABASE_FILE}"*
    mkdir -p "$(dirname "$DATABASE_FILE")"
    cp -a "$BACKUP_DIR/$(basename "$DATABASE_FILE")"* "$(dirname "$DATABASE_FILE")/"
    chown "$SERVICE_USER:$SERVICE_GROUP" "${DATABASE_FILE}"*
    chown root:root "$APP_DIR"

    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a

    install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0755 "$APP_DIR/staticfiles"
    chown -R "$SERVICE_USER:$SERVICE_GROUP" "$APP_DIR/staticfiles"
    run_as_app "$VENV_DIR/bin/python" "$APP_DIR/manage.py" collectstatic --clear --noinput
    chown -R root:root "$APP_DIR/staticfiles"
    chmod o+x "$(dirname "$APP_DIR")" "$APP_DIR"
    chmod -R a+rX "$APP_DIR/staticfiles"
    find "$APP_DIR/staticfiles" -type d -exec chmod 0755 {} +
    find "$APP_DIR/staticfiles" -type f -exec chmod 0644 {} +

    start_panel_units
    echo "Предыдущая версия восстановлена."
}

on_exit() {
    local rc=$?
    trap - EXIT

    if (( rc != 0 )); then
        echo "Обновление завершилось с ошибкой." >&2
        if (( UPDATE_STARTED == 1 && BACKUP_READY == 1 )); then
            set +e
            restore_backup
            restore_rc=$?
            if (( restore_rc != 0 )); then
                echo "Автоматический откат не завершился. Резервная копия: $BACKUP_DIR" >&2
            fi
        elif (( UNITS_STOPPED == 1 )); then
            start_panel_units >/dev/null 2>&1 || true
        fi
        echo "Резервная копия: $BACKUP_DIR" >&2
    fi

    rm -rf "$TMP_DIR"
    exit "$rc"
}
trap on_exit EXIT

if (( EUID != 0 )); then
    echo "Запустите обновление от root, например: curl -fsSL https://raw.githubusercontent.com/Sam4015/KeenWEBPANEL/main/scripts/update.sh | sudo bash" >&2
    exit 1
fi

for command in curl tar python3 runuser systemctl; do
    command -v "$command" >/dev/null 2>&1 || {
        echo "Не найдена обязательная команда: $command" >&2
        exit 1
    }
done

for path in "$APP_DIR/manage.py" "$VENV_DIR/bin/pip" "$VENV_DIR/bin/python" "$ENV_FILE"; do
    [[ -e "$path" ]] || {
        echo "Не найдена обязательная часть установленной панели: $path" >&2
        exit 1
    }
done

set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a
DATABASE_FILE="${KEENETIC_DATABASE:-$APP_DIR/data.sqlite3}"
[[ "$DATABASE_FILE" == /* ]] || DATABASE_FILE="$APP_DIR/$DATABASE_FILE"
[[ -f "$DATABASE_FILE" ]] || {
    echo "Не найдена база данных панели: $DATABASE_FILE" >&2
    exit 1
}

id -u "$SERVICE_USER" >/dev/null 2>&1 || {
    echo "Системный пользователь $SERVICE_USER не найден." >&2
    exit 1
}

mkdir -p "$BACKUP_ROOT"
BACKUP_DIR="$BACKUP_ROOT/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -m 0700 "$BACKUP_DIR"

echo "Скачиваю версию $SOURCE_REF из Sam4015/KeenWEBPANEL..."
if [[ "$SOURCE_REF" == "main" ]]; then
    SOURCE_ARCHIVE_URL="https://github.com/Sam4015/KeenWEBPANEL/archive/refs/heads/main.tar.gz"
else
    SOURCE_ARCHIVE_URL="https://github.com/Sam4015/KeenWEBPANEL/archive/${SOURCE_REF}.tar.gz"
fi
curl --fail --location --silent --show-error \
    "$SOURCE_ARCHIVE_URL" \
    -o "$TMP_DIR/source.tar.gz"
mkdir "$TMP_DIR/source"
tar -xzf "$TMP_DIR/source.tar.gz" -C "$TMP_DIR/source" --strip-components=1

for path in "$TMP_DIR/source/manage.py" "$TMP_DIR/source/requirements.txt" "$TMP_DIR/source/panel"; do
    [[ -e "$path" ]] || {
        echo "Скачанный архив не похож на KeenWEBPANEL." >&2
        exit 1
    }
done

stop_panel_units
UNITS_STOPPED=1

tar -C "$APP_DIR" \
    --exclude='./.venv' --exclude='./staticfiles' --exclude='./*.sqlite3*' \
    -czf "$BACKUP_DIR/app-source.tar.gz" .
cp -a "${DATABASE_FILE}"* "$BACKUP_DIR/"
cp -a "$ENV_FILE" "$BACKUP_DIR/"
BACKUP_READY=1
UPDATE_STARTED=1

tar -C "$TMP_DIR/source" --exclude='.git' --exclude='.venv' \
    --exclude='staticfiles' --exclude='*.sqlite3*' -cf - . | tar -C "$APP_DIR" -xf -
chown -R root:root "$APP_DIR"

"$VENV_DIR/bin/pip" install --upgrade -r "$APP_DIR/requirements.txt"

set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a

install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0755 "$APP_DIR/staticfiles"
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$APP_DIR/staticfiles"
run_as_app "$VENV_DIR/bin/python" "$APP_DIR/manage.py" migrate --noinput
run_as_app "$VENV_DIR/bin/python" "$APP_DIR/manage.py" collectstatic --clear --noinput
run_as_app "$VENV_DIR/bin/python" "$APP_DIR/manage.py" check

chown -R root:root "$APP_DIR/staticfiles"
chmod o+x "$(dirname "$APP_DIR")" "$APP_DIR"
chmod -R a+rX "$APP_DIR/staticfiles"
find "$APP_DIR/staticfiles" -type d -exec chmod 0755 {} +
find "$APP_DIR/staticfiles" -type f -exec chmod 0644 {} +

start_panel_units
systemctl is-active --quiet keenetic-panel.service

echo "KeenWEBPANEL обновлена."
echo "Резервная копия: $BACKUP_DIR"
