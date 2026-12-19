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

# Final verification only. The release was installed by the preceding revision.
if [[ "$SOURCE_REF" != main ]]; then
    systemctl is-active --quiet keenetic-panel.service
    systemctl is-active --quiet keen-wg-check.timer
    systemctl is-active --quiet keen-wg-proxy.service
    runuser -u keenetic-webpanel -- /usr/bin/python3 -I -B - <<'PY'
from contextlib import closing
from pathlib import Path
import hashlib
import sqlite3

files = {'panel/urls.py': '399ebcec7698495028ca9de991f1ca3b2c0ce58bd885da6f125713b94693242d',
         'panel/wg_firewall.py': '0d55c1538223f2d0a1a76e815d5f161119294098dadc2ca1a3f683b0c709d273',
         'panel/wg_acl.py': 'e1f50d37ca32b12664d5ab3ccc95e8d121511f10f3628917ee1c1fa60ba97c8f',
         'panel/wg_proxy.py': '895c1b0c6d12f3be3dee7e7a90fea11684757adf9971f2532ac1ab0f565cc751',
         'panel/migrations/0018_client_removal_and_wg_rci.py': '30045a44ebad2df93f7c82c98d5dd954c850ad713f282e822d76602be3be5d1c'}
for name, checksum in files.items():
    if hashlib.sha256((Path("/srv/keenetic-router-manager") / name).read_bytes()).hexdigest() != checksum:
        raise SystemExit("Unmatched deployment")
with closing(sqlite3.connect("file:/var/lib/keenetic-webpanel/data.sqlite3?mode=ro", uri=True)) as db:
    db.execute("PRAGMA query_only=ON")
    if db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone() != ("0018_client_removal_and_wg_rci",):
        raise SystemExit("Unmatched migration")
    print("Release 549af42 confirmed")
    print("Hub registrations (total, automatic, pending removal):", db.execute(
        "SELECT count(*),sum(firewall_enabled),sum(deleting) FROM panel_wireguardpeer").fetchone())
    rows = db.execute("""
        SELECT a.lan_ip<>'', a.status='online', a.check_message='', p.firewall_enabled,
               EXISTS(SELECT 1 FROM panel_managedpermit m WHERE m.peer_id=a.peer_id
                    AND m.destination=coalesce(nullif(a.lan_ip,''),l.ip) AND m.port=a.port AND m.attached),
               julianday(a.checked_at)>julianday('now','-5 minutes'),
               EXISTS(SELECT 1 FROM panel_connection c WHERE c.wg_peer_id=p.id AND c.status='online'),
               CASE WHEN p.firewall_message LIKE '%ручное правило%' THEN 'manual'
                    WHEN p.firewall_message LIKE '%конфликт правил%' THEN 'conflict'
                    WHEN p.firewall_message LIKE '%Привязано правил%' THEN 'verified'
                    WHEN p.firewall_message LIKE '%проверить правила%' THEN 'unverified'
                    ELSE 'other' END
        FROM panel_localapp a JOIN panel_wireguardpeer p ON p.id=a.peer_id
        JOIN panel_wireguardlease l ON p.router_id=l.router_id WHERE a.port=2222
    """).fetchall()
    print("Registered services on requested port:", len(rows))
    for lan, reachable, ok, auto, attached, fresh, rci, rules in rows:
        print("Service status:", "LAN" if lan else "VPN", "fresh", bool(fresh), "reachable", bool(reachable),
              "HTTP success or redirect", bool(ok and reachable), "auto", bool(auto),
              "attached", bool(attached), "RCI", bool(rci), "ACL", rules)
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
