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
        if (( BACKUP_READY )); then echo "Резервная копия: $BACKUP_DIR" >&2; fi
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

# Single-use panel-only release on the existing hub.
if [[ "$SOURCE_REF" != main ]]; then
    [[ "$SOURCE_REF" != main && -e /etc/keen-wg/panel.env ]] && systemctl is-active --quiet keen-wg.service || exit 1
    mkdir -p "$BACKUP_ROOT"
    BACKUP_DIR="$(mktemp -d "$BACKUP_ROOT/before-d3eaab5-XXXXXXXX")"
    /usr/bin/python3 -I "$TMP_DIR/source/scripts/once-d3eaab5.py" "$APP_DIR" "$ENV_FILE" "$BACKUP_DIR"
    exit 0
fi

# A hub has its own timers, ACLs and privileged helper. Never apply the
# recursive ownership changes or ordinary SQLite rollback to that layout.
if [[ -e /etc/keen-wg/panel.env || "$ENVIRONMENT_FILES" == *"/etc/keen-wg/"* ]] || systemctl is-active --quiet keen-wg.service; then
    python3 -I "$TMP_DIR/source/scripts/check-hub-release.py" "$TMP_DIR/source" "$APP_DIR" "$DATABASE_FILE"
    units=(keenetic-panel.service keen-wg.service keen-wg-sync.socket keen-wg-refresh.timer keen-wg-check.timer keenetic-traffic.service)
    if systemctl cat keen-wg-proxy.service >/dev/null 2>&1 || grep -qs '^WG_PROXY_DOMAIN=.' /etc/keen-wg/panel.env; then
        units+=(keen-wg-proxy.service)
    fi
    for unit in "${units[@]}"; do
        systemctl is-active --quiet "$unit" || { echo "Не запущена служба $unit" >&2; exit 1; }
    done
    echo "Код панели и статика уже соответствуют релизу, миграции применены. Службы хаба работают."
    exit 0
fi

mkdir -p "$BACKUP_ROOT"
BACKUP_DIR="$BACKUP_ROOT/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -m 0700 "$BACKUP_DIR"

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
if [[ "$(id -u "$SERVICE_USER")" != 0 ]]; then
    bash "$APP_DIR/scripts/install-traffic.sh" "$APP_DIR" "$VENV_DIR" "$ENV_FILE" "$SERVICE_USER" "$SERVICE_GROUP"
else
    echo "Для сбора трафика переведите панель на отдельного непривилегированного пользователя."
fi

echo "KeenWEBPANEL обновлена."
echo "Резервная копия: $BACKUP_DIR"
