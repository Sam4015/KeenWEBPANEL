#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR="/opt/keenetic-webpanel"
DATA_DIR="/var/lib/keenetic-webpanel"
ENV_FILE="/etc/keenetic-webpanel.env"
NGINX_SITE="/etc/nginx/sites-available/keenetic-webpanel"
SERVICE_USER="keenetic-webpanel"
DOMAIN=""
LE_EMAIL=""
SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    cat <<'EOF'
Usage: sudo bash scripts/install.sh [--domain your.domain] [--email admin@example.com]

If --domain is omitted, the installer asks for a domain interactively.
The domain must already point to this VPS, with inbound ports 80 and 443 open.
EOF
}

while (($#)); do
    case "$1" in
        --domain) DOMAIN="${2:-}"; shift 2 ;;
        --email) LE_EMAIL="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ -z "$DOMAIN" ]]; then
    read -r -p "Домен панели (например, panel.example.com): " DOMAIN
fi
DOMAIN="${DOMAIN,,}"

if [[ $EUID -ne 0 ]]; then
    echo "Запустите установщик от root: sudo bash scripts/install.sh --domain ..." >&2
    exit 1
fi
if [[ ! -f "$SOURCE_DIR/manage.py" || ! -f "$SOURCE_DIR/requirements.txt" || ! -d "$SOURCE_DIR/panel" ]]; then
    echo "Исходники проекта не найдены. Запустите скрипт из корня KeenWEBPANEL." >&2
    exit 1
fi
if [[ -e "$APP_DIR" || -e "$ENV_FILE" || -e "$DATA_DIR/data.sqlite3" ]] || systemctl cat keenetic-panel.service >/dev/null 2>&1; then
    echo "Обнаружена существующая установка панели, установщик остановлен, чтобы сохранить имеющиеся данные." >&2
    exit 1
fi
if ! command -v systemctl >/dev/null || [[ "$(ps -p 1 -o comm= | tr -d ' ')" != "systemd" ]]; then
    echo "Требуется VPS на Debian/Ubuntu с systemd." >&2
    exit 1
fi

if [[ -z "$LE_EMAIL" ]]; then
    read -r -p "Email для уведомлений Let's Encrypt: " LE_EMAIL
fi
if [[ ! "$LE_EMAIL" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; then
    echo "Введите корректный email для выпуска HTTPS-сертификата." >&2
    exit 2
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3 python3-venv python3-pip build-essential libffi-dev libssl-dev openssl nginx certbot

if ! python3 - "$DOMAIN" <<'PY'
import re, sys
name = sys.argv[1]
label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
valid = len(name) <= 253 and re.fullmatch(rf"{label}(?:\.{label})+", name)
raise SystemExit(0 if valid else 1)
PY
then
    echo "Укажите домен без https://, пути и порта, например panel.example.com." >&2
    exit 2
fi

id -u "$SERVICE_USER" >/dev/null 2>&1 || useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
install -d -o root -g root -m 0755 "$APP_DIR"
tar -C "$SOURCE_DIR" --exclude=.git --exclude=.venv --exclude=work --exclude='*.sqlite3*' -cf - . | tar -C "$APP_DIR" -xf -
chown -R root:root "$APP_DIR"
find "$APP_DIR" -type d -exec chmod 0755 {} +
find "$APP_DIR" -type f -exec chmod 0644 {} +
chmod 0755 "$APP_DIR/scripts/install.sh"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$DATA_DIR"
install -d -o root -g root -m 0755 /var/www/letsencrypt/.well-known/acme-challenge

python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --upgrade pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"

SECRET_KEY="$(openssl rand -hex 48)"
printf 'KEENETIC_SECRET_KEY=%s\nKEENETIC_HOSTS=%s\nKEENETIC_DATABASE=%s\n' \
    "$SECRET_KEY" "$DOMAIN" "$DATA_DIR/data.sqlite3" > "$ENV_FILE"
chown root:"$SERVICE_USER" "$ENV_FILE"
chmod 0640 "$ENV_FILE"

cat > "$NGINX_SITE" <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    location ^~ /.well-known/acme-challenge/ { root /var/www/letsencrypt; }
    location /static/ { alias $APP_DIR/staticfiles/; expires 7d; add_header Cache-Control "public"; }
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP \$remote_addr;
    }
}
EOF
ln -sfn "$NGINX_SITE" /etc/nginx/sites-enabled/keenetic-webpanel
nginx -t
systemctl enable --now nginx
systemctl reload nginx
certbot certonly --webroot -w /var/www/letsencrypt -d "$DOMAIN" \
    --email "$LE_EMAIL" --agree-tos --non-interactive --keep-until-expiring

sed "s/PANEL_DOMAIN/$DOMAIN/g" "$APP_DIR/deploy/keenetic-panel.nginx" > "$NGINX_SITE"
nginx -t

cat > /etc/systemd/system/keenetic-panel.service <<EOF
[Unit]
Description=KeenWEBPANEL Django application
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
WorkingDirectory=$APP_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$APP_DIR/.venv/bin/gunicorn wsgi:application --bind 127.0.0.1:8000 --workers 2 --timeout 30
Restart=on-failure
User=$SERVICE_USER
Group=$SERVICE_USER
UMask=0027
NoNewPrivileges=true
PrivateTmp=true
[Install]
WantedBy=multi-user.target
EOF

for spec in "status:check_status" "panels:check_panel_status"; do
    name="${spec%%:*}"
    command="${spec#*:}"
    cat > "/etc/systemd/system/keenetic-check-$name.service" <<EOF
[Unit]
Description=KeenWEBPANEL $name check
After=network-online.target keenetic-panel.service
[Service]
Type=oneshot
WorkingDirectory=$APP_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$APP_DIR/.venv/bin/python manage.py $command
User=$SERVICE_USER
Group=$SERVICE_USER
UMask=0027
EOF
done

cp "$APP_DIR/deploy/keenetic-check-status.timer" /etc/systemd/system/
cp "$APP_DIR/deploy/keenetic-check-panels.timer" /etc/systemd/system/
install -d -o root -g root -m 0755 /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/reload-nginx <<'EOF'
#!/bin/sh
systemctl reload nginx
EOF
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/reload-nginx
systemctl daemon-reload
run_as_app() {
    runuser -u "$SERVICE_USER" -- env \
        KEENETIC_SECRET_KEY="$SECRET_KEY" KEENETIC_HOSTS="$DOMAIN" \
        KEENETIC_DATABASE="$DATA_DIR/data.sqlite3" "$@"
}
run_as_app "$APP_DIR/.venv/bin/python" "$APP_DIR/manage.py" migrate --noinput
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0755 "$APP_DIR/staticfiles"
run_as_app "$APP_DIR/.venv/bin/python" "$APP_DIR/manage.py" collectstatic --noinput
chown -R root:root "$APP_DIR/staticfiles"
chmod -R a+rX "$APP_DIR/staticfiles"
systemctl enable --now keenetic-panel.service keenetic-check-status.timer keenetic-check-panels.timer certbot.timer
bash "$APP_DIR/scripts/install-traffic.sh" "$APP_DIR" "$APP_DIR/.venv" "$ENV_FILE" "$SERVICE_USER" "$SERVICE_USER"
systemctl reload nginx

echo
run_as_app "$APP_DIR/.venv/bin/python" "$APP_DIR/manage.py" shell -c \
    'import secrets
from django.contrib.auth import get_user_model
password = secrets.token_urlsafe(20)
get_user_model().objects.create_superuser("admin", password=password, must_change_password=True)
print("Первый вход — admin. Временный пароль:", password)'
systemctl restart keenetic-panel.service
echo
echo "Готово: https://$DOMAIN"
echo "При первом входе задайте новый пароль. Не публикуйте вывод установщика."
echo "Добавьте клиентов и адреса роутеров в панели. Перед этим проверьте, что DNS A-запись домена указывает на этот VPS."

