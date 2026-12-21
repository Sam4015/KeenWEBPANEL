#!/usr/bin/env bash
# Install alongside the existing panel, using its non-root account and database.
set -Eeuo pipefail
app=$1
venv=$2
env_file=$3
user=$4
group=$5
for value in "$app" "$venv" "$env_file"; do
    [[ "$value" =~ ^/[a-zA-Z0-9._/-]+$ ]]
done
for value in "$user" "$group"; do
    [[ "$value" =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]]
done
[[ "$(id -u "$user")" != 0 && -x "$venv/bin/python" && -f "$env_file" ]]
unit=$(mktemp)
trap 'unlink "$unit"' EXIT
sed -e "s|^User=.*|User=$user|" -e "s|^Group=.*|Group=$group|" \
    -e "s|^EnvironmentFile=/etc/keenetic-webpanel.env|EnvironmentFile=$env_file|" \
    -e "s|/opt/keenetic-webpanel/.venv|$venv|g" \
    -e "s|/opt/keenetic-webpanel|$app|g" "$app/deploy/keenetic-traffic.service" > "$unit"
install -o root -g root -m 0644 "$unit" /etc/systemd/system/keenetic-traffic.service
systemctl daemon-reload
systemctl enable keenetic-traffic.service
systemctl restart keenetic-traffic.service
systemctl is-active --quiet keenetic-traffic.service
