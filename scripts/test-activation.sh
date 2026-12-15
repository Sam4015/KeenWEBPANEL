#!/bin/bash
# Disposable GitHub-hosted runner only. All listening sockets use the lab namespace.
set -euo pipefail
[[ $EUID = 0 && ${1:-} = --github-hosted-lab && -d /home/runner/work ]]
app=/srv/keen-hub-ci
envfile=/etc/keen-hub-ci.env
[[ ! -e $app && ! -e $envfile && ! -e /etc/keen-wg ]]
! systemctl cat keenetic-panel.service >/dev/null 2>&1 || exit 1
ip netns add keen-ci
net=(ip netns exec keen-ci)
"${net[@]}" ip link set lo up
"${net[@]}" sysctl -qw net.ipv4.ip_unprivileged_port_start=443
mkdir -m 701 "$app"
cp -r panel deploy manage.py settings.py wsgi.py "$app/"
python3 -m venv "$app/.venv"
"$app/.venv/bin/pip" install -q -r requirements.txt
umask 077
export KEENETIC_SECRET_KEY=disposable-ci-test
printf 'KEENETIC_SECRET_KEY=%s\nKEENETIC_HOSTS=lab.example.net\n' "$KEENETIC_SECRET_KEY" > "$envfile"
"$app/.venv/bin/python" "$app/manage.py" migrate --noinput >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3 \
    -subj /CN=lab.example.net -addext 'subjectAltName=DNS:lab.example.net,DNS:*.lab.example.net' \
    -keyout "$app/panel/lab.key" -out "$app/panel/lab.crt"
export CURL_CA_BUNDLE="$app/panel/lab.crt"
cat >/etc/systemd/system/keenetic-panel.service <<UNIT
[Service]
User=root
Group=root
WorkingDirectory=$app
EnvironmentFile=$envfile
NetworkNamespacePath=/run/netns/keen-ci
ExecStart=$app/.venv/bin/gunicorn wsgi:application --bind 127.0.0.1:443 --keyfile $app/panel/lab.key --certfile $app/panel/lab.crt
UNIT
for task in status panels; do
    printf '[Service]\nEnvironmentFile=%s\nExecStart=/usr/bin/true\n' "$envfile" >"/etc/systemd/system/keenetic-check-$task.service"
done
for unit in keen-wg keen-wg-sync@ keen-wg-refresh keen-wg-check keen-wg-proxy; do
    dir="/run/systemd/system/$unit.service.d"
    mkdir -p "$dir"
    printf '[Service]\nNetworkNamespacePath=/run/netns/keen-ci\n' >"$dir/20-lab.conf"
done
printf '[Service]\nExecStartPre=/usr/bin/test ! -e /run/keen-fail\n' >/run/systemd/system/keen-wg-refresh.service.d/30-fail.conf
systemctl daemon-reload
systemctl start keenetic-panel.service
trap 'journalctl -u keen-wg-proxy.service -u keenetic-panel.service -u keen-wg.service -u keen-wg-sync.socket -u keen-wg-refresh.service -u keen-wg-check.service -u "keen-wg-sync@*" -n 55 --no-pager' ERR
activate=("${net[@]}" /usr/bin/python3 -I scripts/activate-hub.py lab.example.net --migrate-root)
"${activate[@]}" --check
touch /run/keen-fail
if "${activate[@]}"; then exit 1; fi
test -f /var/backups/keenetic-webpanel/before-hub-*/data.sqlite3
test ! -e /etc/keen-wg
test "$(systemctl show -p User --value keenetic-panel)" = root
systemctl is-active --quiet keenetic-panel
unlink /run/keen-fail
"${activate[@]}"
test "$(systemctl show -p User --value keenetic-panel)" = keenetic-webpanel
test "$(stat -c %U /var/lib/keenetic-webpanel/data.sqlite3)" = keenetic-webpanel
systemctl restart keen-wg.service
systemctl start keen-wg-refresh.service
"${net[@]}" wg show wg-panel listen-port | grep -Fx 51871

# Run the distribution Nginx binary without installing or starting a host service.
lab=/run/keen-proxy-ci
tls=/etc/letsencrypt/live/keen-ci
test ! -e "$tls"
mkdir -p "$tls" "$lab/sites" /var/log/nginx /var/lib/nginx
(
    cd "$lab"
    apt-get download nginx
    dpkg-deb -x nginx_*.deb "$lab"
)
cp "$app/panel/lab.crt" "$tls/fullchain.pem"
cp "$app/panel/lab.key" "$tls/privkey.pem"
cat >"$lab/nginx.conf" <<CONF
pid $lab/nginx.pid;
error_log stderr;
events {}
http {
    access_log off;
    server {
        listen 443 ssl;
        server_name lab.example.net;
        ssl_certificate $tls/fullchain.pem;
        ssl_certificate_key $tls/privkey.pem;
        location / {
            proxy_pass https://127.0.0.1:8443;
            proxy_set_header Host \$host;
            proxy_set_header X-Forwarded-Proto https;
        }
    }
    include $lab/sites/*.conf;
}
CONF
sed -i 's/127.0.0.1:443 /127.0.0.1:8443 /' /etc/systemd/system/keenetic-panel.service
systemctl daemon-reload
systemctl restart keenetic-panel.service
"${net[@]}" "$lab/usr/sbin/nginx" -c "$lab/nginx.conf"
sed -e "s|^NGINX = .*|NGINX = ['$lab/usr/sbin/nginx', '-c', '$lab/nginx.conf']|" \
    -e "s|^NGINX_SITE = .*|NGINX_SITE = Path('$lab/sites/apps.conf')|" \
    scripts/activate-hub.py >"$lab/activate.py"
apps=("${net[@]}" /usr/bin/python3 -I "$lab/activate.py" lab.example.net --apps-domain lab.example.net --cert-name keen-ci --lan-slots 2)
"${apps[@]}" --check
printf '[Service]\nExecStartPre=/usr/bin/test ! -e /run/keen-fail\n' >/run/systemd/system/keen-wg-proxy.service.d/30-fail.conf
touch /run/keen-fail
# Only the proxy should fail. Verify the previously working hub is restored.
unlink /run/systemd/system/keen-wg-refresh.service.d/30-fail.conf
systemctl daemon-reload
if "${apps[@]}"; then exit 1; fi
test ! -e "$lab/sites/apps.conf"
test -f /var/backups/keenetic-webpanel/before-apps-*/hub.env
systemctl is-active --quiet keenetic-panel
"${net[@]}" wg show wg-panel listen-port | grep -Fx 51871
unlink /run/keen-fail
"${apps[@]}"
"${net[@]}" wg show kwg-lan-1 listen-port | grep -Fx 51872
systemctl is-active --quiet keen-wg-proxy
systemctl restart keen-wg.service
systemctl start keen-wg-refresh.service
"${net[@]}" wg show kwg-lan-1 listen-port | grep -Fx 51872
"${net[@]}" "$lab/usr/sbin/nginx" -c "$lab/nginx.conf" -s quit
