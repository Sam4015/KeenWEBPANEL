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
cp -r panel deploy requirements.txt manage.py settings.py wsgi.py "$app/"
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
for unit in keen-wg keen-wg-onboard keen-wg-sync@ keen-wg-refresh keen-wg-check keen-wg-proxy; do
    dir="/run/systemd/system/$unit.service.d"
    mkdir -p "$dir"
    printf '[Service]\nNetworkNamespacePath=/run/netns/keen-ci\n' >"$dir/20-lab.conf"
done
printf '[Service]\nExecStartPre=/usr/bin/test ! -e /run/keen-fail\n' >/run/systemd/system/keen-wg-refresh.service.d/30-fail.conf
systemctl daemon-reload
systemctl start keenetic-panel.service
trap 'journalctl -u keen-wg-proxy.service -u keenetic-panel.service -u keen-wg.service -u keen-wg-sync.socket -u keen-wg-refresh.service -u keen-wg-check.service -u "keen-wg-sync@*" -n 55 --no-pager' ERR
# OnBootSec may fire immediately in the disposable VM. Drain its jobs
# before restarting the test interface and its dependent sync socket.
restart_lab_hub() {
    systemctl is-active --quiet keen-wg-onboard.service
    systemctl stop keen-wg-onboard.service keen-wg-refresh.timer keen-wg-check.timer
    local job attempt state
    for job in keen-wg-check.service keen-wg-refresh.service; do
        for attempt in {1..60}; do
            state=$(systemctl show -p ActiveState --value "$job")
            [[ "$state" == inactive || "$state" == failed ]] && break
            sleep 1
        done
        [[ "$state" == inactive || "$state" == failed ]]
    done
    systemctl restart keen-wg.service
    systemctl start keen-wg-refresh.service
    systemctl start keen-wg-onboard.service keen-wg-refresh.timer keen-wg-check.timer
}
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
restart_lab_hub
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
# Multiple intentional failures, rollbacks and immediate retries in the same
# ten-second systemd start interval are specific to this disposable lab.
systemctl reset-failed keen-wg.service keen-wg-refresh.service keenetic-panel.service
"${apps[@]}"
"${net[@]}" wg show kwg-lan-1 listen-port | grep -Fx 51872
systemctl is-active --quiet keen-wg-proxy
restart_lab_hub
"${net[@]}" wg show kwg-lan-1 listen-port | grep -Fx 51872
# Create a second router via the real Django views, then use its imported
# configuration, a private lab service and the actual Nginx -> proxy chain.
ip netns add keen-router
router=(ip netns exec keen-router)
"${net[@]}" ip link add testwan type veth peer name testpeer
"${net[@]}" ip link set testpeer netns keen-router
"${net[@]}" ip addr add 192.0.2.1/30 dev testwan
"${net[@]}" ip link set testwan up
"${net[@]}" ip route add default via 192.0.2.2
"${router[@]}" ip link set lo up
"${router[@]}" ip addr add 192.168.1.1/24 dev lo
"${router[@]}" ip addr add 192.0.2.2/30 dev testpeer
"${router[@]}" ip link set testpeer up
(
    cd "$app"
    set -a
    source "$envfile"
    source /etc/keen-wg/panel.env
    set +a
    "${net[@]}" runuser -u keenetic-webpanel -- "$app/.venv/bin/python" - <<'PY'
import os, re, django
from pathlib import Path
os.environ["DJANGO_SETTINGS_MODULE"] = "settings"
django.setup()
from django.test import Client
from panel.models import User, Router
client = Client(HTTP_HOST="lab.example.net")
owner = User.objects.create_user(username="lab")
client.force_login(owner)
for name in ("first", "second"):
    router = Router.objects.create(owner=owner, name=name)
    path = f"/routers/{router.pk}/wg/"
    assert client.post(path + "create/", secure=True).status_code == 302
conf = client.post(path + "download/", secure=True).content.decode()
assert "lab.example.net:51872" in conf and "Address = 10.77.0.3/24" in conf
assert "AllowedIPs = 10.77.0.1/32" in conf
folder = Path(os.environ["KEENETIC_DATABASE"]).parent
(folder / "lab.conf").write_text(conf.replace("lab.example.net", "192.0.2.1"))
assert client.post(path + "apps/add/", dict(name="AWG Manager", scheme="http", port="2222",
    lan_ip="192.168.1.1", login_mode="awg", login="lab", password="lab-only"), secure=True).status_code == 302
response = client.post(path + f"apps/{router.wg.apps.get().pk}/open/", secure=True)
assert response.status_code == 200
html = response.content.decode()
(folder / "host").write_text(re.search('action="https://([^/]+)', html)[1])
(folder / "body").write_text('ticket=' + re.search('name="ticket" value="([^"]+)', html)[1])
PY
)
data=/var/lib/keenetic-webpanel
cfg=$(mktemp /etc/wireguard/labXXXXXX.conf)
cp "$data/lab.conf" "$cfg"
"${router[@]}" ip link add wg-client type wireguard
wg-quick strip "$cfg" | "${router[@]}" wg setconf wg-client /dev/stdin
address=$(sed -n 's/^Address = //p' "$cfg")
"${router[@]}" ip address add "$address" dev wg-client
"${router[@]}" ip link set wg-client up
unlink "$cfg"
"${router[@]}" ip route show exact 10.77.0.0/24 | grep -F 'dev wg-client proto kernel'
test -z "$("${router[@]}" ip route show exact 10.77.0.1/32)"
"${router[@]}" python3 -I - <<'PY' &
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
class Panel(BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == "/api/auth/login" and self.client_address[0] == "10.77.0.1"
        assert json.loads(self.rfile.read(int(self.headers["Content-Length"]))) == {
            "method": "router", "login": "lab", "password": "lab-only"}
        self.send_response(200)
        self.send_header("Set-Cookie", "awg_session=lab-cookie; HttpOnly; Path=/")
        self.end_headers()
        self.wfile.write(b'{"success":true}')
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        if self.headers.get("Cookie") == "awg_session=lab-cookie":
            self.wfile.write(b"authenticated on isolated router")
HTTPServer(("192.168.1.1", 2222), Panel).serve_forever()
PY
listener=$!
trap 'kill "$listener" 2>/dev/null || true' EXIT
# A WG handshake can finish before Python starts listening. Wait for a real
# unauthenticated GET through the same device as the second panel.
"${net[@]}" runuser -u keenetic-webpanel -- curl -q --noproxy '*' --interface 'if!kwg-lan-1' \
    --retry 8 --retry-connrefused --retry-delay 1 --max-time 2 -fsS -o /dev/null http://192.168.1.1:2222/
host=$(cat "$data/host")
get=("${net[@]}" curl -q --noproxy '*' --resolve "$host:443:127.0.0.1" --max-time 10 -fsS)
"${get[@]}" -c "$lab/cookies" -H 'Origin: https://lab.example.net' --data-binary "@$data/body" "https://$host/.keen-entry" >/dev/null
"${get[@]}" -b "$lab/cookies" "https://$host/" | grep -Fx 'authenticated on isolated router'
if grep -q 'lab-cookie' "$lab/cookies"; then exit 1; fi
# Verify the scheduled checker can also reach the LAN service on the second tunnel.
systemctl start keen-wg-check.service
runuser -u keenetic-webpanel -- python3 -I - "$data/data.sqlite3" <<'PY'
import sqlite3, sys
with sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True) as db:
    row = db.execute("SELECT status, checked_at, check_message FROM panel_localapp WHERE port=2222").fetchone()
    assert row and row[0] == "online" and row[1] and not row[2], row
PY
kill "$listener"
trap - EXIT
# Verify the unprivileged sampler through the actual second WG interface.
# The onboarding worker must verify RCI before the sampler can read counters.
systemctl stop keen-wg-check.timer keen-wg-check.service
systemctl is-active --quiet keen-wg-onboard.service
mkdir -p /run/systemd/system/keenetic-traffic.service.d
printf '[Service]\nNetworkNamespacePath=/run/netns/keen-ci\n' >/run/systemd/system/keenetic-traffic.service.d/20-lab.conf
"${router[@]}" python3 -I - <<'PY' &
import json, time
from http.server import BaseHTTPRequestHandler, HTTPServer
class Stats(BaseHTTPRequestHandler):
    def do_GET(self):
        assert self.client_address[0] == "10.77.0.1"
        assert self.headers["X-NDMA-TKN"] == "lab-only"
        data = {"/rci/show/version": {"title": "5.1.10", "model": "Lab"},
                "/rci/show/system": {"uptime": 1200},
                "/rci/show/interface": [{"id": "Bridge0", "type": "Bridge", "state": "up"}]}
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(data[self.path]).encode())
    def do_POST(self):
        assert self.path == "/rci/" and self.client_address[0] == "10.77.0.1"
        assert self.headers["X-NDMA-TKN"] == "lab-only"
        assert json.loads(self.rfile.read(int(self.headers["Content-Length"]))) == [
            {"show": {"interface": {"name": "Bridge0", "stat": {}}}}]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps([{"show":{"interface":{"stat":{
            "rxbytes":int(time.monotonic()*10000), "txbytes":0}}}}]).encode())
HTTPServer(("10.77.0.3", 80), Stats).serve_forever()
PY
listener=$!
trap 'kill "$listener" 2>/dev/null || true' EXIT
(
    cd "$app"
    set -a
    source "$envfile"
    source /etc/keen-wg/panel.env
    set +a
    "${net[@]}" runuser -u keenetic-webpanel -- "$app/.venv/bin/python" - <<'PY'
import os, django, time
os.environ["DJANGO_SETTINGS_MODULE"] = "settings"
django.setup()
from django.utils import timezone
from panel.models import Connection, Router, TrafficWatch
from panel.secrets import encrypt_secret
router = Router.objects.get(name="second")
peer = router.wg
peer.firewall_http = True
peer.save(update_fields=["firewall_http"])
c = Connection.objects.create(router=router, wg_peer=peer, name="Traffic", method="vpn",
    endpoint="http://10.77.0.3:80", auth_method="token", password="fernet$" + encrypt_secret("lab-only"),
    wg_setup_started=timezone.now())
for _ in range(35):
    time.sleep(1)
    c.refresh_from_db()
    if c.status == "online":
        break
assert c.status == "online" and c.firmware == "5.1.10" and c.wg_setup_started is None
print("Initial RCI verified over WireGuard without browser or periodic checker")
TrafficWatch.objects.create(connection=c, until=int(time.time())+45)
PY
)
bash scripts/install-traffic.sh "$app" "$app/.venv" "$envfile" keenetic-webpanel keenetic-webpanel
runuser -u keenetic-webpanel -- python3 -I - "$data/data.sqlite3" <<'PY'
import json, sqlite3, sys, time
with sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True) as db:
    for _ in range(25):
        rows = db.execute("SELECT stamp,counters FROM panel_trafficframe ORDER BY stamp").fetchall()
        if len(rows) >= 2:
            break
        time.sleep(1)
    assert len(rows) >= 2
    before, after = [json.loads(counters)["Bridge::Bridge0"] for _, counters in rows[:2]]
    assert after[0] > before[0] and after[1] == before[1] == 0
    print("Traffic service received two WG samples", rows[1][0]-rows[0][0], "seconds apart")
PY
mkdir -p "$app/staticfiles"
cp -r panel/static/panel "$app/staticfiles/"
python3 -I scripts/check-hub-release.py "$PWD" "$app" "$data/data.sqlite3"
echo '/* simulated drift */' >> "$app/staticfiles/panel/traffic.css"
if python3 -I scripts/check-hub-release.py "$PWD" "$app" "$data/data.sqlite3"; then
    echo "Unexpected acceptance of stale hub assets" >&2
    exit 1
fi
systemctl disable --now keenetic-traffic.service
kill "$listener"
trap - EXIT
"${net[@]}" "$lab/usr/sbin/nginx" -c "$lab/nginx.conf" -s quit
